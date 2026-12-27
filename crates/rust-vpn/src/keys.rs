//! Ключи одной точки. CLI получает только публичный ключ или описание ошибки.
use crate::Failure;
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::{OsRng, RngCore};
use rust_vpn::{parse_config, Config, MAX_DOC};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

fn io_error(err: io::Error) -> Failure {
    Failure::Runtime(format!("ошибка файла VPN: {err}"))
}

fn bad_key() -> Failure {
    Failure::Config("недопустимый ключ VPN".into())
}

pub fn generate(path: &Path) -> Result<String, Failure> {
    let mut random = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(random.as_mut())
        .map_err(|_| Failure::Runtime("источник случайности недоступен".into()))?;
    if *random == [0; 32] {
        return Err(Failure::Runtime("генератор вернул пустой ключ".into()));
    }
    let secret = StaticSecret::from(*random);
    let text = Zeroizing::new(hex::encode(secret.as_bytes()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // На Windows файл наследует ACL личного каталога оператора.
    let mut file = options.open(path).map_err(io_error)?;
    file.write_all(text.as_bytes()).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    Ok(hex::encode(PublicKey::from(&secret).as_bytes()))
}

fn key_file(path: &Path) -> Result<File, Failure> {
    if !fs::symlink_metadata(path).map_err(io_error)?.is_file() {
        return Err(bad_key());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(io_error)?;
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err(bad_key());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(bad_key());
        }
    }
    Ok(file)
}

fn decode(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, Failure> {
    if bytes.len() != 64 || bytes.iter().any(u8::is_ascii_uppercase) {
        return Err(bad_key());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(bytes, out.as_mut()).map_err(|_| bad_key())?;
    if *out == [0; 32] {
        return Err(bad_key());
    }
    Ok(out)
}

pub fn load(path: &Path) -> Result<(Config, StaticSecret, PublicKey), Failure> {
    let mut doc = Vec::with_capacity(MAX_DOC + 1);
    File::open(path)
        .map_err(io_error)?
        .take((MAX_DOC + 1) as u64)
        .read_to_end(&mut doc)
        .map_err(io_error)?;
    let cfg = parse_config(&doc).map_err(|e| Failure::Config(e.to_string()))?;
    if cfg.bind.ip().is_loopback() != cfg.endpoint.ip().is_loopback() {
        return Err(Failure::Config(
            "bind и endpoint должны быть в одном режиме сети".into(),
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(67));
    key_file(&path.with_file_name(&cfg.private_key))?
        .take(67)
        .read_to_end(&mut buf)
        .map_err(io_error)?;
    let private = buf
        .strip_suffix(b"\r\n")
        .or_else(|| buf.strip_suffix(b"\n"))
        .unwrap_or(&buf);
    let secret = StaticSecret::from(*decode(private)?);
    let peer = PublicKey::from(*decode(cfg.peer_public.as_bytes())?);
    if peer == PublicKey::from(&secret) {
        return Err(Failure::Config(
            "peer_public совпадает с локальным ключом".into(),
        ));
    }
    Ok((cfg, secret, peer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("rvpn-key-{:016x}", OsRng.next_u64()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn config(&self, public: &str) -> PathBuf {
            let path = self.0.join("node.json");
            let config = format!(
                r#"{{"name":"test0","local":"10.77.0.1","peer":"10.77.0.2","bind":"127.0.0.1:41401","endpoint":"127.0.0.1:41402","private_key":"node.key","peer_public":"{public}","mtu":1280}}"#
            );
            fs::write(&path, config).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn loopback_must_match_endpoint_mode() {
        let dir = Scratch::new();
        let other = generate(&dir.0.join("other.key")).unwrap();
        generate(&dir.0.join("node.key")).unwrap();
        let f = dir.config(&other);
        let json = fs::read_to_string(&f).unwrap();
        fs::write(&f, json.replace("127.0.0.1:41402", "192.168.249.2:41402")).unwrap();
        assert!(matches!(load(&f), Err(Failure::Config(_))));
        fs::write(&f, json.replace("127.0.0.1", "192.168.249.1")).unwrap();
        assert!(load(&f).is_ok());
    }

    #[test]
    fn new_key_roundtrip_no_overwrite_or_self_peer() {
        let dir = Scratch::new();
        let path = dir.0.join("node.key");
        let public = generate(&path).unwrap();
        assert!(generate(&path).is_err());
        assert!(matches!(
            load(&dir.config(&public)),
            Err(Failure::Config(_))
        ));
        let other = generate(&dir.0.join("other.key")).unwrap();
        let (_, secret, peer) = load(&dir.config(&other)).unwrap();
        assert_eq!(hex::encode(PublicKey::from(&secret).as_bytes()), public);
        assert_eq!(hex::encode(peer.as_bytes()), other);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn strict_file_encoding_and_missing_key() {
        let dir = Scratch::new();
        let cfg = dir.config(&generate(&dir.0.join("other.key")).unwrap());
        let key = dir.0.join("node.key");
        assert!(matches!(load(&cfg), Err(Failure::Runtime(_))));
        let value = "ab".repeat(32);
        for suffix in ["", "\n", "\r\n"] {
            fs::write(&key, format!("{value}{suffix}")).unwrap();
            assert!(load(&cfg).is_ok());
        }
        for invalid in [
            "00".repeat(32),
            "AB".repeat(32),
            "xx".repeat(32),
            format!("{value}\n\n"),
            format!("{value}\r"),
            value.repeat(2),
        ] {
            fs::write(&key, invalid).unwrap();
            assert!(matches!(load(&cfg), Err(Failure::Config(_))));
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_link_to_key() {
        let dir = Scratch::new();
        let target = dir.0.join("other.key");
        generate(&target).unwrap();
        std::os::unix::fs::symlink(&target, dir.0.join("node.key")).unwrap();
        assert!(matches!(
            key_file(&dir.0.join("node.key")),
            Err(Failure::Config(_))
        ));
    }
}
