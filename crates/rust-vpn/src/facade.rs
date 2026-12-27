//! Вспомогательные операции для GUI и интеграций поверх ядра `rust_vpn` (feature `vpn`).
//! Закрытые ключи хранятся в [`Zeroizing`] и не попадают в `Debug`/`Display`.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::error::Error;
use crate::protocol::Protocol;
use crate::wireguard::wireguard_node;

/// Генерирует пару ключей WireGuard X25519 в нижнем hex: `(private_hex, public_hex)`.
pub fn generate_keypair_hex() -> Result<(Zeroizing<String>, String), Error> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(raw.as_mut())
        .map_err(|_| Error::Protocol)?;
    if *raw == [0u8; 32] {
        return Err(Error::Protocol);
    }
    let secret = StaticSecret::from(*raw);
    let public = PublicKey::from(&secret);
    let priv_hex = Zeroizing::new(hex::encode(secret.as_bytes()));
    let pub_hex = hex::encode(public.as_bytes());
    Ok((priv_hex, pub_hex))
}

/// Вычисляет публичный ключ X25519 (64 нижних hex) из приватного.
pub fn public_key_from_private_hex(private_hex: &str) -> Result<String, Error> {
    let raw = decode_key_32(private_hex)?;
    let secret = StaticSecret::from(*raw);
    Ok(hex::encode(PublicKey::from(&secret).as_bytes()))
}

/// Создаёт адаптер одной конечной точки WireGuard из hex-ключей.
pub fn wireguard_node_from_hex(
    private_hex: &str,
    peer_public_hex: &str,
) -> Result<Box<dyn Protocol>, Error> {
    let priv_raw = decode_key_32(private_hex)?;
    let peer_raw = decode_key_32(peer_public_hex)?;
    let secret = StaticSecret::from(*priv_raw);
    let peer = PublicKey::from(*peer_raw);
    if peer == PublicKey::from(&secret) {
        return Err(Error::Protocol);
    }
    Ok(wireguard_node(secret, peer))
}

/// Создаёт новый файл приватного ключа без перезаписи (`create_new`, 0600 на Unix).
pub fn save_private_key_file(path: &Path, private_hex: &str) -> io::Result<()> {
    if decode_key_32(private_hex).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "недопустимый формат приватного ключа",
        ));
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(private_hex.as_bytes())?;
    file.sync_all()
}

/// Проверяет наличие `wintun.dll` рядом с исполняемым файлом (Windows) или `/dev/net/tun` (Linux).
pub fn tun_driver_status() -> (bool, String) {
    #[cfg(windows)]
    {
        match std::env::current_exe() {
            Ok(exe) => {
                let dll = exe.with_file_name("wintun.dll");
                if std::fs::symlink_metadata(&dll).is_ok_and(|m| m.is_file()) {
                    (true, format!("wintun.dll найден ({})", dll.display()))
                } else {
                    (
                        false,
                        format!(
                            "wintun.dll не найден рядом с {} (скачайте с wintun.net)",
                            exe.file_name().and_then(|n| n.to_str()).unwrap_or("exe")
                        ),
                    )
                }
            }
            Err(e) => (false, format!("не удалось определить путь exe: {e}")),
        }
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new("/dev/net/tun").exists() {
            (true, "/dev/net/tun доступен".to_string())
        } else {
            (false, "/dev/net/tun не найден".to_string())
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (
            false,
            "TUN поддерживается только на Windows и Linux".to_string(),
        )
    }
}

/// Открывает новый непостоянный L3 TUN/Wintun интерфейс с точным именем `cfg.name`.
pub fn open_tun_device(cfg: &Config) -> io::Result<tun_rs::AsyncDevice> {
    #[cfg(not(any(windows, target_os = "linux")))]
    return Err(io::Error::other("TUN требует Linux или Windows"));
    #[cfg(any(windows, target_os = "linux"))]
    {
        let mut interfaces = getifaddrs::getifaddrs()?;
        if interfaces.any(|iface| {
            #[cfg(windows)]
            if iface.description.eq_ignore_ascii_case(&cfg.name) {
                return true;
            }
            iface.name.eq_ignore_ascii_case(&cfg.name)
        }) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "интерфейс с таким именем уже существует",
            ));
        }
        let builder = tun_rs::DeviceBuilder::new()
            .mtu(cfg.mtu)
            .ipv4(cfg.local, 30, None);
        #[cfg(windows)]
        let dev = {
            let dll = std::env::current_exe()?.with_file_name("wintun.dll");
            if !std::fs::symlink_metadata(&dll).is_ok_and(|m| m.is_file()) {
                return Err(io::Error::other(
                    "поместите подписанную x64 wintun.dll рядом с fjord-vpn.exe",
                ));
            }
            let path = dll
                .to_str()
                .ok_or_else(|| io::Error::other("некорректный путь к wintun.dll"))?;
            builder
                .with(|opts| {
                    opts.wintun_file(path.to_owned());
                })
                .name(cfg.name.clone())
                .enable(true)
                .build_async()?
        };
        #[cfg(target_os = "linux")]
        let dev = {
            if !Path::new("/dev/net/tun").try_exists()? {
                return Err(io::Error::other("/dev/net/tun недоступен"));
            }
            let d = builder.enable(false).build_async()?;
            if d.name()? != cfg.name {
                d.set_name(&cfg.name)?;
            }
            d.enabled(true)?;
            d
        };
        if dev.name()? != cfg.name {
            return Err(io::Error::other("неожиданное имя созданного интерфейса"));
        }
        Ok(dev)
    }
}

fn decode_key_32(hex_str: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(Error::Malformed);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed.as_bytes(), out.as_mut()).map_err(|_| Error::Malformed)?;
    if *out == [0u8; 32] {
        return Err(Error::Malformed);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_generation_and_derivation_roundtrip() {
        let (priv_hex, pub_hex) = generate_keypair_hex().unwrap();
        assert_eq!(priv_hex.len(), 64);
        assert_eq!(pub_hex.len(), 64);
        assert_eq!(public_key_from_private_hex(&priv_hex).unwrap(), pub_hex);
        assert!(wireguard_node_from_hex(&priv_hex, &pub_hex).is_err());
        let (_priv_b, pub_b) = generate_keypair_hex().unwrap();
        assert!(wireguard_node_from_hex(&priv_hex, &pub_b).is_ok());
    }
}
