//! Безопасное управление системным прокси Windows (HKCU\...\Internet Settings)
//! с немедленным оповещением WinINet (`INTERNET_OPTION_SETTINGS_CHANGED` + `INTERNET_OPTION_REFRESH`),
//! чтобы Chrome / Edge / системные приложения подхватывали прокси мгновенно.

#[cfg(windows)]
use winreg::enums::*;
#[cfg(windows)]
use winreg::RegKey;

const PROXY_OVERRIDE: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SavedProxy {
    enable: u32,
    server: Option<String>,
    override_list: Option<String>,
    applied_server: String,
}

#[cfg(windows)]
fn journal_path() -> std::path::PathBuf {
    crate::store::default_data_dir().join("system_proxy_recovery.json")
}

#[cfg(windows)]
fn internet_settings() -> std::io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_READ | KEY_WRITE,
    )
}

#[cfg(windows)]
fn value<T: winreg::types::FromRegValue>(key: &RegKey, name: &str) -> std::io::Result<Option<T>> {
    match key.get_value(name) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn restore_saved(saved: &SavedProxy) -> std::io::Result<bool> {
    let key = internet_settings()?;
    let server: Option<String> = value(&key, "ProxyServer")?;
    let owned = server.as_deref() == Some(saved.applied_server.as_str());
    if owned {
        let set_text = |name: &str, old: &Option<String>| -> std::io::Result<()> {
            match old {
                Some(s) => key.set_value(name, s),
                None => match key.delete_value(name) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    result => result,
                },
            }
        };
        // Leave any value changed independently by the user or another client intact.
        if value::<u32>(&key, "ProxyEnable")? == Some(1) {
            key.set_value("ProxyEnable", &saved.enable)?;
        }
        if value::<String>(&key, "ProxyOverride")?.as_deref() == Some(PROXY_OVERRIDE) {
            set_text("ProxyOverride", &saved.override_list)?;
        }
        // Ownership marker goes last, so an interrupted restoration can be retried.
        set_text("ProxyServer", &saved.server)?;
        notify_wininet_proxy_changed();
    }
    match std::fs::remove_file(journal_path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    Ok(owned)
}

pub struct SystemProxyGuard {
    active: bool,
    saved: Option<SavedProxy>,
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn notify_wininet_proxy_changed() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

impl SystemProxyGuard {
    pub fn new() -> Self {
        Self {
            active: false,
            saved: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn check_active(&self) -> Result<(), String> {
        #[cfg(windows)]
        if let Some(saved) = &self.saved {
            let key = internet_settings().map_err(|e| e.to_string())?;
            if value::<String>(&key, "ProxyServer")
                .map_err(|e| e.to_string())?
                .as_deref()
                != Some(saved.applied_server.as_str())
                || value::<u32>(&key, "ProxyEnable").map_err(|e| e.to_string())? != Some(1)
                || value::<String>(&key, "AutoConfigURL")
                    .map_err(|e| e.to_string())?
                    .is_some_and(|s| !s.trim().is_empty())
            {
                return Err("Настройки прокси Windows изменены вне Fjord".into());
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn enable(&mut self, host_port: &str) -> Result<(), String> {
        if self.active {
            return Ok(());
        }
        let prepare = || -> std::io::Result<_> {
            // Retry an incomplete restoration before replacing its journal.
            if journal_path().try_exists()? {
                recover()?;
            }
            let key = internet_settings()?;
            if value::<String>(&key, "AutoConfigURL")?.is_some_and(|s| !s.trim().is_empty()) {
                return Err(std::io::Error::other("Активен сценарий PAC Windows. Отключите его вручную или используйте только TUN."));
            }
            let saved = SavedProxy {
                enable: value(&key, "ProxyEnable")?.unwrap_or(0),
                server: value(&key, "ProxyServer")?,
                override_list: value(&key, "ProxyOverride")?,
                applied_server: host_port.to_owned(),
            };
            let path = journal_path();
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let bytes = serde_json::to_vec(&saved).map_err(std::io::Error::other)?;
            crate::store::atomic_write(&path, &bytes)?;
            Ok((key, saved))
        };
        let (key, saved) =
            prepare().map_err(|e| format!("Не удалось сохранить настройки прокси Windows: {e}"))?;
        self.saved = Some(saved);
        self.active = true;
        let result = key
            .set_value("ProxyServer", &host_port)
            .and_then(|_| key.set_value("ProxyOverride", &PROXY_OVERRIDE))
            .and_then(|_| key.set_value("ProxyEnable", &1u32));
        if let Err(e) = result {
            self.restore();
            return Err(format!("Не удалось применить системный прокси: {e}"));
        }
        notify_wininet_proxy_changed();
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn enable(&mut self, _host_port: &str) -> Result<(), String> {
        Err("Автонастройка системного прокси поддерживается только на Windows".into())
    }

    #[cfg(windows)]
    pub fn restore(&mut self) {
        if self
            .saved
            .as_ref()
            .is_some_and(|s| restore_saved(s).is_ok())
        {
            self.active = false;
            self.saved = None;
        }
    }

    #[cfg(not(windows))]
    pub fn restore(&mut self) {
        self.active = false;
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(windows)]
fn recover() -> std::io::Result<bool> {
    let bytes = match std::fs::read(journal_path()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        result => result?,
    };
    let saved: SavedProxy = serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
    if !saved
        .applied_server
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|s| s.ip().is_loopback())
    {
        return Err(std::io::Error::other("Некорректный адрес в журнале прокси"));
    }
    restore_saved(&saved)
}

#[cfg(windows)]
pub fn cleanup_orphaned_proxy() -> std::io::Result<bool> {
    recover()
}

#[cfg(not(windows))]
pub fn cleanup_orphaned_proxy() -> std::io::Result<bool> {
    Ok(false)
}
