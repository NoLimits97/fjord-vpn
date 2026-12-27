//! GitHub release checking and opt-in, hash-verified Windows self-update.
//!
//! Integration: keep `check_github_updates(repo, include_beta)` for checking (the
//! repo argument is retained for compatibility; releases are always official).
//! Call `install_update(&info)` only from the explicit Install button. It returns
//! once download and SHA256 verification are complete; the caller must then exit
//! normally so the helper can replace the executable. After replacement starts,
//! call `mark_startup_success()` as the final startup step. No profile/config
//! paths are used.

use serde::Deserialize;

use crate::subscription::http_get_json_status;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const OFFICIAL_REPO: &str = "NoLimits97/fjord-vpn";

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub has_update: bool,
    pub latest_tag: String,
    pub html_url: String,
    pub notes: String,
}

#[derive(Deserialize)]
struct GhRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    name: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}
#[derive(Deserialize)]
struct GhAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
}

pub fn english_error(error: &str) -> String {
    let msg = match error {
        "релизы на GitHub не найдены (404)" => "No releases found (HTTP 404)",
        "GitHub API ограничил запросы (HTTP 403)" => {
            "GitHub API rate limit (HTTP 403)"
        }
        "Для установки обновления запустите Fjord без прав администратора." => {
            "Restart Fjord without administrator rights to update."
        }
        "подходящих релизов в репозитории пока нет" => {
            "No compatible releases found"
        }
        "GitHub вернул некорректную версию релиза" => {
            "Invalid GitHub release version"
        }
        "в релизе отсутствует fjord-vpn.exe" => {
            "Release is missing fjord-vpn.exe"
        }
        "в релизе отсутствует fjord-vpn.exe.sha256" => {
            "Release is missing the SHA-256 checksum"
        }
        "Истекло время проверки обновления" => {
            "Update verification timed out"
        }
        _ if error.chars().any(|c| ('А'..='я').contains(&c)) => {
            "Check GitHub access and the release files. See the event log for details."
        }
        _ => error,
    };
    msg.to_owned()
}

pub async fn check_github_updates(_repo: &str, include_beta: bool) -> Result<UpdateInfo, String> {
    let url = if include_beta {
        format!("https://api.github.com/repos/{OFFICIAL_REPO}/releases?per_page=20")
    } else {
        format!("https://api.github.com/repos/{OFFICIAL_REPO}/releases/latest")
    };
    let (status, body) = http_get_json_status(&url).await?;
    if status == 404 {
        return Err("релизы на GitHub не найдены (404)".into());
    }
    if status == 403 {
        return Err("GitHub API ограничил запросы (HTTP 403)".into());
    }
    if !(200..300).contains(&status) {
        return Err(format!("GitHub API вернул HTTP {status}"));
    }
    let rel = if include_beta {
        let releases: Vec<GhRelease> =
            serde_json::from_slice(&body).map_err(|e| format!("JSON GitHub: {e}"))?;
        releases
            .into_iter()
            .filter(|r| !r.draft && valid_version(&r.tag_name).is_some())
            .reduce(|old, new| {
                if is_newer(&new.tag_name, &old.tag_name) {
                    new
                } else {
                    old
                }
            })
            .ok_or_else(|| "подходящих релизов в репозитории пока нет".to_string())?
    } else {
        serde_json::from_slice(&body).map_err(|e| format!("JSON GitHub: {e}"))?
    };
    if valid_version(&rel.tag_name).is_none() {
        return Err("GitHub вернул некорректную версию релиза".into());
    }
    let has_update = is_newer(&rel.tag_name, CURRENT_VERSION);
    let notes = if rel.prerelease {
        format!("{} (pre-release)", rel.name)
    } else {
        rel.name
    };
    let html_url = format!(
        "https://github.com/{OFFICIAL_REPO}/releases/tag/{}",
        rel.tag_name
    );
    Ok(UpdateInfo {
        has_update,
        latest_tag: rel.tag_name,
        html_url,
        notes,
    })
}

/// Stages and installs only the official release executable. Invoke only after an
/// explicit user action. The script runs unelevated and refuses an elevated app.
#[cfg(windows)]
pub async fn install_update(info: &UpdateInfo) -> Result<(), String> {
    if crate::sysinfo::is_elevated() {
        return Err("Для установки обновления запустите Fjord без прав администратора.".into());
    }
    if !info.has_update || !is_newer(&info.latest_tag, CURRENT_VERSION) {
        return Err("обновление не подтверждено проверкой версии".into());
    }
    let api = format!(
        "https://api.github.com/repos/{OFFICIAL_REPO}/releases/tags/{}",
        info.latest_tag
    );
    let (status, body) = http_get_json_status(&api).await?;
    if !(200..300).contains(&status) {
        return Err(format!("GitHub release API вернул HTTP {status}"));
    }
    let rel: GhRelease = serde_json::from_slice(&body).map_err(|e| format!("JSON GitHub: {e}"))?;
    if rel.draft || rel.tag_name != info.latest_tag {
        return Err("тег релиза изменился, проверьте обновления снова".into());
    }
    let exe = rel
        .assets
        .iter()
        .find(|a| a.name == "fjord-vpn.exe")
        .ok_or("в релизе отсутствует fjord-vpn.exe")?;
    let sum = rel
        .assets
        .iter()
        .find(|a| a.name == "fjord-vpn.exe.sha256")
        .ok_or("в релизе отсутствует fjord-vpn.exe.sha256")?;
    let url = format!(
        "https://github.com/{OFFICIAL_REPO}/releases/download/{}/fjord-vpn.exe",
        info.latest_tag
    );
    if exe.browser_download_url != url || sum.browser_download_url != format!("{url}.sha256") {
        return Err("Неожиданный адрес файла релиза".into());
    }
    run_powershell(&url).await
}

#[cfg(not(windows))]
pub async fn install_update(_info: &UpdateInfo) -> Result<(), String> {
    Err("установка обновлений поддерживается только в Windows".into())
}

/// Called by main.rs after the new process completed its normal startup.
#[cfg(windows)]
pub fn mark_startup_success() {
    let Ok(token) = std::env::var("FJORD_UPDATE_HANDSHAKE") else {
        return;
    };
    if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let path = exe.with_file_name(format!("fjord-update-{token}.ready"));
        let _ = crate::store::atomic_write(&path, std::process::id().to_string().as_bytes());
    }
}
#[cfg(not(windows))]
pub fn mark_startup_success() {}

fn valid_version(input: &str) -> Option<(u64, u64, u64, Vec<Identifier>)> {
    let s = input
        .strip_prefix('v')
        .or_else(|| input.strip_prefix('V'))
        .unwrap_or(input);
    let (s, build) = match s.split_once('+') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    if let Some(b) = build {
        if b.is_empty()
            || b.split('.').any(|id| {
                id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return None;
        }
    }
    let (core, pre) = match s.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    let core_parts: Vec<_> = core.split('.').collect();
    if core_parts.len() != 3
        || core_parts.iter().any(|p| {
            p.is_empty()
                || (p.len() > 1 && p.starts_with('0'))
                || !p.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return None;
    }
    let mut nums = core_parts.iter().map(|p| p.parse::<u64>().ok());
    let (a, b, c) = (nums.next()??, nums.next()??, nums.next()??);
    let pre_ids = if let Some(p) = pre {
        if p.is_empty() {
            return None;
        }
        let mut ids = Vec::new();
        for id in p.split('.') {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if id.bytes().all(|b| b.is_ascii_digit()) {
                if id.len() > 1 && id.starts_with('0') {
                    return None;
                }
                ids.push(Identifier::Num(id.parse().ok()?));
            } else {
                ids.push(Identifier::Text(id.to_string()));
            }
        }
        ids
    } else {
        Vec::new()
    };
    Some((a, b, c, pre_ids))
}
#[derive(Debug, PartialEq, Eq)]
enum Identifier {
    Num(u64),
    Text(String),
}
fn is_newer(remote: &str, current: &str) -> bool {
    let (Some((a, b, c, ap)), Some((x, y, z, xp))) =
        (valid_version(remote), valid_version(current))
    else {
        return false;
    };
    (a, b, c) > (x, y, z)
        || ((a, b, c) == (x, y, z)
            && match (ap.is_empty(), xp.is_empty()) {
                (true, false) => true,
                (false, true) => false,
                (true, true) => false,
                (false, false) => ap
                    .iter()
                    .zip(&xp)
                    .find_map(|(l, r)| {
                        if l == r {
                            None
                        } else {
                            Some(match (l, r) {
                                (Identifier::Num(l), Identifier::Num(r)) => l > r,
                                (Identifier::Num(_), Identifier::Text(_)) => false,
                                (Identifier::Text(_), Identifier::Num(_)) => true,
                                (Identifier::Text(l), Identifier::Text(r)) => l > r,
                            })
                        }
                    })
                    .unwrap_or(ap.len() > xp.len()),
            })
}

#[cfg(windows)]
async fn run_powershell(url: &str) -> Result<(), String> {
    use std::process::Stdio;
    use tokio::process::Command;
    let target = std::env::current_exe().map_err(|e| e.to_string())?;
    let token = crate::service::generate_session_secret();
    let verified = target.with_file_name(format!("fjord-update-{token}.verified"));
    let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("Нет SystemRoot")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut child = Command::new(shell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("install.ps1"),
        ])
        .env("FJORD_RELEASE_URL", url)
        .env("FJORD_UPDATE_TARGET", &target)
        .env("FJORD_UPDATE_PARENT", std::process::id().to_string())
        .env("FJORD_UPDATE_ID", &token)
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Ошибка запуска установщика: {e}"))?;
    // Drain PowerShell output even on verbose errors, keeping only a short diagnostic.
    let mut errors = child.stderr.take().map(|mut stream| {
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut bytes = Vec::new();
            let mut block = [0u8; 1024];
            while let Ok(n) = stream.read(&mut block).await {
                if n == 0 {
                    break;
                }
                if bytes.len() < 2048 {
                    bytes.extend_from_slice(&block[..n]);
                }
            }
            String::from_utf8_lossy(&bytes)
                .lines()
                .find(|line| !line.trim().is_empty())
                .unwrap_or("")
                .chars()
                .take(240)
                .collect::<String>()
        })
    });
    for _ in 0..900 {
        if std::fs::read_to_string(&verified).is_ok_and(|s| s == token) {
            return Ok(());
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            let detail = match errors.take() {
                Some(task) => task.await.unwrap_or_default(),
                None => String::new(),
            };
            return Err(format!("PowerShell ({status}) {detail}"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let _ = child.kill().await;
    Err("Истекло время проверки обновления".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_semver_prerelease() {
        assert!(is_newer("v0.5.0", "0.4.0"));
        assert!(is_newer("1.0.0", "0.9.9"));
        assert!(!is_newer("v0.4.0", "0.4.0"));
        assert!(!is_newer("v0.3.9", "0.4.0"));
        assert!(is_newer("1.0.0", "1.0.0-rc.3"));
        assert!(is_newer("1.0.0-rc.3", "1.0.0-rc.2"));
        assert!(!is_newer("1.0.0-rc.2", "1.0.0-rc.3"));
        assert!(!is_newer("1.0.0-01", "1.0.0"));
    }
}
