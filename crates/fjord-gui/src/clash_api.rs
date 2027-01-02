//! Лёгкий pure-Rust HTTP/1.1 клиент для единого Clash Controller API (`clash-rs`, `mihomo`)
//! и проверки доступности сайтов через локальный смешанный прокси.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;

const IO_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Deserialize)]
pub struct VersionResp {
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DelayResp {
    #[serde(default)]
    pub delay: u32,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ConnectionsResp {
    #[serde(rename = "downloadTotal", default)]
    pub download_total: u64,
    #[serde(rename = "uploadTotal", default)]
    pub upload_total: u64,
    #[serde(default)]
    pub connections: Option<Vec<RawConnection>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawConnection {
    #[serde(default, deserialize_with = "connection_id")]
    pub id: String,
    #[serde(default)]
    pub metadata: ConnMetadata,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(rename = "rulePayload", default)]
    pub rule_payload: String,
}

// A controller without usable flow IDs must not break session telemetry.
fn connection_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(id) => id,
        serde_json::Value::Number(id) if id.is_u64() => id.to_string(),
        _ => String::new(),
    })
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ConnMetadata {
    #[serde(default)]
    pub host: String,
    #[serde(rename = "destinationIP", default)]
    pub destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    pub destination_port: String,
    #[serde(rename = "processPath", default)]
    pub process_path: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub network: String,
}

#[derive(Debug, Clone)]
pub struct LiveConnItem {
    pub process: String,
    pub target: String,
    pub chain: String,
    pub rule: String,
    pub bytes_text: String,
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

const REPLY_TIMEOUT: &str = "таймаут ответа контроллера";
async fn request_local(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = time::timeout(timeout, TcpStream::connect(("127.0.0.1", port)))
        .await
        .map_err(|_| "таймаут подключения к контроллеру ядра".to_string())?
        .map_err(|e| format!("контроллер недоступен: {e}"))?;

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nUser-Agent: FjordVPN/0.3\r\n"
    );
    if !secret.is_empty() {
        req.push_str(&format!("Authorization: Bearer {secret}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "таймаут записи в контроллер".to_string())?
        .map_err(|e| format!("ошибка записи: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    time::timeout(timeout, stream.read_to_end(&mut raw))
        .await
        .map_err(|_| REPLY_TIMEOUT.to_string())?
        .map_err(|e| format!("ошибка чтения: {e}"))?;

    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("некорректный HTTP-ответ контроллера".into());
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        decode_chunked(&raw[split + 4..])
    } else {
        raw[split + 4..].to_vec()
    };
    Ok((status, body_bytes))
}

pub fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let Some(rel_end) = data[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = String::from_utf8_lossy(&data[i..i + rel_end]);
        let size_hex = len_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        i += rel_end + 2;
        if size == 0 || i + size > data.len() {
            break;
        }
        out.extend_from_slice(&data[i..i + size]);
        i += size;
        if i + 2 <= data.len() && &data[i..i + 2] == b"\r\n" {
            i += 2;
        }
    }
    out
}

pub async fn get_version(port: u16, secret: &str) -> Result<String, String> {
    let (code, body) = request_local(port, secret, "GET", "/version", None, IO_TIMEOUT).await?;
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    let parsed: VersionResp = serde_json::from_slice(&body).unwrap_or(VersionResp {
        version: "unknown".into(),
    });
    Ok(parsed.version)
}

pub async fn select_proxy(
    port: u16,
    secret: &str,
    group: &str,
    proxy_name: &str,
) -> Result<(), String> {
    let path = format!("/proxies/{}", percent_encode(group));
    let payload = serde_json::json!({ "name": proxy_name }).to_string();
    let (code, body) =
        request_local(port, secret, "PUT", &path, Some(&payload), IO_TIMEOUT).await?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&body);
        Err(format!("не удалось выбрать узел ({code}): {msg}"))
    }
}

/// Read back controller state, since an accepted write can target a different selector.
async fn controller_field(
    port: u16,
    secret: &str,
    path: &str,
    field: &str,
) -> Result<String, String> {
    let (code, body) = request_local(port, secret, "GET", path, None, IO_TIMEOUT).await?;
    if code != 200 {
        return Err(format!("{path}: HTTP {code}"));
    }
    let doc: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("{path}: {e}"))?;
    doc[field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{path}: нет поля {field}"))
}

pub async fn select_checked(
    port: u16,
    secret: &str,
    group: &str,
    target: &str,
) -> Result<(), String> {
    let result = select_proxy(port, secret, group, target).await;
    let current = controller_field(
        port,
        secret,
        &format!("/proxies/{}", percent_encode(group)),
        "now",
    )
    .await?;
    if current == target {
        return Ok(());
    }
    result?;
    Err(format!("{group}: выбран «{current}» вместо «{target}»"))
}

pub async fn apply_mode(
    port: u16,
    secret: &str,
    mode: crate::store::RouteMode,
) -> Result<(), String> {
    // GLOBAL is an independent selector in both engines. Wire it before enabling this mode.
    if mode == crate::store::RouteMode::Global {
        select_checked(port, secret, "GLOBAL", "FJORD").await?;
    }
    patch_mode(port, secret, mode.as_clash()).await?;
    let actual = controller_field(port, secret, "/configs", "mode").await?;
    if !actual.eq_ignore_ascii_case(mode.as_clash()) {
        return Err(format!("Контроллер выбрал режим {actual}"));
    }
    if mode == crate::store::RouteMode::Global
        && controller_field(port, secret, "/proxies/GLOBAL", "now").await? != "FJORD"
    {
        return Err("Не подтверждён маршрут GLOBAL → FJORD".into());
    }
    Ok(())
}

pub async fn patch_mode(port: u16, secret: &str, mode: &str) -> Result<(), String> {
    let payload = serde_json::json!({ "mode": mode }).to_string();
    let (code, body) = request_local(
        port,
        secret,
        "PATCH",
        "/configs",
        Some(&payload),
        IO_TIMEOUT,
    )
    .await?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&body);
        Err(format!("не удалось переключить режим ({code}): {msg}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelayError {
    Unauthorized,
    Missing,
    Unavailable,
    Timeout,
    Recheck,
    Http(u16),
    Controller(String),
    Invalid,
}
impl std::fmt::Display for DelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "401 · сессия завершена"),
            Self::Missing => write!(f, "404 · узел отсутствует"),
            Self::Unavailable => write!(f, "503 · ошибка проверки"),
            Self::Timeout => write!(f, "504 · таймаут"),
            Self::Recheck => write!(f, "Нужна повторная проверка"),
            Self::Http(code) => write!(f, "HTTP {code}"),
            Self::Invalid => write!(f, "Нет корректного замера"),
            Self::Controller(e) => write!(f, "{e}"),
        }
    }
}

fn parse_delay(code: u16, body: &[u8]) -> Result<u32, DelayError> {
    match code {
        200 => serde_json::from_slice::<DelayResp>(body)
            .ok()
            .map(|r| r.delay)
            .filter(|ms| *ms > 0)
            .ok_or(DelayError::Invalid),
        401 => Err(DelayError::Unauthorized),
        404 => Err(DelayError::Missing),
        503 => Err(DelayError::Unavailable),
        504 => Err(DelayError::Timeout),
        other => Err(DelayError::Http(other)),
    }
}

pub async fn delay_proxy(
    port: u16,
    secret: &str,
    proxy_name: &str,
    test_url: &str,
    timeout_ms: u32,
) -> Result<u32, DelayError> {
    let path = format!(
        "/proxies/{}/delay?url={}&timeout={timeout_ms}",
        percent_encode(proxy_name),
        percent_encode(test_url)
    );
    let wait = Duration::from_millis(u64::from(timeout_ms) + 1200);
    let (code, body) = request_local(port, secret, "GET", &path, None, wait)
        .await
        .map_err(|e| {
            if e == REPLY_TIMEOUT {
                DelayError::Timeout
            } else {
                DelayError::Controller(e)
            }
        })?;
    parse_delay(code, &body)
}

pub async fn get_connections(port: u16, secret: &str) -> Result<ConnectionsResp, String> {
    let (code, body) = request_local(
        port,
        secret,
        "GET",
        "/connections",
        None,
        Duration::from_secs(2),
    )
    .await?;
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("JSON connections: {e}"))
}

/// Only address an individual flow. An empty ID would target the entire table.
pub async fn close_connection(port: u16, secret: &str, id: &str) -> Result<(), String> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("Некорректный ID соединения".into());
    }
    let path = format!("/connections/{id}");
    let (status, _) =
        request_local(port, secret, "DELETE", &path, None, Duration::from_secs(2)).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("Закрытие соединения: HTTP {status}"))
    }
}

#[derive(Debug)]
struct SiteError {
    message: String,
    retry: bool,
}
impl From<String> for SiteError {
    fn from(message: String) -> Self {
        Self {
            message,
            retry: false,
        }
    }
}
impl SiteError {
    fn timeout(stage: &str) -> Self {
        Self {
            message: format!("таймаут {stage}"),
            retry: true,
        }
    }
    fn io(stage: &str, err: std::io::Error) -> Self {
        use std::io::ErrorKind::*;
        let retry = matches!(
            err.kind(),
            UnexpectedEof
                | ConnectionReset
                | ConnectionAborted
                | BrokenPipe
                | TimedOut
                | Interrupted
        );
        Self {
            message: format!("{stage}: {err}"),
            retry,
        }
    }
}

/// Compare the local CONNECT listener with a new socket routed by Windows.
pub async fn check_site(
    proxy_port: Option<u16>,
    host: &str,
    path: &str,
) -> Result<(u16, u32), String> {
    // Bound the entire request, including DNS, CONNECT and TLS.
    let start = Instant::now();
    for attempt in 0..2 {
        let result = time::timeout(
            Duration::from_secs(16),
            site_attempt(proxy_port, host, path),
        )
        .await
        .unwrap_or_else(|_| Err(SiteError::timeout("HTTPS")));
        if attempt == 0 && result.as_ref().is_err_and(|e| e.retry) {
            time::sleep(Duration::from_millis(200)).await;
            continue;
        }
        return result
            .map(|code| (code, start.elapsed().as_millis().max(1) as u32))
            .map_err(|e| e.message);
    }
    unreachable!()
}

async fn site_attempt(proxy_port: Option<u16>, host: &str, path: &str) -> Result<u16, SiteError> {
    let timeout = Duration::from_secs(12);
    let tcp = if let Some(port) = proxy_port {
        let mut tcp = time::timeout(timeout, TcpStream::connect(("127.0.0.1", port)))
            .await
            .map_err(|_| SiteError::timeout("прокси"))?
            .map_err(|e| SiteError::io("TCP proxy", e))?;
        let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
        time::timeout(timeout, async {
            tcp.write_all(req.as_bytes())
                .await
                .map_err(|e| SiteError::io("CONNECT", e))?;
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") {
                if response.len() >= 8192 {
                    return Err("CONNECT: заголовок слишком длинный".to_string().into());
                }
                response.push(
                    tcp.read_u8()
                        .await
                        .map_err(|e| SiteError::io("CONNECT", e))?,
                );
            }
            if http_status(&response)? != 200 {
                return Err("прокси отклонил CONNECT".to_string().into());
            }
            Ok::<(), SiteError>(())
        })
        .await
        .map_err(|_| SiteError::timeout("CONNECT"))??;
        tcp
    } else {
        let mut addresses = time::timeout(timeout, tokio::net::lookup_host((host, 443)))
            .await
            .map_err(|_| SiteError::timeout("DNS"))?
            .map_err(|e| SiteError::io("DNS", e))?;
        let dest = addresses
            .find_map(|a| match a {
                std::net::SocketAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .ok_or_else(|| "DNS: нет IPv4".to_string())?;
        crate::sysinfo::tun_status("FjordTUN", &[*dest.ip()]).map_err(|e| e.to_string())?;
        time::timeout(timeout, TcpStream::connect(dest))
            .await
            .map_err(|_| SiteError::timeout("TCP"))?
            .map_err(|e| SiteError::io("TCP", e))?
    };

    static TLS: std::sync::OnceLock<Result<Arc<rustls::ClientConfig>, String>> =
        std::sync::OnceLock::new();
    let config = TLS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
            tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(Arc::new(tls_cfg))
        })
        .clone()?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "некорректное имя хоста".to_string())?;
    let mut tls = time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| SiteError::timeout("TLS"))?
        .map_err(|e| SiteError::io("TLS", e))?;

    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: FjordVPN/0.4\r\nAccept: text/html,*/*\r\n\r\n");
    time::timeout(timeout, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| SiteError::timeout("HTTP"))?
        .map_err(|e| SiteError::io("HTTP", e))?;

    let mut status = [0; 12];
    time::timeout(timeout, tls.read_exact(&mut status))
        .await
        .map_err(|_| SiteError::timeout("ответа"))?
        .map_err(|e| SiteError::io("HTTP", e))?;
    Ok(http_status(&status)?)
}

fn http_status(bytes: &[u8]) -> Result<u16, String> {
    let line = String::from_utf8_lossy(bytes);
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..600).contains(code))
        .ok_or_else(|| "Некорректный статус HTTP".into())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn delayed_node_is_not_a_lost_controller() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        assert_eq!(
            super::delay_proxy(port, "", "example", "https://demo.invalid", 10).await,
            Err(super::DelayError::Timeout)
        );
        task.abort();
    }

    #[tokio::test]
    #[ignore = "manual HTTPS diagnostics with an active Fjord TUN"]
    async fn live_site_checks() {
        let Ok(value) = std::env::var("FJORD_TEST_PROXY_PORT") else {
            return;
        };
        let port = value.parse::<u16>().unwrap();
        let mut jobs = tokio::task::JoinSet::new();
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(crate::service::SITE_SLOTS));
        for (_, host, path) in crate::SITES {
            let permit = slots.clone().acquire_owned().await.unwrap();
            jobs.spawn(async move {
                let _permit = permit;
                let proxy = super::check_site(Some(port), host, path).await;
                let tun = super::check_site(None, host, path).await;
                println!("{host} TUN={tun:?} Proxy={proxy:?}");
            });
        }
        while let Some(job) = jobs.join_next().await {
            job.unwrap();
        }
    }

    #[test]
    fn delay_codes_and_transient_errors() {
        use super::{parse_delay, DelayError::*, SiteError};
        use std::io::ErrorKind;
        assert_eq!(parse_delay(200, br#"{"delay":32}"#), Ok(32));
        assert_eq!(parse_delay(200, br#"{"delay":0}"#), Err(Invalid));
        for (code, kind) in [
            (401, Unauthorized),
            (404, Missing),
            (503, Unavailable),
            (504, Timeout),
            (500, Http(500)),
        ] {
            assert_eq!(parse_delay(code, b""), Err(kind));
        }
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
        ] {
            assert!(SiteError::io("TLS", kind.into()).retry);
        }
        assert!(
            !SiteError::io(
                "TLS",
                std::io::Error::new(ErrorKind::InvalidData, "invalid certificate")
            )
            .retry
        );
    }

    #[test]
    fn distinguishes_http_denial_from_transport_failure() {
        assert_eq!(super::http_status(b"HTTP/1.1 403 Forbidden").unwrap(), 403);
        assert_eq!(super::http_status(b"HTTP/1.1 200").unwrap(), 200);
        assert!(super::http_status(b"").is_err());
    }
}
