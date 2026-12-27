//! Импорт подписок по URL (Clash YAML и Base64 URI: VLESS, Hysteria2, Shadowsocks, Trojan, WireGuard).
//! Работает на чистом `tokio-rustls` + `webpki-roots` (без OpenSSL и тяжёлого reqwest).

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use flate2::read::GzDecoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;

use crate::clash_api::decode_chunked;
use crate::store::ServerEntry;

const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SUB_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct SubInfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

impl SubInfo {
    pub fn parse_header(val: &str) -> Self {
        let mut info = Self::default();
        for part in val.split(';') {
            let mut kv = part.trim().splitn(2, '=');
            let k = kv.next().unwrap_or("").trim().to_ascii_lowercase();
            let v: u64 = kv.next().unwrap_or("").trim().parse().unwrap_or(0);
            match k.as_str() {
                "upload" => info.upload = v,
                "download" => info.download = v,
                "total" => info.total = v,
                "expire" => info.expire = v,
                _ => {}
            }
        }
        info
    }

    pub fn summary(&self) -> String {
        if self.total == 0 && self.expire == 0 {
            return String::new();
        }
        let used = self.upload.saturating_add(self.download);
        let mut parts = Vec::new();
        if self.total > 0 {
            parts.push(format!("{} / {}", fmt_gb(used), fmt_gb(self.total)));
        }
        if self.expire > 0 {
            parts.push(format!("до {}", fmt_unix_date(self.expire)));
        }
        parts.join(" · ")
    }
}

#[derive(Debug, Clone)]
pub struct ImportedSubscription {
    pub profile_name: String,
    pub source_url: String,
    pub userinfo_summary: String,
    pub quota: SubInfo,
    pub raw_yaml: Option<String>,
    pub servers: Vec<ServerEntry>,
}

/// Скачивает подписку по URL (HTTPS/HTTP с редиректами и gzip) и парсит серверы.
pub async fn fetch_subscription(
    url: &str,
    profile_id: &str,
) -> Result<ImportedSubscription, String> {
    let raw_trimmed = url.trim();
    if !raw_trimmed.starts_with("https://") && !raw_trimmed.starts_with("http://") {
        return Err("URL должен начинаться с https:// или http://".into());
    }
    let (trimmed, url_fragment) = match raw_trimmed.split_once('#') {
        Some((u, frag)) => (u, Some(frag.trim())),
        None => (raw_trimmed, None),
    };

    let (headers, body) = http_get_follow(trimmed, 5).await?;
    let body_text =
        String::from_utf8(body).map_err(|_| "подписка вернула не-UTF8 данные".to_string())?;

    let mut sub_info = SubInfo::default();
    let mut title_hint: Option<String> = None;

    for (k, v) in &headers {
        let kl = k.to_ascii_lowercase();
        if kl == "subscription-userinfo" {
            sub_info = SubInfo::parse_header(v);
        } else if kl == "profile-title" {
            let t = v.trim();
            if let Some(b64) = t.strip_prefix("base64:") {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                    if let Ok(s) = String::from_utf8(bytes) {
                        title_hint = Some(s.trim().to_string());
                    }
                }
            } else if !t.is_empty() {
                title_hint = Some(t.to_string());
            }
        } else if kl == "content-disposition" && title_hint.is_none() {
            if let Some(pos) = v.find("filename=") {
                let raw_name = v[pos + 9..]
                    .trim()
                    .trim_matches('"')
                    .trim_end_matches(".yaml")
                    .trim_end_matches(".yml");
                if !raw_name.is_empty() {
                    title_hint = Some(raw_name.to_string());
                }
            }
        }
    }

    let profile_name = title_hint
        .or_else(|| url_fragment.filter(|f| !f.is_empty()).map(percent_decode))
        .unwrap_or_else(|| {
            extract_host(trimmed)
                .map(|h| h.to_string())
                .unwrap_or_else(|| "Подписка".into())
        });

    // Пробуем сначала Clash YAML
    if let Ok(yaml_val) = serde_yaml::from_str::<serde_yaml::Value>(&body_text) {
        if let Some(proxies) = yaml_val.get("proxies").and_then(|v| v.as_sequence()) {
            let servers = parse_clash_proxies(proxies, profile_id);
            if !servers.is_empty() {
                return Ok(ImportedSubscription {
                    profile_name,
                    source_url: trimmed.to_string(),
                    userinfo_summary: sub_info.summary(),
                    quota: sub_info,
                    raw_yaml: Some(body_text),
                    servers,
                });
            }
        }
    }

    // Иначе пробуем Base64 URI-список (vless://, hysteria2://, ss://, trojan://)
    let decoded_text = decode_maybe_base64(body_text.trim_start_matches('\u{feff}'));
    let servers = parse_uri_list(&decoded_text, profile_id);
    if servers.is_empty() {
        return Err(
            "не найдено поддерживаемых серверов (ожидается Clash YAML с proxies: или список vless/hysteria2/ss/trojan)".into()
        );
    }

    Ok(ImportedSubscription {
        profile_name,
        source_url: trimmed.to_string(),
        userinfo_summary: sub_info.summary(),
        quota: sub_info,
        raw_yaml: None,
        servers,
    })
}

/// Выполняет HTTPS GET для JSON API (например GitHub Releases), возвращая HTTP-статус и тело.
pub async fn http_get_json_status(url: &str) -> Result<(u16, Vec<u8>), String> {
    let (status, _headers, body) = http_get_follow_raw(url, 3).await?;
    Ok((status, body))
}

/// Controller selectors share one namespace per profile, including built-in actions.
pub(crate) fn normalize_names(nodes: &mut [ServerEntry]) -> bool {
    use std::collections::{HashMap, HashSet};
    let mut groups = HashMap::<String, (HashSet<String>, HashMap<String, u32>)>::new();
    let mut changed = false;
    for node in nodes {
        let (used, next) = groups.entry(node.profile_id.clone()).or_insert_with(|| {
            (
                [
                    "direct",
                    "reject",
                    "reject-drop",
                    "pass",
                    "global",
                    "fjord",
                    "compatible",
                    "dns",
                    "block",
                ]
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
                HashMap::new(),
            )
        });
        let raw = node.proxy_name().trim();
        let base = if raw.is_empty() { "Proxy" } else { raw };
        let mut name = base.to_owned();
        if !used.insert(name.to_lowercase()) {
            let n = next.entry(base.to_lowercase()).or_insert(1);
            loop {
                *n += 1;
                name = format!("{base} ({n})");
                if used.insert(name.to_lowercase()) {
                    break;
                }
            }
        }
        if name != node.proxy_name() {
            if node.city == node.proxy_name() {
                node.city = name.clone();
            }
            node.clash_proxy_name = Some(name);
            changed = true;
        }
    }
    changed
}

fn parse_clash_proxies(proxies: &[serde_yaml::Value], profile_id: &str) -> Vec<ServerEntry> {
    let mut out = Vec::with_capacity(proxies.len());
    for (idx, item) in proxies.iter().enumerate() {
        let Some(map) = item.as_mapping() else {
            continue;
        };
        let name = yaml_str(map, "name").unwrap_or_else(|| format!("Сервер #{}", idx + 1));
        let ptype = yaml_str(map, "type")
            .unwrap_or_else(|| "unknown".into())
            .to_ascii_lowercase();
        let server = yaml_str(map, "server").unwrap_or_default();
        let port = yaml_u16(map, "port").unwrap_or(443);
        if server.is_empty() {
            continue;
        }
        let raw_node_yaml = serde_yaml::to_string(item).ok();
        let proto_label = match ptype.as_str() {
            "vless" => "VLESS",
            "hysteria2" | "hy2" => "Hysteria2",
            "ss" | "shadowsocks" => "Shadowsocks",
            "trojan" => "Trojan",
            "vmess" => "VMess",
            "tuic" => "TUIC",
            "wireguard" => "WireGuard",
            _ => "Proxy",
        };
        let (flag_code, country) = infer_flag_and_country(&name);
        out.push(ServerEntry {
            id: format!("{profile_id}-n{idx}"),
            profile_id: profile_id.to_string(),
            city: name.clone(),
            country: country.to_string(),
            flag_code: flag_code.to_string(),
            protocol: proto_label.to_string(),
            favorite: idx < 6,
            latency_ms: None,
            ping_history: Default::default(),
            interface_name: format!("rvpn{}", idx % 100),
            local_ip: "10.77.1.1".into(),
            peer_ip: "10.77.1.2".into(),
            bind_addr: "127.0.0.1:41401".into(),
            endpoint: format!("{server}:{port}"),
            private_key_file: "fjord-node.key".into(),
            peer_public: String::new(),
            mtu: 1280,
            local_stand_ready: false,
            clash_proxy_name: Some(name),
            raw_clash_yaml: raw_node_yaml,
        });
    }
    normalize_names(&mut out);
    out
}

fn parse_uri_list(text: &str, profile_id: &str) -> Vec<ServerEntry> {
    let mut out = Vec::new();
    for (idx, line) in text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let Some((scheme, rest)) = line.split_once("://") else {
            continue;
        };
        let scheme_l = scheme.to_ascii_lowercase();
        let (main_part, frag) = rest.split_once('#').unwrap_or((rest, ""));
        let name = if frag.is_empty() {
            format!("{} #{}", scheme.to_uppercase(), idx + 1)
        } else {
            percent_decode(frag)
        };

        let yaml_node = match scheme_l.as_str() {
            "vless" => uri_vless_to_yaml(&name, main_part),
            "hysteria2" | "hy2" => uri_hy2_to_yaml(&name, main_part),
            "trojan" => uri_trojan_to_yaml(&name, main_part),
            "ss" => uri_ss_to_yaml(&name, main_part),
            _ => None,
        };
        let Some((proto_label, endpoint, raw_yaml)) = yaml_node else {
            continue;
        };
        let (flag_code, country) = infer_flag_and_country(&name);
        out.push(ServerEntry {
            id: format!("{profile_id}-u{idx}"),
            profile_id: profile_id.to_string(),
            city: name.clone(),
            country: country.to_string(),
            flag_code: flag_code.to_string(),
            protocol: proto_label.to_string(),
            favorite: idx < 6,
            latency_ms: None,
            ping_history: Default::default(),
            interface_name: format!("rvpn{}", idx % 100),
            local_ip: "10.77.1.1".into(),
            peer_ip: "10.77.1.2".into(),
            bind_addr: "127.0.0.1:41401".into(),
            endpoint,
            private_key_file: "fjord-node.key".into(),
            peer_public: String::new(),
            mtu: 1280,
            local_stand_ready: false,
            clash_proxy_name: Some(name),
            raw_clash_yaml: Some(raw_yaml),
        });
    }
    normalize_names(&mut out);
    out
}

fn transport_opts(
    map: &mut serde_yaml::Mapping,
    params: &std::collections::HashMap<String, String>,
) {
    let Some(network) = params.get("type").filter(|s| !s.is_empty() && *s != "tcp") else {
        return;
    };
    map.insert("network".into(), network.clone().into());
    let mut opts = serde_yaml::Mapping::new();
    match network.as_str() {
        "ws" => {
            if let Some(path) = params.get("path") {
                opts.insert("path".into(), path.clone().into());
            }
            if let Some(host) = params.get("host") {
                let mut headers = serde_yaml::Mapping::new();
                headers.insert("Host".into(), host.clone().into());
                opts.insert("headers".into(), serde_yaml::Value::Mapping(headers));
            }
        }
        "grpc" => {
            if let Some(service) = params
                .get("servicename")
                .or_else(|| params.get("service-name"))
            {
                opts.insert("grpc-service-name".into(), service.clone().into());
            }
        }
        _ => return,
    }
    if !opts.is_empty() {
        map.insert(
            format!("{network}-opts").into(),
            serde_yaml::Value::Mapping(opts),
        );
    }
}

fn uri_vless_to_yaml(name: &str, body: &str) -> Option<(&'static str, String, String)> {
    let (auth_host, query) = body.split_once('?').unwrap_or((body, ""));
    let (uuid, host_port) = auth_host.split_once('@')?;
    let (host, port) = split_host_port(host_port, 443)?;
    let params = parse_query(query);
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("type".into(), "vless".into());
    map.insert("server".into(), host.clone().into());
    map.insert("port".into(), (port as u64).into());
    map.insert("uuid".into(), uuid.into());
    map.insert("udp".into(), true.into());
    if let Some(sec) = params.get("security") {
        if sec == "tls" || sec == "reality" {
            map.insert("tls".into(), true.into());
        }
        if sec == "reality" {
            let mut ro = serde_yaml::Mapping::new();
            if let Some(pbk) = params.get("pbk") {
                ro.insert("public-key".into(), pbk.clone().into());
            }
            if let Some(sid) = params.get("sid") {
                ro.insert("short-id".into(), sid.clone().into());
            }
            map.insert("reality-opts".into(), serde_yaml::Value::Mapping(ro));
        }
    }
    if let Some(sni) = params.get("sni") {
        map.insert("servername".into(), sni.clone().into());
    }
    if let Some(fp) = params.get("fp") {
        map.insert("client-fingerprint".into(), fp.clone().into());
    }
    if let Some(flow) = params.get("flow") {
        if !flow.is_empty() {
            map.insert("flow".into(), flow.clone().into());
        }
    }
    transport_opts(&mut map, &params);
    let yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(map)).ok()?;
    Some(("VLESS", format!("{host}:{port}"), yaml))
}

fn uri_hy2_to_yaml(name: &str, body: &str) -> Option<(&'static str, String, String)> {
    let (auth_host, query) = body.split_once('?').unwrap_or((body, ""));
    let (password, host_port) = auth_host.split_once('@')?;
    let host_port = host_port.trim_end_matches('/');
    let (host, port) = split_host_port(host_port, 443)?;
    let params = parse_query(query);
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("type".into(), "hysteria2".into());
    map.insert("server".into(), host.clone().into());
    map.insert("port".into(), (port as u64).into());
    map.insert("password".into(), percent_decode(password).into());
    if let Some(sni) = params.get("sni") {
        map.insert("sni".into(), sni.clone().into());
    }
    for k in ["obfs", "obfs-password"] {
        if let Some(v) = params.get(k) {
            map.insert(k.into(), v.clone().into());
        }
    }
    if params
        .get("insecure")
        .is_some_and(|v| v == "1" || v == "true")
    {
        map.insert("skip-cert-verify".into(), true.into());
    }
    let yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(map)).ok()?;
    Some(("Hysteria2", format!("{host}:{port}"), yaml))
}

fn uri_trojan_to_yaml(name: &str, body: &str) -> Option<(&'static str, String, String)> {
    let (auth_host, query) = body.split_once('?').unwrap_or((body, ""));
    let (password, host_port) = auth_host.split_once('@')?;
    let (host, port) = split_host_port(host_port, 443)?;
    let params = parse_query(query);
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("type".into(), "trojan".into());
    transport_opts(&mut map, &params);
    map.insert("server".into(), host.clone().into());
    map.insert("port".into(), (port as u64).into());
    map.insert("password".into(), percent_decode(password).into());
    if let Some(sni) = params.get("sni") {
        map.insert("sni".into(), sni.clone().into());
    }
    let yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(map)).ok()?;
    Some(("Trojan", format!("{host}:{port}"), yaml))
}

fn uri_ss_to_yaml(name: &str, body: &str) -> Option<(&'static str, String, String)> {
    let (main, _) = body.split_once('?').unwrap_or((body, ""));
    let (cipher_pass, host_port) = if let Some((left, right)) = main.split_once('@') {
        let decoded = decode_maybe_base64(left);
        (decoded, right.to_string())
    } else {
        let decoded = decode_maybe_base64(main);
        let (l, r) = decoded.split_once('@')?;
        (l.to_string(), r.to_string())
    };
    let (cipher, password) = cipher_pass.split_once(':')?;
    let (host, port) = split_host_port(&host_port, 8388)?;
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("type".into(), "ss".into());
    map.insert("server".into(), host.clone().into());
    map.insert("port".into(), (port as u64).into());
    map.insert("cipher".into(), cipher.into());
    map.insert("password".into(), password.into());
    map.insert("udp".into(), true.into());
    let yaml = serde_yaml::to_string(&serde_yaml::Value::Mapping(map)).ok()?;
    Some(("Shadowsocks", format!("{host}:{port}"), yaml))
}

fn decode_maybe_base64(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(&clean) {
            if let Ok(s) = String::from_utf8(bytes) {
                if s.contains("://") || s.contains(':') {
                    return s;
                }
            }
        }
    }
    raw.to_string()
}

fn parse_query(q: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for part in q.split('&') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_host_port(hp: &str, default_port: u16) -> Option<(String, u16)> {
    let hp = hp.trim().trim_end_matches('/');
    let (host, port) = if let Some(rest) = hp.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (
            host,
            if after.is_empty() {
                default_port
            } else {
                after.strip_prefix(':')?.parse().ok()?
            },
        )
    } else if let Some((host, port)) = hp.rsplit_once(':') {
        (host, port.parse().ok()?)
    } else {
        (hp, default_port)
    };
    (!host.is_empty() && port > 0 && !host.contains('/')).then(|| (host.to_owned(), port))
}

fn yaml_str(map: &serde_yaml::Mapping, key: &str) -> Option<String> {
    map.get(serde_yaml::Value::String(key.to_string()))
        .and_then(|v| match v {
            serde_yaml::Value::String(s) => Some(s.clone()),
            serde_yaml::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
}

fn yaml_u16(map: &serde_yaml::Mapping, key: &str) -> Option<u16> {
    map.get(serde_yaml::Value::String(key.to_string()))
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
}

pub fn infer_flag_and_country(name: &str) -> (&'static str, &'static str) {
    let l = name.to_lowercase();
    if name.contains("🇹🇷")
        || l.starts_with("tr ")
        || ["турци", "turkey", "türkiye", "стамбул", "istanbul"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("tr", "Турция");
    }
    if name.contains("🇰🇿")
        || l.starts_with("kz ")
        || ["казахст", "kazakhstan", "алматы", "almaty"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("kz", "Казахстан");
    }
    if name.contains("🇺🇿")
        || l.starts_with("uz ")
        || ["узбек", "uzbekistan", "ташкент", "tashkent"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("uz", "Узбекистан");
    }
    if name.contains("🇺🇦")
        || l.starts_with("ua ")
        || ["украин", "ukraine", "киев", "kyiv"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("ua", "Украина");
    }
    if name.contains("🇸🇬")
        || l.starts_with("sg ")
        || ["сингапур", "singapore"].iter().any(|k| l.contains(*k))
    {
        return ("sg", "Сингапур");
    }
    if name.contains("🇭🇰")
        || l.starts_with("hk ")
        || ["гонконг", "hong kong", "hongkong"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("hk", "Гонконг");
    }
    if name.contains("🇰🇷")
        || l.starts_with("kr ")
        || ["корея", "south korea", "seoul", "сеул"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("kr", "Южная Корея");
    }
    if name.contains("🇦🇪")
        || l.starts_with("ae ")
        || ["эмират", "дубай", "dubai", "uae", "оаэ"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("ae", "ОАЭ");
    }
    if name.contains("🇨🇿")
        || l.starts_with("cz ")
        || ["чехия", "czech", "прага", "prague"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("cz", "Чехия");
    }
    if name.contains("🇪🇸")
        || l.starts_with("es ")
        || ["испан", "spain", "мадрид", "madrid"]
            .iter()
            .any(|k| l.contains(*k))
    {
        return ("es", "Испания");
    }
    if name.contains("🇫🇮")
        || l.contains("финлян")
        || l.contains("хельсин")
        || l.contains("finland")
        || l.contains("helsinki")
    {
        ("fi", "Финляндия")
    } else if name.contains("🇸🇪")
        || l.contains("швец")
        || l.contains("стокгольм")
        || l.contains("sweden")
    {
        ("se", "Швеция")
    } else if name.contains("🇪🇪")
        || l.contains("эстон")
        || l.contains("таллин")
        || l.contains("estonia")
    {
        ("ee", "Эстония")
    } else if name.contains("🇩🇪")
        || l.contains("герман")
        || l.contains("франкфурт")
        || l.contains("germany")
        || l.contains("frankfurt")
    {
        ("de", "Германия")
    } else if name.contains("🇳🇱")
        || l.contains("нидерланд")
        || l.contains("амстердам")
        || l.contains("netherlands")
        || l.contains("holland")
    {
        ("nl", "Нидерланды")
    } else if name.contains("🇵🇱")
        || l.contains("польш")
        || l.contains("варшав")
        || l.contains("poland")
    {
        ("pl", "Польша")
    } else if name.contains("🇫🇷")
        || l.contains("франц")
        || l.contains("париж")
        || l.contains("france")
    {
        ("fr", "Франция")
    } else if name.contains("🇯🇵")
        || l.contains("япон")
        || l.contains("токио")
        || l.contains("japan")
        || l.contains("tokyo")
    {
        ("jp", "Япония")
    } else if name.contains("🇮🇹")
        || l.contains("итал")
        || l.contains("милан")
        || l.contains("italy")
    {
        ("it", "Италия")
    } else if name.contains("🇦🇹")
        || l.contains("австр")
        || l.contains("вена")
        || l.contains("austria")
    {
        ("at", "Австрия")
    } else if name.contains("🇱🇻")
        || l.contains("латв")
        || l.contains("рига")
        || l.contains("latvia")
    {
        ("lv", "Латвия")
    } else if name.contains("🇧🇪")
        || l.contains("бельг")
        || l.contains("брюссел")
        || l.contains("belgium")
    {
        ("be", "Бельгия")
    } else if name.contains("🇺🇸")
        || l.contains("сша")
        || l.contains("usa")
        || l.contains("united states")
    {
        ("us", "США")
    } else if name.contains("🇨🇦") || l.contains("канад") || l.contains("canada") {
        ("ca", "Канада")
    } else if name.contains("🇳🇴") || l.contains("норвег") || l.contains("norway") {
        ("no", "Норвегия")
    } else if name.contains("🇷🇺")
        || l.contains("росс")
        || l.contains("москв")
        || l.contains("russia")
        || l.starts_with("ru ")
    {
        ("ru", "Россия")
    } else if name.contains("🇬🇧")
        || l.contains("великобр")
        || l.contains("лондон")
        || l.contains("uk ")
    {
        ("gb", "Великобритания")
    } else if name.contains("🇨🇭") || l.contains("швейцар") || l.contains("switzerland")
    {
        ("ch", "Швейцария")
    } else {
        ("local", "Сервер подписки")
    }
}

async fn http_get_follow_raw(
    start_url: &str,
    max_redirects: usize,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let mut url = start_url.split('#').next().unwrap_or(start_url).to_string();
    for _ in 0..=max_redirects {
        let was_https = url.starts_with("https://");
        let (status, headers, body) = http_get_once(&url).await?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some((_, loc)) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            {
                let loc = loc.trim().split('#').next().unwrap_or("");
                let next_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                    loc.to_string()
                } else {
                    let origin = extract_origin(&url).unwrap_or_default();
                    if loc.starts_with('/') {
                        format!("{origin}{loc}")
                    } else {
                        format!("{origin}/{loc}")
                    }
                };
                if was_https && next_url.starts_with("http://") {
                    return Err("отклонён небезопасный редирект с HTTPS на HTTP".into());
                }
                url = next_url;
                continue;
            }
        }
        return Ok((status, headers, body));
    }
    Err("слишком много перенаправлений при загрузке".into())
}

async fn http_get_follow(
    start_url: &str,
    max_redirects: usize,
) -> Result<(Vec<(String, String)>, Vec<u8>), String> {
    let (status, headers, body) = http_get_follow_raw(start_url, max_redirects).await?;
    if !(200..300).contains(&status) {
        return Err(format!("сервер подписки вернул HTTP {status}"));
    }
    Ok((headers, body))
}

async fn http_get_once(url: &str) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("неподдерживаемая схема URL".into());
    };

    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = split_host_port(authority, default_port)
        .ok_or_else(|| "некорректный хост в URL".to_string())?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: clash.meta\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
    );

    let tcp = connect_maybe_via_sysproxy(&host, port, https).await?;

    let raw = if https {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| "некорректный SNI хоста".to_string())?;
        let mut tls = time::timeout(FETCH_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "таймаут TLS-рукопожатия".to_string())?
            .map_err(|e| format!("ошибка TLS: {e}"))?;
        time::timeout(FETCH_TIMEOUT, tls.write_all(req.as_bytes()))
            .await
            .map_err(|_| "таймаут отправки запроса".to_string())?
            .map_err(|e| e.to_string())?;
        read_bounded(&mut tls).await?
    } else {
        let mut tcp = tcp;
        time::timeout(FETCH_TIMEOUT, tcp.write_all(req.as_bytes()))
            .await
            .map_err(|_| "таймаут отправки запроса".to_string())?
            .map_err(|e| e.to_string())?;
        read_bounded(&mut tcp).await?
    };

    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("некорректный HTTP-ответ сервера подписки".into());
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut is_gzip = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            if kt.eq_ignore_ascii_case("content-encoding")
                && vt.to_ascii_lowercase().contains("gzip")
            {
                is_gzip = true;
            }
            headers.push((kt.to_string(), vt.to_string()));
        }
    }

    let mut body = if is_chunked {
        decode_chunked(&raw[split + 4..])
    } else {
        raw[split + 4..].to_vec()
    };

    if is_gzip {
        body = decode_gzip(&body, MAX_SUB_BYTES)?;
    }

    Ok((status, headers, body))
}

fn decode_gzip(body: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut dec = GzDecoder::new(body).take(limit as u64 + 1);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| format!("Ошибка распаковки gzip: {e}"))?;
    if out.len() > limit {
        return Err(format!("Распакованный ответ превышает {limit} байт"));
    }
    Ok(out)
}

async fn connect_maybe_via_sysproxy(
    host: &str,
    port: u16,
    https: bool,
) -> Result<TcpStream, String> {
    // 1. Пробуем прямое подключение (быстрый таймаут 6 с, если есть системный прокси).
    let sys_proxy = read_windows_system_proxy();
    let direct_timeout = if sys_proxy.is_some() {
        Duration::from_secs(5)
    } else {
        FETCH_TIMEOUT
    };

    if let Ok(Ok(stream)) = time::timeout(direct_timeout, TcpStream::connect((host, port))).await {
        return Ok(stream);
    }

    // 2. Если прямое подключение не прошло и в Windows включён системный прокси (например, Clash Verge) —
    //    используем HTTP CONNECT через него.
    if let Some(proxy_hp) = sys_proxy {
        if https {
            if let Ok(stream) = connect_via_http_proxy(&proxy_hp, host, port).await {
                return Ok(stream);
            }
        }
    }

    Err(format!("не удалось подключиться к {host}:{port}"))
}

async fn connect_via_http_proxy(
    proxy_hp: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    let mut tcp = time::timeout(FETCH_TIMEOUT, TcpStream::connect(proxy_hp))
        .await
        .map_err(|_| "таймаут системного прокси".to_string())?
        .map_err(|e| e.to_string())?;
    let req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nUser-Agent: clash.meta\r\n\r\n"
    );
    time::timeout(FETCH_TIMEOUT, tcp.write_all(req.as_bytes()))
        .await
        .map_err(|_| "таймаут CONNECT".to_string())?
        .map_err(|e| e.to_string())?;
    let header = time::timeout(FETCH_TIMEOUT, async {
        let mut bytes = Vec::with_capacity(512);
        // Consume exactly the CONNECT headers, preserving subsequent tunnel bytes.
        while bytes.len() < 16384 {
            bytes.push(tcp.read_u8().await?);
            if bytes.ends_with(b"\r\n\r\n") {
                return Ok::<_, std::io::Error>(bytes);
            }
        }
        Err(std::io::Error::other("Слишком большой заголовок CONNECT"))
    })
    .await
    .map_err(|_| "таймаут ответа прокси".to_string())?
    .map_err(|e| e.to_string())?;
    if String::from_utf8_lossy(&header)
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        == Some("200")
    {
        Ok(tcp)
    } else {
        Err("прокси отклонил CONNECT".into())
    }
}

#[cfg(windows)]
fn read_windows_system_proxy() -> Option<String> {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        .ok()?;
    let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
    if enabled == 0 {
        return None;
    }
    let server: String = key.get_value("ProxyServer").ok()?;
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Формат может быть "127.0.0.1:7897" или "http=127.0.0.1:7897;https=127.0.0.1:7897"
    if let Some(hp) = trimmed.split(';').find_map(|p| p.strip_prefix("https=")) {
        Some(hp.trim().to_string())
    } else if let Some(hp) = trimmed.split(';').find_map(|p| p.strip_prefix("http=")) {
        Some(hp.trim().to_string())
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(not(windows))]
fn read_windows_system_proxy() -> Option<String> {
    None
}

async fn read_bounded<S: AsyncReadExt + Unpin>(stream: &mut S) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(16384);
    let mut buf = [0u8; 8192];
    loop {
        let n = time::timeout(FETCH_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| "таймаут чтения подписки".to_string())?
            .map_err(|e| format!("ошибка чтения: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len() + n > MAX_SUB_BYTES {
            return Err("размер подписки превышает лимит 8 МБ".into());
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn extract_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let auth = rest.split('/').next()?;
    Some(auth.split(':').next().unwrap_or(auth))
}

fn extract_origin(url: &str) -> Option<String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https://", r)
    } else {
        let r = url.strip_prefix("http://")?;
        ("http://", r)
    };
    let auth = rest.split('/').next()?;
    Some(format!("{scheme}{auth}"))
}

fn fmt_gb(bytes: u64) -> String {
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gb >= 1024.0 {
        format!("{:.2} ТБ", gb / 1024.0)
    } else {
        format!("{:.1} ГБ", gb)
    }
}

fn fmt_unix_date(ts: u64) -> String {
    // Преобразование UNIX timestamp в YYYY-MM-DD (алгоритм Howard Hinnant, без chrono).
    let z = (ts / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_userinfo_and_clash_yaml() {
        let info = SubInfo::parse_header(
            "upload=10737418240; download=223338299392; total=4189150224384; expire=1804809600",
        );
        let s = info.summary();
        assert!(s.contains("ГБ"));
        assert!(s.contains("ТБ"));
        assert!(s.contains("2027-03-12"));

        let sample = r#"
proxies:
  - name: "🇫🇮 Финляндия #2 | Hysteria2"
    type: hysteria2
    server: fi.example.com
    port: 443
    password: secret
  - name: "🇳🇱 Нидерланды #3"
    type: vless
    server: nl.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
"#;
        let val: serde_yaml::Value = serde_yaml::from_str(sample).unwrap();
        let list = parse_clash_proxies(val["proxies"].as_sequence().unwrap(), "sub1");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].protocol, "Hysteria2");
        assert_eq!(list[0].flag_code, "fi");
        assert_eq!(list[1].protocol, "VLESS");
        assert_eq!(list[1].flag_code, "nl");
    }

    #[test]
    fn gzip_enforces_expanded_size() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"example").unwrap();
        let data = enc.finish().unwrap();
        assert_eq!(decode_gzip(&data, 7).unwrap().as_slice(), b"example");
        assert!(decode_gzip(&data, 6).is_err());
    }

    #[tokio::test]
    async fn fragmented_connect_preserves_tunnel_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut query = Vec::new();
            while !query.ends_with(b"\r\n\r\n") {
                query.push(stream.read_u8().await.unwrap());
            }
            stream.write_all(b"HTTP/1.1 2").await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            stream.write_all(b"00 OK\r\n\r\nX").await.unwrap();
        });
        let mut stream = connect_via_http_proxy(&addr, "demo.invalid", 443)
            .await
            .unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'X');
        server.await.unwrap();
    }

    #[test]
    fn uri_transport_and_selector_names() {
        let nodes=parse_uri_list("\u{feff}trojan://a+b%2Bc@demo.invalid:1234/?type=ws&path=%2Fstream&host=edge.invalid#DIRECT\nvless://uuid@demo.invalid:845/?type=grpc&serviceName=test#node\nhy2://key@demo.invalid:987/?obfs=salamander&obfs-password=x+y#node","a");
        assert_eq!(nodes.len(), 3);
        assert_ne!(nodes[0].proxy_name(), "DIRECT");
        assert_ne!(nodes[1].proxy_name(), nodes[2].proxy_name());
        let val = |i: usize| {
            serde_yaml::from_str::<serde_yaml::Value>(nodes[i].raw_clash_yaml.as_ref().unwrap())
                .unwrap()
        };
        assert_eq!(val(0)["password"], "a+b+c");
        assert_eq!(val(0)["port"].as_u64(), Some(1234));
        assert_eq!(val(0)["ws-opts"]["path"], "/stream");
        assert_eq!(val(1)["grpc-opts"]["grpc-service-name"], "test");
        assert_eq!(val(2)["obfs-password"], "x+y");
        assert!(split_host_port("x:oops", 443).is_none());
    }

    #[test]
    fn parses_uri_list_vless_hy2_ss() {
        let uris = "hysteria2://pass@de.example.com:8443?sni=de.example.com#%F0%9F%87%A9%F0%9F%87%AA%20Germany\nss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#Poland\n";
        let list = parse_uri_list(uris, "sub2");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].protocol, "Hysteria2");
        assert_eq!(list[0].flag_code, "de");
        assert_eq!(list[1].protocol, "Shadowsocks");
        assert_eq!(list[1].flag_code, "pl");
    }
}
