//! Менеджер сетевых ядер Fjord VPN:
//! - `mihomo` (Clash Meta — основное рекомендуемое ядро, `cores/mihomo.exe` или `Clash Verge/verge-mihomo.exe`)
//! - `clash-rs` (Rust — лёгкое вторичное ядро, `cores/clash-rs.exe`)
//!
//! Собирает рабочий YAML-конфиг с вшитыми правилами раздельного туннелирования из вкладки
//! «Приложения» и поднимает единый Clash REST Controller API (`127.0.0.1:19091`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::process::{Child, Command};

use crate::store::{CoreEngine, RoutePolicy, RoutingConfig, ServerEntry};
use crate::sysinfo::ChildJobGuard;

#[derive(Debug, Clone)]
pub struct CoreDiscovery {
    pub clash_rs: Option<PathBuf>,
    pub mihomo: Option<PathBuf>,
}

impl CoreDiscovery {
    pub fn find(data_dir: &Path) -> Self {
        let elevated = crate::sysinfo::is_elevated();
        let mut search_dirs: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                // Cargo puts the test harness one level below the release EXE.
                #[cfg(test)]
                let dir = dir
                    .parent()
                    .filter(|_| dir.ends_with("deps"))
                    .unwrap_or(dir);
                search_dirs.push(dir.join("cores"));
                // target/release/fjord-vpn.exe -> ../../cores (только для dev-сборок в target/)
                if dir.parent().is_some_and(|p| p.ends_with("target")) {
                    if let Some(p1) = dir.parent().and_then(|p| p.parent()) {
                        search_dirs.push(p1.join("cores"));
                    }
                }
            }
        }
        // Под правами администратора (UAC) не доверяем пользовательским/относительным каталогам.
        if !elevated {
            search_dirs.push(data_dir.join("cores"));
        }

        let clash_rs = find_first(&search_dirs, &["clash-rs.exe", "clash-rs"]);
        let mut mihomo = find_first(&search_dirs, &["mihomo.exe", "verge-mihomo.exe", "mihomo"]);

        #[cfg(windows)]
        if mihomo.is_none() {
            let mut cv_dirs = vec![
                PathBuf::from(r"C:\Program Files\Clash Verge"),
                PathBuf::from(r"C:\Program Files (x86)\Clash Verge"),
            ];
            if !elevated {
                if let Ok(la) = std::env::var("LOCALAPPDATA") {
                    cv_dirs.push(PathBuf::from(&la).join("Programs").join("Clash Verge"));
                    cv_dirs.push(PathBuf::from(&la).join("Clash Verge"));
                }
            }
            mihomo = find_first(&cv_dirs, &["verge-mihomo.exe", "mihomo.exe"]);
        }

        Self { clash_rs, mihomo }
    }

    pub fn path_for(&self, engine: CoreEngine) -> Option<&Path> {
        match engine {
            CoreEngine::ClashRs => self.clash_rs.as_deref(),
            CoreEngine::Mihomo => self.mihomo.as_deref(),
        }
    }

    pub fn status_summary(&self) -> String {
        let fmt = |name: &str, p: &Option<PathBuf>| -> String {
            match p {
                Some(path) => format!(
                    "{name}: найден ({})",
                    path.file_name().and_then(|n| n.to_str()).unwrap_or("exe")
                ),
                None => format!("{name}: не найден в cores/"),
            }
        };
        format!(
            "{}  ·  {}",
            fmt("mihomo", &self.mihomo),
            fmt("clash-rs", &self.clash_rs),
        )
    }
}

fn find_first(dirs: &[PathBuf], names: &[&str]) -> Option<PathBuf> {
    for d in dirs {
        for n in names {
            let candidate = d.join(n);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Генерирует рабочий YAML-конфиг для `mihomo` / `clash-rs` с единым селектором `FJORD`
/// и вшитыми правилами раздельного туннелирования из вкладки «Приложения».
#[allow(clippy::too_many_arguments)]
pub fn build_clash_runtime_yaml(
    servers: &[ServerEntry],
    selected_proxy_name: &str,
    routing: &RoutingConfig,
    mixed_port: u16,
    controller_port: u16,
    secret: &str,
    enable_tun: bool,
    clash_mode: &str,
    mihomo_profile: Option<&serde_yaml::Value>,
) -> Result<String, String> {
    let mut proxy_vals: Vec<serde_yaml::Value> = Vec::new();
    let mut proxy_names: Vec<serde_yaml::Value> = Vec::new();

    for srv in servers {
        if let Some(raw) = &srv.raw_clash_yaml {
            if let Ok(mut val) = serde_yaml::from_str::<serde_yaml::Value>(raw) {
                if let Some(map) = val.as_mapping_mut() {
                    let pname = srv.proxy_name().to_string();
                    map.insert("name".into(), pname.clone().into());
                    proxy_names.push(pname.into());
                    proxy_vals.push(val);
                }
            }
        }
    }

    if proxy_vals.is_empty() {
        return Err(
            "в активном профиле нет серверов. Импортируйте URL подписки во вкладке «Профили»."
                .into(),
        );
    }

    // Ставим выбранный сервер первым в группе FJORD, чтобы он сразу стал активным по умолчанию.
    if let Some(pos) = proxy_names
        .iter()
        .position(|v| v.as_str() == Some(selected_proxy_name))
    {
        let chosen = proxy_names.remove(pos);
        proxy_names.insert(0, chosen);
    }
    proxy_names.push("DIRECT".into());

    let mut group = serde_yaml::Mapping::new();
    group.insert("name".into(), "FJORD".into());
    group.insert("type".into(), "select".into());
    group.insert("proxies".into(), serde_yaml::Value::Sequence(proxy_names));

    let mut rules: Vec<serde_yaml::Value> = Vec::new();
    // Only explicit LAN bypasses take precedence over process rules.
    let lan = |cidr: &str| {
        matches!(
            cidr,
            "10.0.0.0/8" | "172.16.0.0/12" | "192.168.0.0/16" | "127.0.0.0/8"
        )
    };
    for (cidr, pol) in &routing.cidr_rules {
        if lan(cidr) && *pol == RoutePolicy::Direct {
            rules.push(format!("IP-CIDR,{cidr},DIRECT,no-resolve").into());
        }
    }
    for app in &routing.applications {
        let safe_name: String = app
            .name
            .trim()
            .chars()
            .filter(|c| !matches!(c, ',' | '\r' | '\n'))
            .collect();
        if safe_name.is_empty() {
            continue;
        }
        let target = match app.route {
            RoutePolicy::Vpn => "FJORD",
            RoutePolicy::Direct => "DIRECT",
        };
        rules.push(format!("PROCESS-NAME,{safe_name},{target}").into());
    }
    for (suffix, pol) in &routing.domain_rules {
        let target = match pol {
            RoutePolicy::Vpn => "FJORD",
            RoutePolicy::Direct => "DIRECT",
        };
        let clean = suffix.trim_start_matches('.');
        if !clean.is_empty() && !clean.contains([',', '\r', '\n']) {
            rules.push(format!("DOMAIN-SUFFIX,{clean},{target}").into());
        }
    }
    for (cidr, pol) in &routing.cidr_rules {
        if lan(cidr) && *pol == RoutePolicy::Direct {
            continue;
        }
        let target = match pol {
            RoutePolicy::Vpn => "FJORD",
            RoutePolicy::Direct => "DIRECT",
        };
        if !cidr.contains([',', '\r', '\n']) {
            rules.push(format!("IP-CIDR,{cidr},{target},no-resolve").into());
        }
    }
    let default_target = match routing.default_route {
        RoutePolicy::Vpn => "FJORD",
        RoutePolicy::Direct => "DIRECT",
    };
    let quic_rule = "AND,((NETWORK,udp),(DST-PORT,443)),REJECT";
    if enable_tun
        && default_target == "FJORD"
        && mihomo_profile
            .and_then(|p| p["rules"].as_sequence())
            .is_some_and(|rules| {
                rules
                    .iter()
                    .filter_map(|r| r.as_str())
                    .any(|r| r.replace(' ', "") == quic_rule)
            })
    {
        rules.push(quic_rule.into());
    }
    rules.push(format!("MATCH,{default_target}").into());

    let mut root = serde_yaml::Mapping::new();
    if mixed_port != 0 {
        root.insert("mixed-port".into(), (mixed_port as u64).into());
        // Clash-rs can bind the mixed proxy to all interfaces despite allow-lan: false.
        if mihomo_profile.is_none() {
            root.insert("bind-address".into(), "127.0.0.1".into());
        }
    }
    root.insert("allow-lan".into(), false.into());
    root.insert("mode".into(), clash_mode.into());
    root.insert("log-level".into(), "warning".into());
    let mihomo = mihomo_profile.is_some();
    let dual_stack = enable_tun && mihomo;
    root.insert("ipv6".into(), dual_stack.into());
    if mihomo {
        root.insert("unified-delay".into(), true.into());
    }
    root.insert(
        "external-controller".into(),
        format!("127.0.0.1:{controller_port}").into(),
    );
    root.insert("secret".into(), secret.into());

    if enable_tun {
        let mut dns = serde_yaml::Mapping::new();
        dns.insert("enable".into(), true.into());
        dns.insert("ipv6".into(), dual_stack.into());
        if dual_stack {
            dns.insert("fake-ip-range6".into(), "2001:2::0/64".into());
        }
        dns.insert("enhanced-mode".into(), "fake-ip".into());
        dns.insert("fake-ip-range".into(), "198.18.0.1/16".into());
        dns.insert(
            "fake-ip-filter".into(),
            serde_yaml::Value::Sequence(vec![
                "*.lan".into(),
                "*.local".into(),
                "+.msftconnecttest.com".into(),
                "+.msftncsi.com".into(),
            ]),
        );
        dns.insert(
            "default-nameserver".into(),
            serde_yaml::Value::Sequence(vec!["1.1.1.1".into(), "8.8.8.8".into()]),
        );
        dns.insert(
            "proxy-server-nameserver".into(),
            serde_yaml::Value::Sequence(vec!["1.1.1.1".into(), "8.8.8.8".into()]),
        );
        dns.insert(
            "nameserver".into(),
            serde_yaml::Value::Sequence(vec!["1.1.1.1".into(), "8.8.8.8".into()]),
        );
        if let Some(profile) = mihomo_profile {
            let source = &profile["dns"];
            for key in [
                "default-nameserver",
                "proxy-server-nameserver",
                "direct-nameserver",
                "nameserver",
                "fake-ip-filter",
            ] {
                if let Some(entries) = source[key].as_sequence() {
                    if !entries.is_empty() && entries.iter().all(|v| v.is_string()) {
                        dns.insert(key.into(), source[key].clone());
                    }
                }
            }
            if let Some(value) = source["use-hosts"].as_bool() {
                dns.insert("use-hosts".into(), value.into());
            }
            if source["respect-rules"].as_bool() == Some(true)
                && source["proxy-server-nameserver"]
                    .as_sequence()
                    .is_some_and(|s| !s.is_empty())
            {
                dns.insert("respect-rules".into(), true.into());
            }
        }
        root.insert("dns".into(), serde_yaml::Value::Mapping(dns));

        let mut tun = serde_yaml::Mapping::new();
        tun.insert("enable".into(), true.into());
        tun.insert("device".into(), "FjordTUN".into());
        tun.insert(
            "stack".into(),
            if mihomo { "system" } else { "mixed" }.into(),
        );
        if mihomo {
            tun.insert("mtu".into(), 1500u64.into());
        }
        tun.insert("auto-route".into(), true.into());
        tun.insert("auto-detect-interface".into(), true.into());
        tun.insert("strict-route".into(), false.into());
        tun.insert(
            "dns-hijack".into(),
            serde_yaml::Value::Sequence(vec!["any:53".into(), "tcp://any:53".into()]),
        );
        root.insert("tun".into(), serde_yaml::Value::Mapping(tun));
    }

    root.insert("proxies".into(), serde_yaml::Value::Sequence(proxy_vals));
    root.insert(
        "proxy-groups".into(),
        serde_yaml::Value::Sequence(vec![serde_yaml::Value::Mapping(group)]),
    );
    root.insert("rules".into(), serde_yaml::Value::Sequence(rules));

    serde_yaml::to_string(&serde_yaml::Value::Mapping(root))
        .map_err(|e| format!("ошибка генерации Clash YAML: {e}"))
}

/// Запускает внешнее ядро (`mihomo` / `clash-rs`) без всплывающего окна консоли
/// и привязывает его к Windows Job Object (`KILL_ON_JOB_CLOSE`).
pub fn spawn_external_core(
    engine: CoreEngine,
    binary: &Path,
    data_dir: &Path,
    config_text: &str,
    enable_tun: bool,
) -> Result<(Child, PathBuf, Option<ChildJobGuard>), String> {
    let runtime_dir = data_dir.join("runtime");
    fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("не удалось создать каталог runtime: {e}"))?;

    if enable_tun && cfg!(windows) {
        ensure_wintun_in_runtime(&runtime_dir, binary)?;
    }

    let cfg_path = runtime_dir.join("clash-config.yaml");
    fs::write(&cfg_path, config_text)
        .map_err(|e| format!("не удалось записать рабочий конфиг: {e}"))?;

    let mut cmd = Command::new(binary);
    cmd.current_dir(&runtime_dir);
    match engine {
        CoreEngine::ClashRs => {
            cmd.arg("-d").arg(&runtime_dir).arg("-c").arg(&cfg_path);
        }
        CoreEngine::Mihomo => {
            cmd.arg("-d").arg(&runtime_dir).arg("-f").arg(&cfg_path);
        }
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("не удалось запустить {}: {e}", binary.display()))?;

    #[cfg(windows)]
    let job = child.raw_handle().and_then(ChildJobGuard::attach_child);
    #[cfg(not(windows))]
    let job = None;

    Ok((child, cfg_path, job))
}

fn ensure_wintun_in_runtime(runtime_dir: &Path, binary: &Path) -> Result<(), String> {
    let dst = runtime_dir.join("wintun.dll");
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
            candidates.push(dir.join("cores/wintun.dll"));
            if dir.parent().is_some_and(|p| p.ends_with("target")) {
                candidates.push(dir.join("../../cores/wintun.dll"));
            }
        }
    }
    if let Some(dir) = binary.parent() {
        candidates.push(dir.join("wintun.dll"));
    }
    let Some(src) = candidates.into_iter().find(|p| p.is_file()) else {
        return Ok(());
    };
    let bytes = fs::read(&src).map_err(|e| format!("{}: {e}", src.display()))?;
    if bytes.is_empty() {
        return Err(format!("Пустой файл {}", src.display()));
    }
    if fs::read(&dst).is_ok_and(|old| old == bytes) {
        return Ok(());
    }
    let tmp = runtime_dir.join("wintun.dll.tmp");
    fs::write(&tmp, bytes)
        .and_then(|_| fs::rename(&tmp, &dst))
        .map_err(|e| {
            format!(
                "Не удалось обновить {} из {}: {e}",
                dst.display(),
                src.display()
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::AppState;

    fn sample_server() -> ServerEntry {
        ServerEntry {
            id: "fi-hy2".into(),
            profile_id: "sub-1".into(),
            city: "Финляндия | Hysteria2".into(),
            country: "Финляндия".into(),
            flag_code: "fi".into(),
            protocol: "Hysteria2".into(),
            favorite: true,
            latency_ms: None,
            ping_history: Default::default(),
            interface_name: String::new(),
            local_ip: String::new(),
            peer_ip: String::new(),
            bind_addr: String::new(),
            endpoint: "fi.example.com:443".into(),
            private_key_file: String::new(),
            peer_public: String::new(),
            mtu: 1280,
            local_stand_ready: false,
            clash_proxy_name: Some("Финляндия | Hysteria2".into()),
            raw_clash_yaml: Some(
                "name: \"Финляндия | Hysteria2\"\ntype: hysteria2\nserver: fi.example.com\nport: 443\npassword: p\n"
                    .into(),
            ),
        }
    }

    #[test]
    #[ignore = "requires FJORD_TEST_MIHOMO and FJORD_TEST_PROFILE"]
    fn validate_mihomo_tun_with_profile_dns() {
        let profile: serde_yaml::Value = serde_yaml::from_str(
            &fs::read_to_string(std::env::var_os("FJORD_TEST_PROFILE").unwrap()).unwrap(),
        )
        .unwrap();
        let state = AppState::default();
        let mut node = sample_server();
        node.clash_proxy_name = Some("fixture".into());
        node.raw_clash_yaml =
            Some("name: fixture\ntype: socks5\nserver: 127.0.0.1\nport: 1080".into());
        let yaml = build_clash_runtime_yaml(
            &[node],
            "fixture",
            &state.routing,
            17890,
            19091,
            "fixture",
            true,
            "rule",
            Some(&profile),
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("fjord-config-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("config.yaml");
        fs::write(&path, yaml).unwrap();
        let result = std::process::Command::new(std::env::var_os("FJORD_TEST_MIHOMO").unwrap())
            .arg("-t")
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(&path)
            .output();
        fs::remove_file(path).unwrap();
        let _ = fs::remove_dir(&dir);
        assert!(
            result.unwrap().status.success(),
            "Mihomo rejected TUN config"
        );
    }

    #[test]
    fn generates_clash_yaml_with_app_rules_and_tun() {
        let st = AppState {
            servers: vec![sample_server()],
            ..Default::default()
        };

        let yaml = build_clash_runtime_yaml(
            &st.servers,
            "Финляндия | Hysteria2",
            &st.routing,
            17890,
            19091,
            "tok123",
            false,
            "rule",
            None,
        )
        .unwrap();
        assert!(
            yaml.find("IP-CIDR,192.168.0.0/16,DIRECT").unwrap()
                < yaml.find("PROCESS-NAME,firefox.exe,FJORD").unwrap()
        );
        assert!(yaml.contains("PROCESS-NAME,steam.exe,DIRECT"));
        assert!(yaml.contains("127.0.0.1:19091"));
        let disabled: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(disabled["bind-address"], "127.0.0.1");
        assert_eq!(disabled["allow-lan"], false);
        assert!(disabled.get("tun").is_none());

        let profile = serde_yaml::from_str("dns:\n  nameserver: [https://1.1.1.1/dns-query]\n  listen: 0.0.0.0:5353\nrules:\n  - AND,((NETWORK,udp),(DST-PORT,443)),REJECT\n  - MATCH,DIRECT").unwrap();
        let enabled = build_clash_runtime_yaml(
            &st.servers,
            st.servers[0].proxy_name(),
            &st.routing,
            17890,
            19091,
            "tok123",
            true,
            "rule",
            Some(&profile),
        )
        .unwrap();
        let config: serde_yaml::Value = serde_yaml::from_str(&enabled).unwrap();
        assert_eq!(config["tun"]["device"], "FjordTUN");
        assert_eq!(config["tun"]["auto-route"], true);
        assert_eq!(config["dns"]["enable"], true);
        assert_eq!(config["dns"]["nameserver"][0], "https://1.1.1.1/dns-query");
        assert!(config["dns"].get("listen").is_none());
        assert_eq!(config["tun"]["stack"], "system");
        assert_eq!(config["ipv6"], true);
        assert!(enabled.contains("(DST-PORT,443)),REJECT"));
        assert!(!enabled.contains("MATCH,DIRECT"));
    }
}
