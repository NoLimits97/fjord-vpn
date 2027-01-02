//! Хранилище профилей (URL-подписок), серверов, избранного, настроек ядер (`mihomo` / `clash-rs`)
//! и правил раздельного туннелирования.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub enum CoreEngine {
    /// clash-rs (Rust) — лёгкое Rust-ядро с Clash YAML.
    ClashRs,
    /// mihomo (Clash Meta) — основное рекомендуемое ядро со 100% совместимостью подписок и TUN.
    #[default]
    Mihomo,
}

impl<'de> Deserialize<'de> for CoreEngine {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "ClashRs" => Ok(CoreEngine::ClashRs),
            // Старые значения ("SingBox", "RustVpn") безопасно мигрируют на Mihomo.
            _ => Ok(CoreEngine::Mihomo),
        }
    }
}

impl CoreEngine {
    pub fn label(self) -> &'static str {
        match self {
            CoreEngine::ClashRs => "clash-rs (Rust)",
            CoreEngine::Mihomo => "mihomo (Clash Meta)",
        }
    }

    pub fn index(self) -> i32 {
        match self {
            CoreEngine::ClashRs => 0,
            CoreEngine::Mihomo => 1,
        }
    }

    pub fn from_index(idx: i32) -> Self {
        if idx == 0 {
            CoreEngine::ClashRs
        } else {
            CoreEngine::Mihomo
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RoutePolicy {
    #[default]
    Direct,
    Vpn,
}

impl RoutePolicy {
    pub fn as_yaml(self) -> &'static str {
        match self {
            RoutePolicy::Direct => "direct",
            RoutePolicy::Vpn => "vpn",
        }
    }

    pub fn index(self) -> i32 {
        match self {
            RoutePolicy::Direct => 0,
            RoutePolicy::Vpn => 1,
        }
    }

    pub fn from_index(idx: i32) -> Self {
        if idx == 1 {
            RoutePolicy::Vpn
        } else {
            RoutePolicy::Direct
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRule {
    pub name: String,
    pub route: RoutePolicy,
}

/// Именованный профиль правил: снимок маршрута по умолчанию и правил приложений.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RulePreset {
    pub id: String,
    pub name: String,
    pub default_route: RoutePolicy,
    pub applications: Vec<AppRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub default_route: RoutePolicy,
    pub applications: Vec<AppRule>,
    pub domain_rules: Vec<(String, RoutePolicy)>,
    pub cidr_rules: Vec<(String, RoutePolicy)>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_route: RoutePolicy::Vpn,
            applications: vec![
                AppRule {
                    name: "firefox.exe".into(),
                    route: RoutePolicy::Vpn,
                },
                AppRule {
                    name: "Discord.exe".into(),
                    route: RoutePolicy::Vpn,
                },
                AppRule {
                    name: "steam.exe".into(),
                    route: RoutePolicy::Direct,
                },
                AppRule {
                    name: "Unity Hub.exe".into(),
                    route: RoutePolicy::Direct,
                },
                AppRule {
                    name: "Telegram.exe".into(),
                    route: RoutePolicy::Vpn,
                },
            ],
            domain_rules: vec![
                (".local".into(), RoutePolicy::Direct),
                (".lan".into(), RoutePolicy::Direct),
            ],
            cidr_rules: vec![
                ("192.168.0.0/16".into(), RoutePolicy::Direct),
                ("10.0.0.0/8".into(), RoutePolicy::Direct),
            ],
        }
    }
}

impl RoutingConfig {
    /// Генерирует Clash-подобный YAML конфиг раздельного туннелирования.
    pub fn to_yaml(&self) -> String {
        // JSON string literals are also valid quoted YAML scalars.
        let quote = |s: &str| serde_json::to_string(s).expect("serializing a string");
        let mut out = String::with_capacity(512);
        out.push_str("# Fjord VPN · Конфигурация раздельного туннелирования\n");
        out.push_str("# Автоматически вшивается в рабочий конфиг mihomo / clash-rs\n");
        out.push_str("routing:\n");
        out.push_str(&format!("  default: {}\n\n", self.default_route.as_yaml()));
        out.push_str(if self.applications.is_empty() {
            "  applications: []\n"
        } else {
            "  applications:\n"
        });
        for app in &self.applications {
            out.push_str(&format!(
                "    - name: {}\n      route: {}\n",
                quote(&app.name),
                app.route.as_yaml()
            ));
        }
        if !self.domain_rules.is_empty() {
            out.push_str("\n  domains:\n");
            for (suffix, pol) in &self.domain_rules {
                out.push_str(&format!(
                    "    - suffix: {}\n      route: {}\n",
                    quote(suffix),
                    pol.as_yaml()
                ));
            }
        }
        if !self.cidr_rules.is_empty() {
            out.push_str("\n  cidrs:\n");
            for (cidr, pol) in &self.cidr_rules {
                out.push_str(&format!(
                    "    - cidr: {}\n      route: {}\n",
                    quote(cidr),
                    pol.as_yaml()
                ));
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub userinfo_summary: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub quota_used_bytes: u64,
    #[serde(default)]
    pub quota_total_bytes: u64,
    #[serde(default)]
    pub expires_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PingHistory {
    pub last_valid_ms: Option<u32>,
    pub checked_at_unix: u64,
    pub consecutive_failures: u32,
    pub error: Option<String>,
    pub needs_recheck: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEntry {
    pub id: String,
    pub profile_id: String,
    pub city: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub flag_code: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub favorite: bool,
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub ping_history: PingHistory,
    #[serde(default)]
    pub interface_name: String,
    #[serde(default)]
    pub local_ip: String,
    #[serde(default)]
    pub peer_ip: String,
    #[serde(default)]
    pub bind_addr: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub private_key_file: String,
    #[serde(default)]
    pub peer_public: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub local_stand_ready: bool,
    /// Точное имя прокси-узла внутри Clash YAML (для `PUT /proxies/FJORD` и `/delay`).
    #[serde(default)]
    pub clash_proxy_name: Option<String>,
    /// Исходный YAML-объект узла из подписки (lossless passthrough в mihomo / clash-rs).
    #[serde(default)]
    pub raw_clash_yaml: Option<String>,
}

fn default_mtu() -> u16 {
    1280
}

impl ServerEntry {
    pub fn record_probe(&mut self, result: &Result<u32, crate::clash_api::DelayError>) {
        use crate::clash_api::DelayError;
        let h = &mut self.ping_history;
        h.checked_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        h.last_valid_ms = self.latency_ms.or(h.last_valid_ms);
        h.needs_recheck = matches!(result, Err(DelayError::Recheck));
        match result {
            Ok(ms) => {
                self.latency_ms = Some(*ms);
                h.last_valid_ms = Some(*ms);
                h.error = None;
                h.consecutive_failures = 0;
            }
            Err(e) => {
                h.error = Some(e.to_string());
                if !h.needs_recheck {
                    h.consecutive_failures = h.consecutive_failures.saturating_add(1);
                }
                self.latency_ms = None;
            }
        }
    }

    pub fn ping_display(&self) -> i32 {
        if self.ping_history.needs_recheck {
            -4
        } else if self.ping_history.error.is_some() {
            -3
        } else {
            self.latency_ms.map_or(-1, |ms| ms as i32)
        }
    }

    pub fn proxy_name(&self) -> &str {
        self.clash_proxy_name.as_deref().unwrap_or(&self.city)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RouteMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl RouteMode {
    pub fn as_clash(self) -> &'static str {
        match self {
            RouteMode::Rule => "rule",
            RouteMode::Global => "global",
            RouteMode::Direct => "direct",
        }
    }

    pub fn index(self) -> i32 {
        match self {
            RouteMode::Rule => 0,
            RouteMode::Global => 1,
            RouteMode::Direct => 2,
        }
    }

    pub fn from_index(i: i32) -> Self {
        match i {
            1 => RouteMode::Global,
            2 => RouteMode::Direct,
            _ => RouteMode::Rule,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub dark_theme: bool,
    pub list_view: bool,
    pub prefer_favs_on_all_ping: bool,
    pub auto_sort_after_ping: bool,
    #[serde(default)]
    pub core_engine: CoreEngine,
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub enable_tun: bool,
    #[serde(default)]
    pub block_during_tun_recovery: bool,
    #[serde(default)]
    pub keep_connections_on_switch: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default = "default_controller_port")]
    pub controller_port: u16,
    #[serde(default)]
    pub language_en: bool,
    #[serde(default)]
    pub large_font: bool,
    /// Устаревший дискретный масштаб (0/1/2), используется для миграции в ui_scale_pct.
    #[serde(default)]
    pub ui_scale: Option<u8>,
    /// Плавный масштаб интерфейса в процентах: 85..=130 (шаг 5).
    #[serde(default)]
    pub ui_scale_pct: Option<u16>,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub route_mode: RouteMode,
    #[serde(default = "default_gh_repo")]
    pub github_repo: String,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub include_beta_updates: bool,
    #[serde(default)]
    pub grid_density: i32,
    #[serde(default)]
    pub system_theme: bool,
}

fn default_true() -> bool {
    true
}

fn default_gh_repo() -> String {
    "NoLimits97/fjord-vpn".into()
}

fn default_mixed_port() -> u16 {
    17890
}

fn default_controller_port() -> u16 {
    19091
}

impl Settings {
    pub fn effective_ui_scale_pct(&self) -> i32 {
        if let Some(pct) = self.ui_scale_pct {
            return (pct as i32).clamp(85, 130);
        }
        match self.ui_scale {
            Some(0) => 90,
            Some(2) => 110,
            Some(_) => 100,
            None => {
                if self.large_font {
                    110
                } else {
                    100
                }
            }
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark_theme: true,
            list_view: false,
            prefer_favs_on_all_ping: true,
            auto_sort_after_ping: false,
            core_engine: CoreEngine::Mihomo,
            system_proxy: false,
            enable_tun: false,
            block_during_tun_recovery: false,
            keep_connections_on_switch: false,
            mixed_port: default_mixed_port(),
            controller_port: default_controller_port(),
            language_en: false,
            large_font: false,
            ui_scale: None,
            ui_scale_pct: Some(100),
            minimize_to_tray: true,
            route_mode: RouteMode::Rule,
            github_repo: default_gh_repo(),
            auto_check_updates: true,
            include_beta_updates: false,
            grid_density: 0,
            system_theme: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppState {
    #[serde(default)]
    pub custom_sites: Vec<String>,
    #[serde(default)]
    pub active_profile_id: String,
    #[serde(default)]
    pub active_server_id: String,
    #[serde(default)]
    pub last_server_by_profile: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub profiles: Vec<ProfileEntry>,
    #[serde(default)]
    pub servers: Vec<ServerEntry>,
    #[serde(default)]
    pub routing: RoutingConfig,
    /// Именованные пресеты профилей правил (работа/дом и т.п.).
    #[serde(default)]
    pub rule_presets: Vec<RulePreset>,
    /// Id пресета, применённого последним; пусто, если правила менялись вручную.
    #[serde(default)]
    pub active_rule_preset_id: String,
    #[serde(default)]
    pub settings: Settings,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PresetError {
    Empty,
    TooLong,
    Duplicate,
    Missing,
}

impl AppState {
    /// An empty id creates a snapshot. Renaming never captures the current rules.
    pub fn save_preset(&mut self, id: &str, raw: &str) -> Result<(), PresetError> {
        let name = raw.trim();
        if name.is_empty() {
            return Err(PresetError::Empty);
        }
        if name.chars().count() > 40 {
            return Err(PresetError::TooLong);
        }
        let key = name.to_lowercase();
        if self
            .rule_presets
            .iter()
            .any(|p| p.id != id && p.name.to_lowercase() == key)
        {
            return Err(PresetError::Duplicate);
        }
        if !id.is_empty() {
            let preset = self
                .rule_presets
                .iter_mut()
                .find(|p| p.id == id)
                .ok_or(PresetError::Missing)?;
            preset.name = name.to_owned();
            return Ok(());
        }
        let mut stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut id = format!("preset-{stamp}");
        while self.rule_presets.iter().any(|p| p.id == id) {
            stamp += 1;
            id = format!("preset-{stamp}");
        }
        self.rule_presets.push(RulePreset {
            id: id.clone(),
            name: name.to_owned(),
            default_route: self.routing.default_route,
            applications: self.routing.applications.clone(),
        });
        self.active_rule_preset_id = id;
        Ok(())
    }

    pub fn delete_preset(&mut self, id: &str) -> Option<String> {
        let index = self.rule_presets.iter().position(|p| p.id == id)?;
        if self.active_rule_preset_id == id {
            self.active_rule_preset_id.clear();
        }
        Some(self.rule_presets.remove(index).name)
    }

    pub fn apply_preset(&mut self, id: &str) -> Option<String> {
        if id.is_empty() || id == self.active_rule_preset_id {
            return None;
        }
        let preset = self.rule_presets.iter().find(|p| p.id == id)?;
        self.routing.default_route = preset.default_route;
        self.routing.applications.clone_from(&preset.applications);
        self.active_rule_preset_id.clone_from(&preset.id);
        Some(preset.name.clone())
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("FjordVPN");
        }
    }
    #[cfg(not(windows))]
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config").join("fjord-vpn");
        }
    }
    PathBuf::from("fjord-data")
}

/// Serialize and flush off the GUI thread. At most one extra snapshot waits
/// behind the in-flight write. New settings must not drop a pending rules export.
pub struct StateWriter {
    pending: std::sync::Arc<std::sync::Mutex<Option<(AppState, bool)>>>,
    wake: Option<std::sync::mpsc::SyncSender<()>>,
    results: std::sync::mpsc::Receiver<Option<String>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl StateWriter {
    pub fn start(dir: PathBuf) -> std::io::Result<Self> {
        let pending = std::sync::Arc::new(std::sync::Mutex::new(None::<(AppState, bool)>));
        let queue = pending.clone();
        let (wake, rx) = std::sync::mpsc::sync_channel(1);
        let (tx, results) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("fjord-settings".into())
            .spawn(move || {
                let store = Store::new(dir);
                let mut export_needed = false;
                while rx.recv().is_ok() {
                    let item = queue.lock().unwrap().take();
                    if let Some((state, rules)) = item {
                        export_needed |= rules;
                        let result = if export_needed {
                            store.save(&state)
                        } else {
                            store.save_state_only(&state)
                        };
                        if result.is_ok() {
                            export_needed = false;
                        }
                        let _ = tx.send(result.err().map(|e| e.to_string()));
                    }
                }
            })?;
        Ok(Self {
            pending,
            wake: Some(wake),
            results,
            worker: Some(worker),
        })
    }
    pub fn submit(&self, state: &AppState, rules: bool) -> bool {
        let snapshot = state.clone();
        {
            let mut p = self.pending.lock().unwrap();
            let export = rules || p.as_ref().is_some_and(|(_, r)| *r);
            *p = Some((snapshot, export));
        }
        !matches!(
            self.wake.as_ref().unwrap().try_send(()),
            Err(std::sync::mpsc::TrySendError::Disconnected(_))
        )
    }
    pub fn latest_result(&self) -> Option<Option<String>> {
        self.results.try_iter().last()
    }
}

impl Drop for StateWriter {
    fn drop(&mut self) {
        drop(self.wake.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn routing_yaml_path(&self) -> PathBuf {
        self.dir.join("routing.yaml")
    }

    pub fn routing_json_path(&self) -> PathBuf {
        self.dir.join("routing.json")
    }

    pub fn profile_raw_yaml_path(&self, profile_id: &str) -> PathBuf {
        let safe: String = profile_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        self.dir.join(format!("profile_{safe}.yaml"))
    }

    pub fn save_profile_raw_yaml(&self, profile_id: &str, yaml: &str) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        atomic_write(&self.profile_raw_yaml_path(profile_id), yaml.as_bytes())
    }

    pub fn remove_profile_raw_yaml(&self, profile_id: &str) {
        let _ = fs::remove_file(self.profile_raw_yaml_path(profile_id));
    }

    #[cfg(test)]
    pub fn load(&self) -> AppState {
        self.load_with_warning().0
    }

    /// Loads the primary state, falling back to the last known-good backup.
    pub fn load_with_warning(&self) -> (AppState, Option<String>) {
        let mut migrated = false;
        let path = self.state_path();
        let mut warning = None;
        let read = |file: &Path| -> std::io::Result<AppState> {
            let bytes = fs::read(file)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        };
        let mut state = match read(&path) {
            Ok(state) => state,
            Err(e) => {
                let backup = path.with_extension("json.bak");
                match read(&backup) {
                    Ok(state)=>{
                        warning=Some(format!("Восстановлены настройки из state.json.bak. Ошибка state.json — {e}"));
                        state
                    }
                    Err(b) if e.kind()==std::io::ErrorKind::NotFound && b.kind()==std::io::ErrorKind::NotFound=>AppState::default(),
                    Err(b)=>return (AppState::default(),Some(format!("Ошибка state.json ({e}) и резервной копии ({b}). Исходные данные будут сохранены отдельно."))),
                }
            }
        };

        // Match legacy IDs, never the displayed subscription name.
        let before_profiles = state.profiles.len();
        let demo_ids: Vec<String> =
            state
                .profiles
                .iter()
                .filter(|p| {
                    p.source_url.is_empty()
                        && (p.id == "personal"
                            || (p.id == "work"
                                && state.servers.iter().filter(|s| s.profile_id == p.id).all(
                                    |s| {
                                        matches!(
                                            s.id.as_str(),
                                            "work-fra" | "work-ams" | "work-sto" | "work-loc"
                                        )
                                    },
                                )))
                })
                .map(|p| p.id.clone())
                .collect();
        if !demo_ids.is_empty() {
            state.profiles.retain(|p| !demo_ids.contains(&p.id));
            state.servers.retain(|s| !demo_ids.contains(&s.profile_id));
            state
                .last_server_by_profile
                .retain(|id, _| !demo_ids.contains(id));
            if state.profiles.len() != before_profiles {
                migrated = true;
            }
        }

        if !state
            .profiles
            .iter()
            .any(|p| p.id == state.active_profile_id)
        {
            let next = state
                .profiles
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_default();
            if state.active_profile_id != next {
                state.active_profile_id = next;
                migrated = true;
            }
        }
        if !state
            .servers
            .iter()
            .any(|s| s.id == state.active_server_id && s.profile_id == state.active_profile_id)
        {
            let next = state
                .servers
                .iter()
                .find(|s| s.profile_id == state.active_profile_id)
                .map(|s| s.id.clone())
                .unwrap_or_default();
            if state.active_server_id != next {
                state.active_server_id = next;
                migrated = true;
            }
        }
        migrated |= crate::subscription::normalize_names(&mut state.servers);
        for s in &mut state.servers {
            if (s.flag_code.is_empty() || s.flag_code == "local") && s.clash_proxy_name.is_some() {
                let (fc, country) = crate::subscription::infer_flag_and_country(&s.city);
                if fc != "local" {
                    s.flag_code = fc.to_string();
                    s.country = country.into();
                    migrated = true;
                }
            }
        }
        if migrated {
            if let Err(e) = self.save(&state) {
                warning = Some(format!("Не удалось сохранить обновлённые настройки: {e}"));
            }
        }
        (state, warning)
    }

    /// Атомарно сохраняет `state.json` (через `.tmp` + `rename`).
    pub fn save_state_only(&self, state: &AppState) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let json = serde_json::to_string_pretty(state)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        atomic_write(&self.state_path(), json.as_bytes())
    }

    /// Атомарно сохраняет `state.json`, `routing.yaml` и `routing.json`.
    pub fn save(&self, state: &AppState) -> std::io::Result<()> {
        self.save_state_only(state)?;
        atomic_write(
            &self.routing_yaml_path(),
            state.routing.to_yaml().as_bytes(),
        )?;
        let routing_json = serde_json::to_string_pretty(&state.routing)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        atomic_write(&self.routing_json_path(), routing_json.as_bytes())?;
        Ok(())
    }
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut last_error = None;
    for _ in 0..16 {
        let nonce = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), nonce));
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            if path.file_name().is_some_and(|n| n == "state.json") {
                match fs::read(path) {
                    Ok(previous) if serde_json::from_slice::<AppState>(&previous).is_ok() => {
                        atomic_write(&path.with_extension("json.bak"), &previous)?;
                    }
                    Ok(damaged) => {
                        // Never overwrite the original bytes, even when both copies fail to parse.
                        let stamp = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos();
                        atomic_write(
                            &path.with_extension(format!("json.damaged-{stamp}")),
                            &damaged,
                        )?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            // std::fs::rename replaces an existing file on Windows too. Do not unlink it first.
            for delay in [10, 25, 50, 100] {
                match fs::rename(&tmp_path, path) {
                    Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                        std::thread::sleep(std::time::Duration::from_millis(delay))
                    }
                    done => return done,
                }
            }
            fs::rename(&tmp_path, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        return result;
    }
    Err(last_error
        .unwrap_or_else(|| std::io::Error::other("could not allocate unique temporary file")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retaining_connections_is_opt_in() {
        let mut profile = serde_json::to_value(Settings::default()).unwrap();
        assert_eq!(profile["keep_connections_on_switch"], false);
        profile
            .as_object_mut()
            .unwrap()
            .remove("keep_connections_on_switch");
        let legacy: Settings = serde_json::from_value(profile.clone()).unwrap();
        assert!(!legacy.keep_connections_on_switch);
        profile["keep_connections_on_switch"] = true.into();
        assert!(
            serde_json::from_value::<Settings>(profile)
                .unwrap()
                .keep_connections_on_switch
        );
    }

    #[test]
    fn legacy_work_is_removed_but_real_work_subscriptions_survive() {
        let dir = scratch_dir("demo-migration");
        let store = Store::new(dir.clone());
        let empty = store.load_with_warning().0;
        assert!(empty.profiles.is_empty() && empty.servers.is_empty());
        let mut state: AppState = serde_json::from_value(serde_json::json!({
            "active_profile_id":"work", "active_server_id":"work-fra",
            "profiles":[{"id":"work","name":"Работа"},{"id":"sub","name":"Работа","source_url":"https://example.org"}],
            "servers":[{"profile_id":"work","city":"Demo","id":"work-fra"},{"profile_id":"sub","city":"Real","id":"real"}],
            "last_server_by_profile":{"work":"work-fra","sub":"real"},
            "custom_sites":["https://example.org/"]
        })).unwrap();
        store.save_state_only(&state).unwrap();
        let clean = store.load_with_warning().0;
        assert_eq!((clean.profiles.len(), clean.servers.len()), (1, 1));
        assert_eq!(clean.active_profile_id, "sub");
        assert_eq!(clean.active_server_id, "real");
        assert_eq!(clean.custom_sites, state.custom_sites);
        assert!(!clean.last_server_by_profile.contains_key("work"));
        state.profiles[0].source_url = "https://example.org/work".into();
        store.save_state_only(&state).unwrap();
        assert_eq!(store.load_with_warning().0.profiles.len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn backup_and_invalid_state_survive_writes() {
        let dir = scratch_dir("recover");
        let store = Store::new(dir.clone());
        let mut old = AppState::default();
        old.settings.language_en = true;
        store.save_state_only(&old).unwrap();
        store.save_state_only(&AppState::default()).unwrap();
        fs::write(store.state_path(), b"{broken").unwrap();
        let (restored, warning) = store.load_with_warning();
        assert!(warning.is_some() && restored.settings.language_en);
        store.save_state_only(&restored).unwrap();
        assert!(dir.read_dir().unwrap().flatten().any(|e| e
            .file_name()
            .to_string_lossy()
            .contains(".damaged-")
            && fs::read(e.path()).unwrap() == b"{broken"));
        fs::remove_dir_all(dir).unwrap();
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fjord-store-{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn preset_names_trim_and_compare_in_both_languages() {
        let mut s = AppState::default();
        assert_eq!(s.save_preset("", "  "), Err(PresetError::Empty));
        assert_eq!(
            s.save_preset("", &"Я".repeat(41)),
            Err(PresetError::TooLong)
        );
        s.save_preset("", " Дом ").unwrap();
        let home = s.active_rule_preset_id.clone();
        assert_eq!(s.rule_presets[0].name, "Дом");
        assert_eq!(s.save_preset("", "дОМ"), Err(PresetError::Duplicate));
        s.save_preset(&home, "ДОМ").unwrap();
        s.save_preset("", "Work").unwrap();
        assert_eq!(s.save_preset(&home, " work "), Err(PresetError::Duplicate));
        assert_eq!(s.save_preset("unknown", "Test"), Err(PresetError::Missing));
        assert_eq!(s.rule_presets[0].name, "ДОМ");
        assert_eq!(s.rule_presets.len(), 2);
        s.save_preset(&home, &"Я".repeat(40)).unwrap();
    }

    #[test]
    fn preset_rename_and_delete_preserve_routing_across_restarts() {
        let dir = scratch_dir("presets");
        let store = Store::new(dir.clone());
        let mut s: AppState = serde_json::from_str("{}").unwrap();
        let original = s.routing.to_yaml();
        s.save_preset("", "Home").unwrap();
        let home = s.active_rule_preset_id.clone();
        s.routing.applications.clear();
        s.routing.default_route = RoutePolicy::Direct;
        s.save_preset("", "Work").unwrap();
        let work = s.active_rule_preset_id.clone();
        s.save_preset(&home, "Дом").unwrap();
        assert_eq!(s.active_rule_preset_id, work);
        store.save(&s).unwrap();
        let mut s = store.load();
        assert_eq!(s.apply_preset(&home).as_deref(), Some("Дом"));
        assert_eq!(s.routing.to_yaml(), original);
        assert!(s.apply_preset(&home).is_none());
        assert_eq!(s.delete_preset(&work).as_deref(), Some("Work"));
        assert_eq!(s.active_rule_preset_id, home);
        assert!(s.apply_preset(&work).is_none());
        assert_eq!(s.delete_preset(&home).as_deref(), Some("Дом"));
        assert!(s.delete_preset(&home).is_none());
        store.save(&s).unwrap();
        let s = store.load();
        assert!(s.active_rule_preset_id.is_empty() && s.rule_presets.is_empty());
        assert_eq!(s.routing.to_yaml(), original);
        assert_eq!(
            fs::read_to_string(store.routing_yaml_path()).unwrap(),
            original
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn queued_updates_flush_on_exit_and_keep_rules() {
        let dir = scratch_dir("queue");
        let store = Store::new(dir.clone());
        let writer = StateWriter::start(dir.clone()).unwrap();
        let mut state = AppState::default();
        for n in 0..20 {
            state.settings.grid_density = n % 3;
            state.settings.list_view = n == 19;
            assert!(writer.submit(&state, n == 0));
        }
        drop(writer);
        assert!(store.load().settings.list_view);
        assert!(store.routing_yaml_path().exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_roundtrip_and_yaml_export() {
        let dir = scratch_dir("roundtrip");
        let store = Store::new(dir.clone());
        let mut state = store.load();

        state.routing.applications.push(AppRule {
            name: "code.exe".into(),
            route: RoutePolicy::Vpn,
        });
        store.save(&state).unwrap();

        let yaml = fs::read_to_string(store.routing_yaml_path()).unwrap();
        assert!(yaml.contains("name: \"code.exe\""));
        assert!(yaml.contains("route: vpn"));

        let reloaded = store.load();
        assert!(reloaded
            .routing
            .applications
            .iter()
            .any(|a| a.name == "code.exe" && a.route == RoutePolicy::Vpn));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_fields_do_not_discard_profiles_and_yaml_roundtrips() {
        let mut state:AppState=serde_json::from_str(r#"{"profiles":[{"id":"a","name":"One"}],"settings":{"dark_theme":false},"routing":{"applications":[]}}"#).unwrap();
        assert_eq!(state.profiles.len(), 1);
        assert!(!state.settings.dark_theme);
        assert_eq!(state.settings.mixed_port, 17890);
        assert_eq!(state.routing.default_route, RoutePolicy::Vpn);
        let name = "# weird: 'a'.exe";
        state.routing.applications.push(AppRule {
            name: name.into(),
            route: RoutePolicy::Direct,
        });
        let yaml: serde_yaml::Value = serde_yaml::from_str(&state.routing.to_yaml()).unwrap();
        assert_eq!(yaml["routing"]["applications"][0]["name"], name);
    }

    #[test]
    fn legacy_core_engines_migrate_to_mihomo() {
        let sb: CoreEngine = serde_json::from_str("\"SingBox\"").unwrap();
        let wg: CoreEngine = serde_json::from_str("\"RustVpn\"").unwrap();
        let cr: CoreEngine = serde_json::from_str("\"ClashRs\"").unwrap();
        assert_eq!(sb, CoreEngine::Mihomo);
        assert_eq!(wg, CoreEngine::Mihomo);
        assert_eq!(cr, CoreEngine::ClashRs);
    }
}
