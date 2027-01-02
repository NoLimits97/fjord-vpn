#![deny(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod chart;
mod clash_api;
mod core_manager;
#[cfg(test)]
mod qa;
mod recovery_block;
mod service;
mod store;
mod subscription;
mod sysinfo;
mod sysproxy;
mod tray;
mod updater;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::core_manager::CoreDiscovery;
use crate::service::{ConnState, ServiceCmd, TelemetrySnapshot, UiEvent};
use crate::store::{
    default_data_dir, AppRule, AppState, CoreEngine, ProfileEntry, RouteMode, RoutePolicy,
    ServerEntry, Store,
};
use crate::sysinfo::RunningProcess;

slint::include_modules!();

const MAX_LOGS: usize = 300;
const PAGE_STEP: usize = 60;

const SITES: [(&str, &str, &str); 10] = [
    ("ChatGPT Web", "chatgpt.com", "/"),
    ("Claude.ai", "claude.ai", "/"),
    ("Gemini", "gemini.google.com", "/"),
    ("YouTube", "www.youtube.com", "/"),
    ("Discord", "discord.com", "/"),
    ("GitHub", "github.com", "/"),
    ("Spotify", "open.spotify.com", "/"),
    ("Netflix", "www.netflix.com", "/"),
    ("Claude.com", "claude.com", "/"),
    ("Google ID", "accounts.google.com", "/"),
];

type SiteResult = Result<(u16, u32), String>;

fn site_label(result: &SiteResult, en: bool) -> String {
    match result {
        Ok((code, ms)) => format!("{code} · {ms} {}", if en { "ms" } else { "мс" }),
        Err(e) if e.starts_with("таймаут") => if en { "timeout" } else { "таймаут" }.into(),
        Err(e) if e.starts_with("Маршрут") || e.starts_with("Адаптер") => {
            if en { "route" } else { "маршрут" }.into()
        }
        Err(e) => ["DNS", "TCP", "CONNECT", "TLS", "HTTP"]
            .into_iter()
            .find(|stage| e.contains(stage))
            .unwrap_or(if en { "error" } else { "сбой" })
            .into(),
    }
}

fn site_flags(proxy: &SiteResult, tun: Option<&SiteResult>) -> (bool, bool) {
    let success = |r: &SiteResult| matches!(r, Ok((200..=399, _)));
    (
        success(proxy) && tun.is_none_or(success),
        proxy.is_err() && tun.is_none_or(Result::is_err),
    )
}

struct Site {
    name: String,
    host: String,
    path: String,
}

impl Site {
    fn parse(input: &str) -> Option<Self> {
        let input = input.trim();
        if input.is_empty()
            || input.len() > 2048
            || input.contains(['\\', '\r', '\n', '\t'])
            || input.starts_with('/')
        {
            return None;
        }
        let mut u = if input.contains("://") {
            url::Url::parse(input).ok()?
        } else {
            url::Url::parse(&format!("https://{input}")).ok()?
        };
        if u.scheme() != "https"
            || u.port().is_some()
            || !u.username().is_empty()
            || u.password().is_some()
        {
            return None;
        }
        u.set_fragment(None);
        let host = u.host_str()?.to_owned();
        if !host.contains('.')
            || host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return None;
        }
        let path = u[url::Position::BeforePath..].to_string();
        let name = format!("{}{}", host, u.path().trim_end_matches('/'));
        Some(Self { name, host, path })
    }

    fn url(&self) -> String {
        format!("https://{}{}", self.host, self.path)
    }
}

fn site_list(custom: &[String]) -> Vec<Site> {
    let mut list: Vec<_> = SITES
        .iter()
        .map(|&(name, host, path)| Site {
            name: name.into(),
            host: host.into(),
            path: path.into(),
        })
        .collect();
    for site in custom.iter().filter_map(|s| Site::parse(s)) {
        if !list
            .iter()
            .any(|s| s.host == site.host && s.path == site.path)
        {
            list.push(site);
        }
    }
    list
}

#[derive(Default)]
struct SiteStatus {
    warning: bool,
    checking: bool,
    status: String,
    ok: bool,
    failed: bool,
}

fn reconcile<T: Clone + PartialEq + 'static>(model: &VecModel<T>, items: Vec<T>) {
    while model.row_count() > items.len() {
        model.remove(model.row_count() - 1);
    }
    for (i, item) in items.into_iter().enumerate() {
        match model.row_data(i) {
            None => model.push(item),
            Some(old) if old != item => model.set_row_data(i, item),
            _ => {}
        }
    }
}

#[derive(Default)]
struct ServerModels {
    list: Rc<VecModel<ServerItem>>,
    grid: Rc<VecModel<ServerGridRow>>,
    quick: Rc<VecModel<ServerItem>>,
    live: Rc<VecModel<LiveConnectionItem>>,
    sites: Rc<VecModel<SiteCheckItem>>,
}

impl ServerModels {
    fn update_latency(&self, id: &str, ms: i32) {
        for model in [&self.list, &self.quick] {
            for i in 0..model.row_count() {
                let Some(mut item) = model.row_data(i) else {
                    continue;
                };
                if item.id.as_str() != id {
                    continue;
                }
                item.latency_ms = ms;
                model.set_row_data(i, item);
                break;
            }
        }
        for i in 0..self.grid.row_count() {
            let Some(mut row) = self.grid.row_data(i) else {
                continue;
            };
            let mut changed = false;
            for cell in [
                &mut row.c0,
                &mut row.c1,
                &mut row.c2,
                &mut row.c3,
                &mut row.c4,
                &mut row.c5,
            ] {
                if cell.valid && cell.id.as_str() == id {
                    cell.latency_ms = ms;
                    changed = true;
                }
            }
            if changed {
                self.grid.set_row_data(i, row);
                break;
            }
        }
    }
}

fn ping_value(result: &Result<u32, clash_api::DelayError>) -> i32 {
    match result {
        Ok(ms) => *ms as i32,
        Err(clash_api::DelayError::Recheck) => -4,
        Err(_) => -3,
    }
}

/// Keep the original proxy name for the controller and filtering.
fn display_server_city(raw: &str, flag_code: &str) -> String {
    let mut name = raw.trim();
    if flag_code != "local"
        && name
            .chars()
            .take(2)
            .filter(|c| ('\u{1F1E6}'..='\u{1F1FF}').contains(c))
            .count()
            == 2
    {
        name = &name[8..];
    }
    let clean = name.trim_start_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\u{FE0F}'
                    | '\u{200D}'
                    | '🎮'
                    | '⚡'
                    | '⭐'
                    | '🌟'
                    | '🚀'
                    | '🔥'
                    | '✨'
                    | '💎'
                    | '·'
                    | '|'
                    | '-'
            )
    });
    if clean.is_empty() {
        raw.to_owned()
    } else {
        clean.to_owned()
    }
}

fn tooltip_text(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

fn country_label(node: &ServerEntry, en: bool) -> &str {
    if !en {
        return &node.country;
    }
    match node.flag_code.as_str() {
        "fi" => "Finland",
        "se" => "Sweden",
        "ee" => "Estonia",
        "de" => "Germany",
        "nl" => "Netherlands",
        "pl" => "Poland",
        "fr" => "France",
        "jp" => "Japan",
        "it" => "Italy",
        "at" => "Austria",
        "lv" => "Latvia",
        "be" => "Belgium",
        "us" => "United States",
        "ca" => "Canada",
        "no" => "Norway",
        "ru" => "Russia",
        "gb" => "United Kingdom",
        "ch" => "Switzerland",
        "tr" => "Türkiye",
        "kz" => "Kazakhstan",
        "uz" => "Uzbekistan",
        "ua" => "Ukraine",
        "sg" => "Singapore",
        "hk" => "Hong Kong",
        "kr" => "South Korea",
        "ae" => "United Arab Emirates",
        "cz" => "Czechia",
        "es" => "Spain",
        "local" => "Subscription server",
        _ => &node.country,
    }
}

fn reconcile_subscription(
    state: &mut AppState,
    profile: &str,
    mut incoming: Vec<ServerEntry>,
    refresh: bool,
) -> Option<String> {
    let mut kept = None;
    if refresh {
        let selected = if state.active_profile_id == profile {
            Some(&state.active_server_id)
        } else {
            state.last_server_by_profile.get(profile)
        };
        let by_name: HashMap<_, _> = state
            .servers
            .iter()
            .filter(|s| s.profile_id == profile)
            .map(|s| (s.proxy_name(), s))
            .collect();
        let key = |s: &ServerEntry| (s.protocol.clone(), s.endpoint.clone());
        let mut unique = HashMap::new();
        for old in by_name.values() {
            unique
                .entry(key(old))
                .and_modify(|v| *v = None)
                .or_insert(Some(*old));
        }
        let mut counts = HashMap::new();
        for s in &incoming {
            *counts.entry(key(s)).or_insert(0usize) += 1;
        }
        for s in &mut incoming {
            let k = key(s);
            let old = by_name.get(s.proxy_name()).copied().or_else(|| {
                if k.1.is_empty() || counts[&k] != 1 {
                    return None;
                }
                unique.get(&k).copied().flatten()
            });
            s.favorite = old.is_some_and(|o| o.favorite);
            if let Some(o) = old {
                if o.endpoint == s.endpoint && o.protocol == s.protocol {
                    s.latency_ms = o.latency_ms;
                    s.ping_history = o.ping_history.clone();
                }
                if selected == Some(&o.id) {
                    kept = Some(s.id.clone());
                }
            }
        }
    }
    let chosen = kept.or_else(|| incoming.first().map(|n| n.id.clone()));
    if let Some(id) = &chosen {
        state
            .last_server_by_profile
            .insert(profile.to_owned(), id.clone());
    }
    state.servers.retain(|s| s.profile_id != profile);
    state.servers.extend(incoming);
    chosen
}

fn protocol_matches(s: &ServerEntry, filter: i32) -> bool {
    let name = match filter {
        1 => "Hysteria2",
        2 => "VLESS",
        3 => "Shadowsocks",
        5 => "Trojan",
        _ => return true,
    };
    s.protocol.eq_ignore_ascii_case(name)
}

fn quota_info(p: &ProfileEntry, en: bool) -> (i32, String) {
    let mut parts = Vec::new();
    let percent = if p.quota_total_bytes > 0 {
        let n = (u128::from(p.quota_used_bytes) * 100 / u128::from(p.quota_total_bytes)).min(100)
            as i32;
        parts.push(if en {
            format!("{n}% used")
        } else {
            format!("Использовано {n}%")
        });
        n
    } else {
        -1
    };
    if p.expires_unix > 0 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let days = p.expires_unix.saturating_sub(now).div_ceil(86400);
        parts.push(match (days, en) {
            (0, true) => "Expired".into(),
            (0, false) => "Срок истёк".into(),
            (1, true) => "1 day left".into(),
            (_, true) => format!("{days} days left"),
            (_, false) => format!("Осталось {days} дн."),
        });
    }
    (percent, parts.join(" · "))
}

type Backend = tokio::sync::mpsc::UnboundedSender<ServiceCmd>;

struct Controller {
    models: ServerModels,
    // Update numbers immediately and batch the more expensive model reordering.
    order_dirty: bool,
    last_order: std::time::Instant,
    measurements: HashMap<String, Result<u32, clash_api::DelayError>>,
    ping_generation: u64,
    pinging: bool,
    store: Store,
    state: AppState,
    discovery: CoreDiscovery,
    is_admin: bool,
    has_tray: bool,
    rules_pending: bool,
    pending_server: Option<String>,
    switch_request: u64,
    pending_proxy: Option<bool>,
    save_error: RefCell<Option<String>>,
    writer: Option<store::StateWriter>,
    update_info: Option<updater::UpdateInfo>,
    telemetry: TelemetrySnapshot,
    logs: VecDeque<String>,
    ping_busy: HashSet<String>,
    ping_status: String,
    search: String,
    sort_mode: i32,
    proto_filter: i32,
    grid_cols: usize,
    current_page: i32,
    visible_limit: usize,
    toast: String,
    import_busy: bool,
    site_statuses: Vec<SiteStatus>,
    sites: Vec<Site>,
    site_generation: u64,
    all_processes: Vec<RunningProcess>,
    proc_filter: String,
    update_busy: bool,
    update_downloading: bool,
    update_checked_ok: bool,
    update_status: String,
    update_available: bool,
    update_url: String,
}

impl Controller {
    fn new(store: Store, has_tray: bool) -> Self {
        let (mut state, warning) = store.load_with_warning();
        state.settings.github_repo = "NoLimits97/fjord-vpn".to_owned();
        if state.settings.system_theme {
            state.settings.dark_theme =
                sysinfo::windows_dark().unwrap_or(state.settings.dark_theme);
        }
        let en = state.settings.language_en;
        let discovery = CoreDiscovery::find(store.dir());
        let is_admin = sysinfo::is_elevated();
        let mut logs = VecDeque::with_capacity(MAX_LOGS);
        logs.push_front(format!(
            "{} · Fjord VPN v{} запущен · {}",
            now_hms(),
            updater::CURRENT_VERSION,
            discovery.status_summary()
        ));
        let sites = site_list(&state.custom_sites);
        let site_statuses = sites
            .iter()
            .map(|_| SiteStatus {
                status: if state.settings.language_en {
                    "Click to test".into()
                } else {
                    "Проверить".into()
                },
                ok: false,
                warning: false,
                checking: false,
                failed: false,
            })
            .collect();
        Self {
            store,
            state,
            discovery,
            is_admin,
            has_tray,
            rules_pending: false,
            pending_server: None,
            switch_request: 0,
            pending_proxy: None,
            save_error: RefCell::new(None),
            writer: None,
            update_info: None,
            telemetry: TelemetrySnapshot::default(),
            logs,
            models: ServerModels::default(),
            measurements: HashMap::new(),
            ping_generation: 0,
            pinging: false,
            order_dirty: false,
            last_order: std::time::Instant::now(),
            ping_busy: HashSet::new(),
            ping_status: if en {
                "Run a ping test to measure latency"
            } else {
                "Запустите пинг для замера задержки"
            }
            .into(),
            search: String::new(),
            sort_mode: 0,
            proto_filter: 0,
            grid_cols: 3,
            current_page: 0, // Главная
            visible_limit: PAGE_STEP,
            toast: warning.unwrap_or_default(),
            import_busy: false,
            site_statuses,
            sites,
            site_generation: 0,
            all_processes: Vec::new(),
            proc_filter: String::new(),
            update_busy: false,
            update_downloading: false,
            update_checked_ok: false,
            update_status: String::new(),
            update_available: false,
            update_url: "https://github.com/NoLimits97/fjord-vpn/releases".to_string(),
        }
    }

    fn push_log(&mut self, msg: String) {
        if self.logs.len() >= MAX_LOGS {
            self.logs.pop_back();
        }
        self.logs.push_front(format!("{} · {msg}", now_hms()));
    }

    fn persist(&self, rules: bool) {
        if self
            .writer
            .as_ref()
            .is_some_and(|w| w.submit(&self.state, rules))
        {
            return;
        }
        let result = if rules {
            self.store.save(&self.state)
        } else {
            self.store.save_state_only(&self.state)
        };
        *self.save_error.borrow_mut() = result.err().map(|e| e.to_string());
    }

    fn save(&self) {
        self.persist(true);
    }
    fn save_state(&self) {
        self.persist(false);
    }

    fn is_connecting_or_connected(&self) -> bool {
        matches!(
            self.telemetry.state,
            ConnState::Connected | ConnState::Connecting
        )
    }

    fn active_profile(&self) -> Option<&ProfileEntry> {
        self.state
            .profiles
            .iter()
            .find(|p| p.id == self.state.active_profile_id)
            .or_else(|| self.state.profiles.first())
    }

    fn remember_current(&mut self) {
        if !self.state.active_profile_id.is_empty() && !self.state.active_server_id.is_empty() {
            self.state.last_server_by_profile.insert(
                self.state.active_profile_id.clone(),
                self.state.active_server_id.clone(),
            );
        }
    }

    fn reset_filters(&mut self) {
        self.proto_filter = 0;
        self.search.clear();
        self.ping_status = if self.state.settings.language_en {
            "Run a ping test to measure latency"
        } else {
            "Запустите пинг для замера задержки"
        }
        .into();
    }

    fn switch_profile(&mut self, pid: String) {
        self.state.active_profile_id = pid;
        let old = self
            .state
            .last_server_by_profile
            .get(&self.state.active_profile_id);
        self.state.active_server_id = self
            .state
            .servers
            .iter()
            .filter(|s| s.profile_id == self.state.active_profile_id)
            .min_by_key(|s| old != Some(&s.id))
            .map(|s| s.id.clone())
            .unwrap_or_default();
        self.reset_filters();
        self.visible_limit = PAGE_STEP;
    }

    fn active_server(&self) -> Option<&ServerEntry> {
        self.state
            .servers
            .iter()
            .find(|s| {
                s.id == self.state.active_server_id && s.profile_id == self.state.active_profile_id
            })
            .or_else(|| {
                self.state
                    .servers
                    .iter()
                    .find(|s| s.profile_id == self.state.active_profile_id)
            })
    }

    fn profile_servers(&self) -> Vec<&ServerEntry> {
        self.state
            .servers
            .iter()
            .filter(|s| s.profile_id == self.state.active_profile_id)
            .collect()
    }

    fn effective_engine(&self) -> CoreEngine {
        self.state.settings.core_engine
    }

    fn begin_ping(
        &mut self,
        servers: Vec<ServerEntry>,
        backend: &tokio::sync::mpsc::UnboundedSender<ServiceCmd>,
    ) {
        if self.pinging || servers.is_empty() {
            return;
        }
        self.ping_generation = self.ping_generation.wrapping_add(1);
        self.pinging = true;
        self.order_dirty = false;
        self.last_order = std::time::Instant::now();
        if servers.len() > 1 && self.state.settings.auto_sort_after_ping && self.sort_mode == 0 {
            self.sort_mode = 1;
        }
        self.ping_busy = servers.iter().map(|s| s.id.clone()).collect();
        self.ping_status = if self.state.settings.language_en {
            format!("Checked 0 of {}", servers.len())
        } else {
            format!("Проверено 0 из {}", servers.len())
        };
        let engine = self.effective_engine();
        let use_controller = self.telemetry.state == ConnState::Connected;
        if backend
            .send(ServiceCmd::PingBatch {
                generation: self.ping_generation,
                servers,
                engine,
                data_dir: self.store.dir().to_owned(),
                use_controller,
            })
            .is_err()
        {
            self.finish_ping(Some("Сервис остановлен".into()), 0);
        }
    }

    fn refresh_order_due(&mut self, now: std::time::Instant) -> bool {
        if self.pinging
            && self.order_dirty
            && self.sort_mode == 1
            && now.duration_since(self.last_order) >= std::time::Duration::from_secs(1)
        {
            self.last_order = now;
            self.order_dirty = false;
            return true;
        }
        false
    }

    fn finish_ping(&mut self, reason: Option<String>, total: usize) {
        self.order_dirty = false;
        let en = self.state.settings.language_en;
        use clash_api::DelayError;
        self.pinging = false;
        self.ping_busy.clear();
        let results = std::mem::take(&mut self.measurements);
        let mut counts = std::collections::BTreeMap::new();
        for server in &mut self.state.servers {
            if let Some(value) = results.get(&server.id) {
                let label = match value {
                    Ok(_) => "OK",
                    Err(DelayError::Missing) => "404",
                    Err(DelayError::Unavailable) => "503",
                    Err(DelayError::Timeout) => "504",
                    Err(DelayError::Recheck) => {
                        if en {
                            "Retry"
                        } else {
                            "Повторить"
                        }
                    }
                    _ => {
                        if en {
                            "Other"
                        } else {
                            "Прочие"
                        }
                    }
                };
                *counts.entry(label).or_insert(0usize) += 1;
                server.record_probe(value);
            }
        }
        if total == 1 {
            if let Some(node) = self
                .state
                .servers
                .iter()
                .find(|s| results.contains_key(&s.id))
            {
                let h = &node.ping_history;
                let entry = if en {
                    format!(
                        "{} · last success {} · consecutive failures {}",
                        node.city,
                        h.last_valid_ms.map_or("—".into(), |ms| format!("{ms} ms")),
                        h.consecutive_failures
                    )
                } else {
                    format!(
                        "{} · {} · последний успех: {} · ошибок подряд: {}",
                        node.city,
                        h.error.as_deref().unwrap_or("OK"),
                        h.last_valid_ms.map_or("—".into(), |ms| format!("{ms} мс")),
                        h.consecutive_failures
                    )
                };
                self.push_log(entry);
            }
        }
        let mut status = format!(
            "{} {}/{}",
            reason
                .as_deref()
                .unwrap_or(if self.state.settings.language_en {
                    "Checked"
                } else {
                    "Проверено"
                }),
            results.len(),
            total
        );
        for (key, n) in counts {
            status.push_str(&format!(" · {key} {n}"));
        }
        self.ping_status = status.clone();
        self.push_log(status);
        if reason.is_none() && self.state.settings.auto_sort_after_ping && total > 0 {
            self.sort_mode = 1;
        }
        if !results.is_empty() {
            self.save_state();
        }
    }

    fn cancel_ping(&mut self, backend: &tokio::sync::mpsc::UnboundedSender<ServiceCmd>) {
        if self.pinging {
            let _ = backend.send(ServiceCmd::StopPing);
            self.ping_generation = self.ping_generation.wrapping_add(1);
            self.finish_ping(
                Some("Остановлено".into()),
                self.ping_busy.len() + self.measurements.len(),
            );
        }
    }

    fn sync_logs(&self, ui: &AppWindow) {
        let rows: Vec<SharedString> = self
            .logs
            .iter()
            .map(|l| SharedString::from(l.as_str()))
            .collect();
        ui.set_log_entries(ModelRc::new(VecModel::from(rows)));
    }

    fn tun_requested(&self) -> bool {
        self.state.settings.enable_tun
    }

    fn filtered(&self) -> Vec<&ServerEntry> {
        let query = self.search.trim().to_lowercase();
        let servers = self.profile_servers();
        let has_filter = servers
            .iter()
            .any(|s| protocol_matches(s, self.proto_filter));
        servers
            .into_iter()
            .filter(|s| {
                (self.current_page != 1 || s.favorite)
                    && (!has_filter || protocol_matches(s, self.proto_filter))
                    && (query.is_empty()
                        || s.city.to_lowercase().contains(&query)
                        || s.country.to_lowercase().contains(&query)
                        || country_label(s, true).to_lowercase().contains(&query)
                        || s.protocol.to_lowercase().contains(&query))
            })
            .collect()
    }

    fn current_latency(&self, s: &ServerEntry) -> Option<u32> {
        if self.ping_busy.contains(&s.id) {
            return None;
        }
        let ms = match self.measurements.get(&s.id) {
            Some(Ok(ms)) => *ms,
            Some(Err(_)) => return None,
            None if s.ping_history.error.is_some() || s.ping_history.needs_recheck => return None,
            None => s.latency_ms?,
        };
        (ms > 0).then_some(ms)
    }

    fn best(&self) -> Option<(ServerEntry, u32)> {
        self.filtered()
            .into_iter()
            .filter_map(|s| self.current_latency(s).map(|ms| (s, ms)))
            .min_by_key(|(_, ms)| *ms)
            .map(|(s, ms)| (s.clone(), ms))
    }

    fn select_node(&mut self, srv: ServerEntry, backend: &Backend) {
        if self.state.active_profile_id != srv.profile_id {
            return;
        }
        if self.is_connecting_or_connected() {
            if self.pending_server.as_deref() == Some(srv.id.as_str())
                || (self.pending_server.is_none() && self.state.active_server_id == srv.id)
            {
                return;
            }
            self.switch_request = self.switch_request.wrapping_add(1);
            self.pending_server = Some(srv.id.clone());
            self.toast.clear();
            let target = service::SwitchTarget {
                request: self.switch_request,
                server_id: srv.id.clone(),
                name: srv.proxy_name().to_owned(),
                endpoint: srv.endpoint,
                mtu: srv.mtu,
                keep_connections: self.state.settings.keep_connections_on_switch,
            };
            if backend
                .send(ServiceCmd::SelectExternalProxy(target))
                .is_err()
            {
                self.pending_server = None;
                self.toast = if self.state.settings.language_en {
                    "Could not contact the VPN service."
                } else {
                    "Служба VPN недоступна."
                }
                .into();
            }
        } else {
            self.state.active_server_id = srv.id;
            self.save_state();
            self.connect_current(backend);
        }
    }

    fn accept_telemetry(&mut self, snap: TelemetrySnapshot) -> bool {
        if snap.session_id != self.telemetry.session_id {
            return false;
        }
        let session_changed = self.telemetry.state != snap.state
            || self.telemetry.server_id != snap.server_id
            || self.telemetry.route_mode != snap.route_mode
            || self.telemetry.tun_active != snap.tun_active;
        if session_changed {
            self.clear_sites();
        }
        let mut state_changed = session_changed
            || self.telemetry.tun_recovery != snap.tun_recovery
            || self.telemetry.ipv6_bypass != snap.ipv6_bypass
            || self.telemetry.handshake_ok != snap.handshake_ok
            || self.telemetry.system_proxy_active != snap.system_proxy_active
            || self.telemetry.last_rtt_ms != snap.last_rtt_ms;
        if snap.state == ConnState::Connected {
            // Only commit a selection confirmed by this session's controller.
            let changed = self.state.active_server_id != snap.server_id
                || self.state.settings.route_mode != snap.route_mode
                || self.state.settings.system_proxy != snap.system_proxy_active;
            if changed {
                self.state.active_server_id = snap.server_id.clone();
                self.state.settings.route_mode = snap.route_mode;
                self.state.settings.system_proxy = snap.system_proxy_active;
                self.save_state();
                state_changed = true;
            }
            // An ordinary stats update from A cannot acknowledge A → B → A
            // while B's selector write is still being confirmed.
            if self.pending_server.as_deref() == Some(snap.server_id.as_str())
                && (self.telemetry.server_id != snap.server_id
                    || self.switch_request == snap.confirmed_switch)
            {
                self.pending_server = None;
                state_changed = true;
            }
        } else if snap.tun_recovery > 0 && self.telemetry.state == ConnState::Connected {
            // The old core's in-flight selector check was cancelled.
            if self.pending_server.take().is_some() {
                self.toast.clear();
            }
        } else if matches!(snap.state, ConnState::Error(_)) {
            self.pending_server = None;
            self.toast.clear();
            self.rules_pending = false;
        }
        if matches!(snap.state, ConnState::Disconnected | ConnState::Error(_)) {
            self.pending_proxy = None;
        }
        self.telemetry = snap;

        state_changed
    }

    fn request_proxy(&mut self, enable: bool, backend: &Backend) {
        if self.is_connecting_or_connected() {
            self.pending_proxy = Some(enable);
            let _ = backend.send(ServiceCmd::SetSystemProxy {
                enable,
                mixed_port: self.state.settings.mixed_port,
            });
        } else {
            self.state.settings.system_proxy = enable;
            self.save_state();
        }
    }

    fn disconnect(&mut self, backend: &Backend) {
        let session_id = self.telemetry.session_id.wrapping_add(1);
        self.pending_server = None;
        self.pending_proxy = None;
        self.rules_pending = false;
        self.telemetry = TelemetrySnapshot {
            session_id,
            ..Default::default()
        };
        self.clear_sites();
        let _ = backend.send(ServiceCmd::Disconnect(session_id));
    }

    fn persist_sites(&mut self) {
        self.state.custom_sites = self.sites.iter().skip(SITES.len()).map(Site::url).collect();
        self.save_state();
    }

    fn clear_sites(&mut self) {
        self.site_generation = self.site_generation.wrapping_add(1);
        for item in &mut self.site_statuses {
            item.status = if self.state.settings.language_en {
                "Click to test"
            } else {
                "Проверить"
            }
            .into();
            item.ok = false;
            item.failed = false;
            item.warning = false;
            item.checking = false;
        }
    }

    fn connect_current(&mut self, backend: &Backend) {
        let Some(srv) = self.active_server().cloned() else {
            // An empty replacement profile must also cancel the old retry.
            if self.is_connecting_or_connected() {
                self.disconnect(backend);
            }
            return;
        };
        let servers: Vec<ServerEntry> = self.profile_servers().into_iter().cloned().collect();
        if servers.is_empty() {
            return;
        }
        let session_id = self.telemetry.session_id.wrapping_add(1);
        self.clear_sites();
        self.rules_pending = false;
        self.pending_server = None;
        self.pending_proxy = None;
        self.telemetry = TelemetrySnapshot {
            session_id,
            state: ConnState::Connecting,
            route_mode: self.state.settings.route_mode,
            ..Default::default()
        };
        let _ = backend.send(ServiceCmd::ConnectExternal {
            session_id,
            engine: self.effective_engine(),
            servers,
            selected: srv,
            routing: self.state.routing.clone(),
            mixed_port: self.state.settings.mixed_port,
            controller_port: self.state.settings.controller_port,
            enable_sysproxy: self.state.settings.system_proxy,
            enable_tun: self.state.settings.enable_tun,
            block_during_tun_recovery: self.state.settings.block_during_tun_recovery,
            route_mode: self.state.settings.route_mode,
            data_dir: self.store.dir().to_path_buf(),
        });
    }

    fn sync_ui(&self, ui: &AppWindow) {
        let en = self.state.settings.language_en;
        ui.set_dark_theme(self.state.settings.dark_theme);
        ui.set_system_theme(self.state.settings.system_theme);
        ui.set_grid_density(self.state.settings.grid_density.clamp(0, 2));
        ui.set_rules_pending(self.rules_pending);
        ui.set_ui_scale_pct(self.state.settings.effective_ui_scale_pct());
        ui.set_lang_en(en);
        ui.set_list_view(self.state.settings.list_view);
        ui.set_current_page(self.current_page);
        if ui.get_search_query().as_str() != self.search.as_str() {
            ui.set_search_query(self.search.as_str().into());
        }
        ui.set_sort_mode(self.sort_mode);
        ui.set_route_mode(self.state.settings.route_mode.index());
        if let Some(err) = self.save_error.borrow().as_ref() {
            ui.set_toast_message(
                if en {
                    format!("Could not save changes — {err}")
                } else {
                    format!("Не удалось сохранить изменения — {err}")
                }
                .into(),
            );
        } else {
            ui.set_toast_message(SharedString::from(self.toast.as_str()));
        }
        ui.set_import_busy(self.import_busy);

        // Активный профиль на Главной
        let (percent, detail) = self
            .active_profile()
            .map(|p| quota_info(p, en))
            .unwrap_or((-1, String::new()));
        ui.set_quota_percent(percent);
        ui.set_quota_detail(detail.into());
        if let Some(p) = self.active_profile() {
            ui.set_active_profile_name(SharedString::from(p.name.as_str()));
            ui.set_active_profile_userinfo(localize_usage(&p.userinfo_summary, en).into());
            ui.set_active_profile_updated(SharedString::from(p.updated_at.as_str()));
        } else {
            ui.set_active_profile_name(SharedString::from(if en {
                "No subscription"
            } else {
                "Нет подписки"
            }));
            ui.set_active_profile_userinfo(SharedString::new());
            ui.set_active_profile_updated(SharedString::new());
        }

        // Ядро, сеть, трей, обновления
        ui.set_core_engine_index(self.state.settings.core_engine.index());
        let summary = self.discovery.status_summary();
        ui.set_cores_status_line(
            if en {
                summary
                    .replace("не найден в cores/", "missing from cores/")
                    .replace("найден", "found")
            } else {
                summary
            }
            .into(),
        );
        ui.set_system_proxy_enabled(
            self.pending_proxy
                .unwrap_or(self.state.settings.system_proxy),
        );
        ui.set_enable_tun(self.tun_requested());
        ui.set_block_during_tun_recovery(self.state.settings.block_during_tun_recovery);
        ui.set_keep_connections_on_switch(self.state.settings.keep_connections_on_switch);
        ui.set_is_admin(self.is_admin);
        ui.set_tun_active(self.telemetry.tun_active);
        ui.set_tray_available(self.has_tray);
        ui.set_minimize_to_tray(self.state.settings.minimize_to_tray);
        ui.set_proxy_ports_info(SharedString::from(format!(
            "127.0.0.1:{}",
            self.state.settings.mixed_port
        )));

        ui.set_app_version(SharedString::from(format!("v{}", updater::CURRENT_VERSION)));
        ui.set_github_repo(SharedString::from(self.state.settings.github_repo.as_str()));
        ui.set_auto_check_updates(self.state.settings.auto_check_updates);
        ui.set_include_beta_updates(self.state.settings.include_beta_updates);
        ui.set_update_busy(self.update_busy);
        ui.set_update_checking(self.update_busy && !self.update_downloading);
        ui.set_update_checked_ok(self.update_checked_ok);
        ui.set_update_status(SharedString::from(self.update_status.as_str()));
        ui.set_update_available(self.update_available);

        // Счётчики
        let all_profile = self.profile_servers();
        let fav_count = all_profile.iter().filter(|s| s.favorite).count() as i32;
        let total_count = all_profile.len() as i32;
        ui.set_fav_count(fav_count);
        ui.set_total_count(total_count);

        // Hero
        let is_connected = self.telemetry.state == ConnState::Connected;
        let is_connecting = self.telemetry.state == ConnState::Connecting;
        let error_text = match &self.telemetry.state {
            ConnState::Error(e) => e.clone(),
            _ => String::new(),
        };
        let is_admin = self.is_admin;
        let status_text = match &self.telemetry.state {
            ConnState::Connected if self.telemetry.tun_fault => {
                if en {
                    "FjordTUN unavailable · rechecking"
                } else {
                    "FjordTUN недоступен · повторная проверка"
                }
            }
            ConnState::Connected
                if self.telemetry.route_mode != RouteMode::Direct
                    && !self.telemetry.handshake_ok =>
            {
                if en {
                    "VPN server not verified · retrying"
                } else {
                    "Узел не подтверждён · повторная проверка"
                }
            }
            ConnState::Connected
                if self.telemetry.route_mode != RouteMode::Direct && self.telemetry.ipv6_bypass =>
            {
                if en {
                    "TUN · IPv6 outside the tunnel"
                } else {
                    "TUN · IPv6 идёт вне туннеля"
                }
            }
            ConnState::Connected => {
                match (
                    self.telemetry.route_mode,
                    self.telemetry.tun_active,
                    self.telemetry.system_proxy_active,
                    en,
                ) {
                    (RouteMode::Direct, _, _, true) => "Direct · VPN bypassed",
                    (RouteMode::Direct, _, _, false) => "Прямой режим · без VPN",
                    (_, false, false, true) => "Local proxy only · no system capture",
                    (_, false, false, false) => "Только локальный прокси · без перехвата",
                    (_, true, true, true) => "Connected · TUN + Proxy",
                    (_, true, true, false) => "Подключено · TUN + Прокси",
                    (_, true, false, true) => "Connected · TUN",
                    (_, true, false, false) => "Подключено · TUN",
                    (_, false, true, true) if self.tun_requested() && !is_admin => {
                        "Proxy only · TUN requires admin"
                    }
                    (_, false, true, false) if self.tun_requested() && !is_admin => {
                        "Только прокси · TUN требует прав админа"
                    }
                    (_, false, true, true) => "Connected · System Proxy",
                    (_, false, true, false) => "Подключено · Системный прокси",
                }
            }
            ConnState::Connecting if self.telemetry.tun_recovery > 0 => {
                if en {
                    "Restoring FjordTUN…"
                } else {
                    "Восстановление FjordTUN…"
                }
            }
            ConnState::Connecting => {
                if en {
                    "Connecting…"
                } else {
                    "Подключение…"
                }
            }
            ConnState::Disconnected => {
                if en {
                    "Disconnected"
                } else {
                    "Отключено"
                }
            }
            ConnState::Error(_) => {
                if en {
                    "Connection Error"
                } else {
                    "Ошибка подключения"
                }
            }
        };
        ui.set_connected(is_connected);
        ui.set_capturing(
            is_connected
                && !self.telemetry.tun_fault
                && !self.telemetry.ipv6_bypass
                && self.telemetry.handshake_ok
                && self.telemetry.route_mode != RouteMode::Direct
                && (self.telemetry.system_proxy_active || self.telemetry.tun_active),
        );
        ui.set_connecting(is_connecting);
        ui.set_status_text(SharedString::from(status_text));
        ui.set_hero_error(SharedString::from(error_text.as_str()));

        if let Some(active) = self.active_server() {
            let clean_hero_city = display_server_city(&active.city, &active.flag_code);
            ui.set_hero_city(SharedString::from(clean_hero_city.as_str()));
            ui.set_hero_flag(SharedString::from(active.flag_code.as_str()));
            ui.set_hero_server_id(SharedString::from(active.id.as_str()));
            ui.set_hero_favorite(active.favorite);
            let ms_part = self
                .telemetry
                .last_rtt_ms
                .or_else(|| self.current_latency(active))
                .map(|m| {
                    if en {
                        format!("{m} ms")
                    } else {
                        format!("{m} мс")
                    }
                })
                .unwrap_or_else(|| {
                    if en {
                        "ready".into()
                    } else {
                        "готов".into()
                    }
                });
            let sub = format!(
                "{}  ·  {}  ·  {}  ·  {}",
                country_label(active, en),
                active.protocol,
                self.effective_engine().label(),
                ms_part
            );
            let pending = self.pending_server.as_ref().and_then(|id| {
                self.state
                    .servers
                    .iter()
                    .find(|s| &s.id == id && s.profile_id == self.state.active_profile_id)
            });
            let subtitle = match pending {
                Some(node) if en => format!("Switching to {}…", node.city),
                Some(node) => format!("Переключение на «{}»…", node.city),
                None => sub,
            };
            ui.set_hero_subtitle(SharedString::from(subtitle.as_str()));
        } else {
            ui.set_hero_server_id(SharedString::new());
            ui.set_hero_favorite(false);
            ui.set_hero_city(SharedString::from(if en {
                "Add a subscription"
            } else {
                "Добавьте подписку"
            }));
            ui.set_hero_flag(SharedString::from("local"));
            ui.set_hero_subtitle(SharedString::from(if en {
                "Open Profiles and import your subscription URL"
            } else {
                "Откройте «Профили» и импортируйте ссылку подписки"
            }));
        }

        // Динамические чипы протоколов (только те, что реально есть в активной подписке)
        let proto_defs: [(i32, &str); 4] = [
            (1, "Hysteria2"),
            (2, "VLESS"),
            (3, "Shadowsocks"),
            (5, "Trojan"),
        ];
        let mut proto_chips = vec![ProtoChipItem {
            idx: 0,
            label: SharedString::from(if en { "All" } else { "Все" }),
        }];
        for (idx, name) in proto_defs {
            if all_profile
                .iter()
                .any(|s| s.protocol.eq_ignore_ascii_case(name))
            {
                proto_chips.push(ProtoChipItem {
                    idx,
                    label: SharedString::from(name),
                });
            }
        }
        let effective_proto_filter = if proto_chips.iter().any(|c| c.idx == self.proto_filter) {
            self.proto_filter
        } else {
            0
        };
        ui.set_proto_filter(effective_proto_filter);
        ui.set_proto_chips(ModelRc::new(VecModel::from(proto_chips)));

        let mut filtered = self.filtered();
        match self.sort_mode {
            1 => filtered.sort_by_key(|s| self.current_latency(s).unwrap_or(u32::MAX)),
            2 => filtered.sort_by_key(|a| a.city.to_lowercase()),
            _ => {}
        }

        let total_matching = filtered.len();
        let shown_count = total_matching.min(self.visible_limit);
        ui.set_hidden_server_count(total_matching.saturating_sub(shown_count) as i32);

        let to_ui_item = |s: &ServerEntry| -> ServerItem {
            let lat = if self.ping_busy.contains(&s.id) {
                -2
            } else {
                self.measurements
                    .get(&s.id)
                    .map_or_else(|| s.ping_display(), ping_value)
            };
            let display_city = display_server_city(&s.city, &s.flag_code);
            ServerItem {
                id: SharedString::from(s.id.as_str()),
                city: SharedString::from(display_city.as_str()),
                full_name: tooltip_text(&s.city).into(),
                country: SharedString::from(country_label(s, en)),
                flag_code: SharedString::from(s.flag_code.as_str()),
                protocol: SharedString::from(s.protocol.as_str()),
                favorite: s.favorite,
                active: is_connected && s.id == self.state.active_server_id,
                selected: s.id == self.state.active_server_id,
                switching: self.pending_server.as_deref() == Some(s.id.as_str()),
                latency_ms: lat,
                endpoint: SharedString::from(s.endpoint.as_str()),
                local_ip: SharedString::from(s.local_ip.as_str()),
                peer_ip: SharedString::from(s.peer_ip.as_str()),
                valid: true,
            }
        };

        let items: Vec<ServerItem> = filtered
            .iter()
            .take(shown_count)
            .map(|s| to_ui_item(s))
            .collect();
        reconcile(&self.models.list, items.clone());

        let empty_item = || ServerItem {
            id: SharedString::new(),
            city: SharedString::new(),
            full_name: SharedString::new(),
            country: SharedString::new(),
            flag_code: SharedString::from("fi"),
            protocol: SharedString::new(),
            favorite: false,
            active: false,
            selected: false,
            switching: false,
            latency_ms: -1,
            endpoint: SharedString::new(),
            local_ip: SharedString::new(),
            peer_ip: SharedString::new(),
            valid: false,
        };
        let cols = self.grid_cols.clamp(1, 6);
        let rows: Vec<ServerGridRow> = items
            .chunks(cols)
            .map(|ch| ServerGridRow {
                col_count: cols as i32,
                c0: ch.first().cloned().unwrap_or_else(empty_item),
                c1: ch.get(1).cloned().unwrap_or_else(empty_item),
                c2: ch.get(2).cloned().unwrap_or_else(empty_item),
                c3: ch.get(3).cloned().unwrap_or_else(empty_item),
                c4: ch.get(4).cloned().unwrap_or_else(empty_item),
                c5: ch.get(5).cloned().unwrap_or_else(empty_item),
            })
            .collect();
        reconcile(&self.models.grid, rows);

        // Быстрый выбор на Главной
        let mut quick: Vec<&ServerEntry> =
            all_profile.iter().copied().filter(|s| s.favorite).collect();
        quick.sort_by_key(|s| self.current_latency(s).unwrap_or(u32::MAX));
        let quick_items: Vec<ServerItem> = quick.into_iter().take(4).map(to_ui_item).collect();
        reconcile(&self.models.quick, quick_items);

        // Проверка сайтов (reconcile вместо пересоздания VecModel)
        ui.set_builtin_sites(SITES.len() as i32);
        ui.set_sites_busy(self.site_statuses.iter().any(|st| st.checking));
        let site_models: Vec<SiteCheckItem> = self
            .sites
            .iter()
            .zip(self.site_statuses.iter())
            .map(|(site, st)| SiteCheckItem {
                name: SharedString::from(site.name.as_str()),
                status: SharedString::from(st.status.as_str()),
                ok: st.ok,
                failed: st.failed,
                warning: st.warning,
                checking: st.checking,
            })
            .collect();
        reconcile(&self.models.sites, site_models);

        // Профили
        let prof_items: Vec<ProfileItem> = self
            .state
            .profiles
            .iter()
            .map(|p| {
                let cnt = self
                    .state
                    .servers
                    .iter()
                    .filter(|s| s.profile_id == p.id)
                    .count() as i32;
                let desc = if en && !p.source_url.is_empty() {
                    format!("Subscription · {}", p.updated_at)
                } else if !p.updated_at.is_empty() {
                    format!("{} · {}", p.description, p.updated_at)
                } else {
                    p.description.clone()
                };
                ProfileItem {
                    id: SharedString::from(p.id.as_str()),
                    name: SharedString::from(p.name.as_str()),
                    description: SharedString::from(desc.as_str()),
                    userinfo: localize_usage(&p.userinfo_summary, en).into(),
                    has_url: !p.source_url.is_empty(),
                    server_count: cnt,
                    active: p.id == self.state.active_profile_id,
                }
            })
            .collect();
        ui.set_profile_items(ModelRc::new(VecModel::from(prof_items)));

        // Правила приложений и пикер процессов
        ui.set_default_route_index(self.state.routing.default_route.index());
        let app_items: Vec<AppRuleItem> = self
            .state
            .routing
            .applications
            .iter()
            .map(|a| AppRuleItem {
                name: SharedString::from(a.name.as_str()),
                route_index: a.route.index(),
            })
            .collect();
        ui.set_app_rule_items(ModelRc::new(VecModel::from(app_items)));

        // Пресеты профилей правил
        let preset_items: Vec<RulePresetItem> = self
            .state
            .rule_presets
            .iter()
            .map(|p| RulePresetItem {
                id: SharedString::from(p.id.as_str()),
                name: SharedString::from(p.name.as_str()),
                active: !self.state.active_rule_preset_id.is_empty()
                    && p.id == self.state.active_rule_preset_id,
            })
            .collect();
        ui.set_rule_presets(ModelRc::new(VecModel::from(preset_items)));

        ui.set_routing_yaml_preview(SharedString::from(self.state.routing.to_yaml().as_str()));
        ui.set_routing_yaml_path(SharedString::from(
            self.store.routing_yaml_path().display().to_string(),
        ));

        let pf = self.proc_filter.trim().to_lowercase();
        let existing_apps: HashSet<String> = self
            .state
            .routing
            .applications
            .iter()
            .map(|a| a.name.to_lowercase())
            .collect();
        let proc_items: Vec<ProcessItem> = self
            .all_processes
            .iter()
            .filter(|p| pf.is_empty() || p.name.to_lowercase().contains(&pf))
            .take(18)
            .map(|p| ProcessItem {
                name: SharedString::from(p.name.as_str()),
                pid: p.pid as i32,
                added: existing_apps.contains(&p.name.to_lowercase()),
            })
            .collect();
        ui.set_running_processes(ModelRc::new(VecModel::from(proc_items)));

        // Настройки пинга и каталог конфигов
        ui.set_pref_favs_first(self.state.settings.prefer_favs_on_all_ping);
        ui.set_pref_auto_sort(self.state.settings.auto_sort_after_ping);
        ui.set_data_dir_path(SharedString::from(self.store.dir().display().to_string()));

        // Пинг и журнал
        ui.set_ping_busy(self.pinging);
        let has_results = all_profile
            .iter()
            .any(|s| s.latency_ms.is_some() || s.ping_history.checked_at_unix > 0);
        let hint = if en {
            "Run a ping test to measure latency"
        } else {
            "Запустите пинг для замера задержки"
        };
        let ping_line =
            if total_count == 0 || (!self.pinging && has_results && self.ping_status == hint) {
                ""
            } else {
                self.ping_status.as_str()
            };
        ui.set_ping_status_line(ping_line.into());
        self.sync_logs(ui);

        self.sync_telemetry_only(ui);
    }

    fn sync_telemetry_only(&self, ui: &AppWindow) {
        let t = &self.telemetry;
        let units = |s: String| {
            if self.state.settings.language_en {
                s.replace("МБ", "MB")
                    .replace("КБ", "KB")
                    .replace("Б", "B")
                    .replace("/с", "/s")
            } else {
                s
            }
        };
        ui.set_down_speed_text(SharedString::from(units(format_rate(t.down_bps))));
        ui.set_up_speed_text(SharedString::from(units(format_rate(t.up_bps))));
        if ui.window().size().width as f32 / ui.window().scale_factor()
            >= 1020.0 * self.state.settings.effective_ui_scale_pct() as f32 / 100.0
        {
            ui.set_chart_image(chart::render_sparkline(
                &t.down_history,
                &t.up_history,
                self.state.settings.dark_theme,
            ));
        }

        let mode_display = if t.state == ConnState::Disconnected {
            self.effective_engine().label().to_string()
        } else {
            t.mode_label.clone()
        };
        ui.set_session_mode_label(SharedString::from(mode_display.as_str()));
        ui.set_session_local_ip(SharedString::from(t.tunnel_local.as_str()));
        ui.set_session_bytes(SharedString::from(format!(
            "{} / {}",
            units(format_bytes(t.rx_bytes)),
            units(format_bytes(t.tx_bytes))
        )));
        let uptime_str = if t.uptime_secs >= 3600 {
            format!(
                "{:02}:{:02}:{:02}",
                t.uptime_secs / 3600,
                (t.uptime_secs % 3600) / 60,
                t.uptime_secs % 60
            )
        } else {
            format!("{:02}:{:02}", t.uptime_secs / 60, t.uptime_secs % 60)
        };
        ui.set_session_uptime(SharedString::from(uptime_str));
        ui.set_session_conns_count(SharedString::from(t.connection_count.to_string()));
        ui.set_live_count(t.connection_count.min(i32::MAX as usize) as i32);

        let live: Vec<LiveConnectionItem> = t
            .live_connections
            .iter()
            .map(|c| LiveConnectionItem {
                process: SharedString::from(c.process.as_str()),
                target: SharedString::from(c.target.as_str()),
                chain: SharedString::from(c.chain.as_str()),
                rule: SharedString::from(c.rule.as_str()),
                bytes_text: SharedString::from(c.bytes_text.as_str()),
            })
            .collect();
        reconcile(&self.models.live, live);
    }
}

fn localize_usage(text: &str, en: bool) -> String {
    if en {
        text.replace("ГБ", "GB")
            .replace("ТБ", "TB")
            .replace("до ", "until ")
    } else {
        text.to_string()
    }
}

fn format_rate(bps: f64) -> String {
    if bps >= 1_048_576.0 {
        format!("{:.1} МБ/с", bps / 1_048_576.0)
    } else if bps >= 1024.0 {
        format!("{:.1} КБ/с", bps / 1024.0)
    } else {
        format!("{:.0} Б/с", bps)
    }
}

fn format_bytes(b: u64) -> String {
    if b >= 1_048_576 {
        format!("{:.2} МБ", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.1} КБ", b as f64 / 1024.0)
    } else {
        format!("{b} Б")
    }
}

#[cfg(windows)]
fn now_hms() -> String {
    sysinfo::local_hms()
}

#[cfg(not(windows))]
fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day_secs = secs % 86400;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn bind_rule_controls(ui: &AppWindow, ctrl: &Rc<RefCell<Controller>>, backend: &Backend) {
    let ui_weak = ui.as_weak();
    let browse_busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    {
        let ctrl = ctrl.clone();
        let backend = backend.clone();
        let weak = ui_weak.clone();
        ui.on_apply_rules(move || {
            let mut c = ctrl.borrow_mut();
            if c.rules_pending && c.telemetry.state == ConnState::Connected {
                c.connect_current(&backend);
                if let Some(ui) = weak.upgrade() {
                    c.sync_ui(&ui);
                }
            }
        });
    }
    // Приложения: правила, запущенные процессы и диалог .exe
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_default_route(move |idx| {
            let mut c = ctrl.borrow_mut();
            if c.state.routing.default_route == RoutePolicy::from_index(idx) {
                return;
            }
            c.state.routing.default_route = RoutePolicy::from_index(idx);
            c.state.active_rule_preset_id.clear();
            c.toast.clear();
            c.save();
            let msg = format!(
                "Маршрут по умолчанию: {}",
                c.state.routing.default_route.as_yaml()
            );
            c.push_log(msg);
            c.rules_pending = c.is_connecting_or_connected();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_app_route(move |row_idx, route_idx| {
            let mut c = ctrl.borrow_mut();
            if let Some(app) = c.state.routing.applications.get_mut(row_idx as usize) {
                if app.route == RoutePolicy::from_index(route_idx) {
                    return;
                }
                app.route = RoutePolicy::from_index(route_idx);
                let msg = format!("Правило {} → {}", app.name, app.route.as_yaml());
                c.state.active_rule_preset_id.clear();
                c.toast.clear();
                c.save();
                c.push_log(msg);
                c.rules_pending = c.is_connecting_or_connected();
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_open_process_picker(move || {
            let mut c = ctrl.borrow_mut();
            c.all_processes = sysinfo::list_running_processes();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_proc_filter_changed(move |q| {
            let mut c = ctrl.borrow_mut();
            c.proc_filter = q.to_string();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ui_weak = ui_weak.clone();
        let browse_busy = browse_busy.clone();
        let ctrl = ctrl.clone();
        ui.on_browse_exe_file(move || {
            let en = ctrl.borrow().state.settings.language_en;
            if browse_busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_browse_busy(true);
            }
            let ui_w = ui_weak.clone();
            let busy_flag = browse_busy.clone();
            std::thread::spawn(move || {
                let path = sysinfo::pick_exe_dialog(en);
                busy_flag.store(false, std::sync::atomic::Ordering::SeqCst);
                let _ = ui_w.upgrade_in_event_loop(move |ui| {
                    ui.set_browse_busy(false);
                    if let Some(p) = path {
                        ui.set_custom_exe_path(SharedString::from(p.as_str()));
                    }
                });
            });
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_add_app_rule(move |raw, route_idx| {
            let raw_str = raw.trim().trim_matches('"').trim();
            let clean = raw_str
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(raw_str)
                .trim()
                .to_string();
            if clean.is_empty() {
                return;
            }
            let mut c = ctrl.borrow_mut();
            if clean.contains([',', '\n', '\r']) || !clean.to_ascii_lowercase().ends_with(".exe") {
                c.toast = if c.state.settings.language_en {
                    "Choose a valid .exe name without commas"
                } else {
                    "Укажите имя .exe без запятых"
                }
                .into();
                if let Some(ui) = ui_weak.upgrade() {
                    c.sync_ui(&ui);
                }
                return;
            }
            if c.state
                .routing
                .applications
                .iter()
                .any(|a| a.name.eq_ignore_ascii_case(&clean))
            {
                c.toast = if c.state.settings.language_en {
                    format!("Rule already exists for {clean}")
                } else {
                    format!("Правило для «{clean}» уже существует")
                };
                if let Some(ui) = ui_weak.upgrade() {
                    c.sync_ui(&ui);
                }
                return;
            }
            let policy = RoutePolicy::from_index(route_idx);
            c.state.routing.applications.push(AppRule {
                name: clean.clone(),
                route: policy,
            });
            c.state.active_rule_preset_id.clear();
            c.toast.clear();
            c.save();
            c.push_log(format!("Добавлено правило: {clean} → {}", policy.as_yaml()));
            c.toast = if c.state.settings.language_en {
                format!("Applies to all processes named {clean}")
            } else {
                format!("Правило действует для всех процессов с именем «{clean}»")
            };
            c.rules_pending = c.is_connecting_or_connected();
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_custom_exe_path(SharedString::new());
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_remove_app_rule(move |row_idx| {
            let mut c = ctrl.borrow_mut();
            let idx = row_idx as usize;
            if idx < c.state.routing.applications.len() {
                let removed = c.state.routing.applications.remove(idx);
                c.state.active_rule_preset_id.clear();
                c.toast.clear();
                c.save();
                c.push_log(format!("Удалено правило: {}", removed.name));
                c.rules_pending = c.is_connecting_or_connected();
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let weak = ui_weak.clone();
        ui.on_apply_rule_preset(move |id| {
            let mut c = ctrl.borrow_mut();
            let Some(name) = c.state.apply_preset(id.as_str()) else {
                return;
            };
            c.rules_pending = c.is_connecting_or_connected();
            c.save();
            c.push_log(format!("Выбран пресет правил «{name}»"));
            c.toast = match (c.state.settings.language_en, c.rules_pending) {
                (_, true) => String::new(),
                (true, false) => format!("Selected preset “{name}”"),
                (false, false) => format!("Выбран пресет «{name}»"),
            };
            if let Some(ui) = weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }
    {
        let ctrl = ctrl.clone();
        let weak = ui_weak.clone();
        ui.on_begin_preset_edit(move || {
            let mut c = ctrl.borrow_mut();
            c.toast.clear();
            if let Some(ui) = weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }
    {
        let ctrl = ctrl.clone();
        let weak = ui_weak.clone();
        ui.on_save_rule_preset(move |id, raw| {
            use store::PresetError;
            let mut c = ctrl.borrow_mut();
            let en = c.state.settings.language_en;
            if let Err(error) = c.state.save_preset(id.as_str(), raw.as_str()) {
                let (ru, english) = match error {
                    PresetError::Empty => ("Введите название пресета", "Enter a preset name"),
                    PresetError::TooLong => ("Максимум 40 символов", "Use up to 40 characters"),
                    PresetError::Duplicate => (
                        "Пресет с таким названием уже есть",
                        "That name is already in use",
                    ),
                    PresetError::Missing => ("Пресет не найден", "Preset not found"),
                };
                return if en { english } else { ru }.into();
            }
            c.save_state();
            c.toast = match (en, id.is_empty()) {
                (true, true) => "Preset created",
                (true, false) => "Preset renamed",
                (false, true) => "Пресет создан",
                (false, false) => "Пресет переименован",
            }
            .into();
            let msg = format!("{} «{}»", c.toast, raw.trim());
            c.push_log(msg);
            if let Some(ui) = weak.upgrade() {
                c.sync_ui(&ui);
            }
            SharedString::new()
        });
    }
    {
        let ctrl = ctrl.clone();
        ui.on_delete_rule_preset(move |id| {
            let mut c = ctrl.borrow_mut();
            let Some(name) = c.state.delete_preset(id.as_str()) else {
                return;
            };
            c.save_state();
            c.push_log(format!("Удалён пресет правил «{name}»"));
            c.toast = if c.state.settings.language_en {
                "Preset deleted"
            } else {
                "Пресет удалён"
            }
            .into();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }
}

fn main() -> Result<(), slint::PlatformError> {
    #[cfg(windows)]
    if let Some(request) = std::env::args_os().nth(1).and_then(|arg| {
        arg.to_str()?
            .strip_prefix("--fjord-update=")
            .map(str::to_owned)
    }) {
        return updater::run_update_helper(&request).map_err(Into::into);
    }
    #[cfg(windows)]
    if !sysinfo::wait_for_previous_instance() {
        return Err("Не удалось дождаться завершения предыдущего экземпляра Fjord".into());
    }
    let store = Store::new(default_data_dir());
    #[cfg(windows)]
    let _instance = sysinfo::acquire_or_resume(store.dir())?;
    let recovery = sysproxy::cleanup_orphaned_proxy();
    let ui = AppWindow::new()?;
    let ui_weak = ui.as_weak();

    let tray = Rc::new(tray::TrayController::new().ok());
    let has_tray = tray.is_some();

    let writer = store::StateWriter::start(store.dir().to_path_buf()).ok();
    let ctrl = Rc::new(RefCell::new(Controller::new(store, has_tray)));
    ctrl.borrow_mut().writer = writer;

    {
        let c = ctrl.borrow();
        ui.set_server_list_items(c.models.list.clone().into());
        ui.set_server_grid_rows(c.models.grid.clone().into());
        ui.set_quick_fav_items(c.models.quick.clone().into());
        ui.set_live_connections(c.models.live.clone().into());
        ui.set_site_checks(c.models.sites.clone().into());
    }

    let (ui_ev_tx, ui_ev_rx) = std::sync::mpsc::channel::<UiEvent>();
    let ui_ev_rx = Rc::new(RefCell::new(ui_ev_rx));

    let wake_handle = ui.as_weak();
    let (backend, worker) = service::spawn_backend(move |event| {
        let _ = ui_ev_tx.send(event);
        let _ = wake_handle.upgrade_in_event_loop(|_| {});
    });

    let window_visible = Rc::new(Cell::new(true));
    let theme_timer = slint::Timer::default();
    {
        let ctrl = ctrl.clone();
        let weak = ui_weak.clone();
        theme_timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_secs(3),
            move || {
                if !ctrl.borrow().state.settings.system_theme {
                    return;
                }
                if let Some(dark) = sysinfo::windows_dark() {
                    let mut c = ctrl.borrow_mut();
                    if c.state.settings.dark_theme != dark {
                        c.state.settings.dark_theme = dark;
                        sysinfo::apply_window_titlebar_theme(dark);
                        if let Some(ui) = weak.upgrade() {
                            c.sync_ui(&ui);
                        }
                    }
                }
            },
        );
    }

    {
        let ctrl = ctrl.clone();
        let backend = backend.clone();
        let window_visible = window_visible.clone();
        ui.window().on_close_requested(move || {
            if has_tray && ctrl.borrow().state.settings.minimize_to_tray {
                window_visible.set(false);
                service::IN_TRAY.store(true, std::sync::atomic::Ordering::Relaxed);
                slint::CloseRequestResponse::HideWindow
            } else {
                let _ = backend.send(ServiceCmd::Shutdown);
                let _ = slint::quit_event_loop();
                slint::CloseRequestResponse::HideWindow
            }
        });
    }

    // Таймер обработки событий Tokio + системного трея
    let poll_timer = slint::Timer::default();
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let ui_ev_rx = ui_ev_rx.clone();
        let backend = backend.clone();
        let tray_ref = tray.clone();
        if let Some(t) = tray_ref.as_ref() {
            t.set_language(ctrl.borrow().state.settings.language_en);
        }
        let window_visible = window_visible.clone();
        let logs_dirty = std::cell::Cell::new(false);
        let last_logs = std::cell::Cell::new(std::time::Instant::now());
        poll_timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_millis(50),
            move || {
                if let Some(ref t) = *tray_ref {
                    for action in t.poll_actions() {
                        match action {
                            tray::TrayAction::ShowWindow => {
                                window_visible.set(true);
                                service::IN_TRAY.store(false, std::sync::atomic::Ordering::Relaxed);
                                if let Some(ui) = ui_weak.upgrade() {
                                    let _ = ui.show();
                                    let c = ctrl.borrow();
                                    sysinfo::apply_window_titlebar_theme(
                                        c.state.settings.dark_theme,
                                    );
                                    c.sync_ui(&ui);
                                }
                            }
                            tray::TrayAction::TogglePower => {
                                let mut c = ctrl.borrow_mut();
                                if c.is_connecting_or_connected() {
                                    c.disconnect(&backend);
                                } else {
                                    c.connect_current(&backend);
                                }
                                if window_visible.get() {
                                    if let Some(ui) = ui_weak.upgrade() {
                                        c.sync_ui(&ui);
                                    }
                                }
                            }
                            tray::TrayAction::ToggleSystemProxy => {
                                let mut c = ctrl.borrow_mut();
                                let next =
                                    !c.pending_proxy.unwrap_or(c.state.settings.system_proxy);
                                c.request_proxy(next, &backend);
                                if window_visible.get() {
                                    if let Some(ui) = ui_weak.upgrade() {
                                        c.sync_ui(&ui);
                                    }
                                }
                            }
                            tray::TrayAction::Quit => {
                                let _ = backend.send(ServiceCmd::Shutdown);
                                let _ = slint::quit_event_loop();
                                return;
                            }
                        }
                    }
                }

                let mut need_full = false;
                let mut need_telemetry = false;
                let mut auto_connect = false;
                {
                    let mut c = ctrl.borrow_mut();
                    if let Some(result) = c
                        .writer
                        .as_ref()
                        .and_then(store::StateWriter::latest_result)
                    {
                        if *c.save_error.borrow() != result {
                            *c.save_error.borrow_mut() = result;
                            need_full = true;
                        }
                    }
                    let rx = ui_ev_rx.borrow();
                    while let Ok(ev) = rx.try_recv() {
                        match ev {
                            UiEvent::Telemetry(snap) => {
                                let state_changed = c.accept_telemetry(snap);
                                if state_changed {
                                    need_full = true;
                                } else {
                                    need_telemetry = true;
                                }
                            }
                            UiEvent::Log(msg) => {
                                c.push_log(msg);
                                logs_dirty.set(true);
                            }
                            UiEvent::SwitchFailed {
                                session_id,
                                request,
                                server_id,
                                error,
                            } => {
                                if session_id != c.telemetry.session_id
                                    || request != c.switch_request
                                    || c.pending_server.as_deref() != Some(server_id.as_str())
                                {
                                    continue;
                                }
                                c.pending_server = None;
                                c.push_log(error);
                                c.toast = if c.state.settings.language_en {
                                    "Switch failed. The previous server is still selected."
                                } else {
                                    "Не удалось переключиться. Выбран прежний сервер."
                                }
                                .into();
                                logs_dirty.set(true);
                                need_full = true;
                            }
                            UiEvent::ProxyApplied {
                                session_id,
                                requested,
                                active,
                            } => {
                                if session_id == c.telemetry.session_id
                                    && c.pending_proxy == Some(requested)
                                {
                                    c.pending_proxy = None;
                                    if requested != active {
                                        c.clear_sites();
                                    }
                                    need_full = true;
                                }
                            }
                            UiEvent::SessionWarning { session_id, error } => {
                                if session_id != c.telemetry.session_id {
                                    continue;
                                }
                                c.push_log(error.clone());
                                c.toast = error;
                                need_full = true;
                            }
                            UiEvent::PingProgress {
                                generation,
                                checked,
                                total,
                                server_id,
                                result,
                            } => {
                                if !c.pinging || generation != c.ping_generation {
                                    continue;
                                }
                                c.ping_busy.remove(&server_id);
                                if window_visible.get() {
                                    c.models.update_latency(&server_id, ping_value(&result));
                                }
                                c.measurements.insert(server_id, result);
                                c.order_dirty = true;
                                c.ping_status = if c.state.settings.language_en {
                                    format!("Checked {checked} of {total}")
                                } else {
                                    format!("Проверено {checked} из {total}")
                                };
                                if window_visible.get() {
                                    if let Some(ui) = ui_weak.upgrade() {
                                        ui.set_ping_status_line(c.ping_status.as_str().into());
                                    }
                                }
                            }
                            UiEvent::PingFinished {
                                generation,
                                total,
                                reason,
                            } => {
                                if !c.pinging || generation != c.ping_generation {
                                    continue;
                                }
                                c.finish_ping(reason, total);
                                need_full = true;
                            }
                            UiEvent::SubscriptionImported {
                                profile_id,
                                is_refresh,
                                result,
                            } => {
                                c.import_busy = false;
                                if is_refresh
                                    && !c.state.profiles.iter().any(|p| p.id == profile_id)
                                {
                                    need_full = true;
                                    continue;
                                }
                                match result {
                                    Ok(sub) => {
                                        c.cancel_ping(&backend);
                                        let count = sub.servers.len();
                                        if let Some(raw) = &sub.raw_yaml {
                                            if let Err(e) =
                                                c.store.save_profile_raw_yaml(&profile_id, raw)
                                            {
                                                c.toast =
                                                    format!("Не удалось записать подписку — {e}");
                                                need_full = true;
                                                continue;
                                            }
                                        } else {
                                            c.store.remove_profile_raw_yaml(&profile_id);
                                        }
                                        let chosen = reconcile_subscription(
                                            &mut c.state,
                                            &profile_id,
                                            sub.servers,
                                            is_refresh,
                                        );
                                        let updated_at = now_hms();
                                        if let Some(existing) =
                                            c.state.profiles.iter_mut().find(|p| p.id == profile_id)
                                        {
                                            existing.name = sub.profile_name.clone();
                                            existing.description =
                                                format!("Подписка URL · {}", sub.profile_name);
                                            existing.quota_used_bytes =
                                                sub.quota.upload.saturating_add(sub.quota.download);
                                            existing.quota_total_bytes = sub.quota.total;
                                            existing.expires_unix = sub.quota.expire;
                                            existing.source_url = sub.source_url.clone();
                                            existing.userinfo_summary =
                                                sub.userinfo_summary.clone();
                                            existing.updated_at = updated_at;
                                        } else {
                                            c.state.profiles.push(ProfileEntry {
                                                id: profile_id.clone(),
                                                name: sub.profile_name.clone(),
                                                description: format!(
                                                    "Подписка URL · {}",
                                                    sub.profile_name
                                                ),
                                                source_url: sub.source_url.clone(),
                                                userinfo_summary: sub.userinfo_summary.clone(),
                                                updated_at,
                                                quota_used_bytes: sub
                                                    .quota
                                                    .upload
                                                    .saturating_add(sub.quota.download),
                                                quota_total_bytes: sub.quota.total,
                                                expires_unix: sub.quota.expire,
                                            });
                                        }

                                        if !is_refresh {
                                            c.remember_current();
                                            c.state.active_profile_id = profile_id;
                                            c.state.active_server_id = chosen.unwrap_or_default();
                                            c.reset_filters();
                                            c.visible_limit = PAGE_STEP;
                                            auto_connect = c.is_connecting_or_connected()
                                                || c.state.settings.enable_tun
                                                || c.state.settings.system_proxy;
                                        } else if c.state.active_profile_id == profile_id {
                                            c.state.active_server_id = chosen.unwrap_or_default();
                                            auto_connect = c.is_connecting_or_connected();
                                        }
                                        c.save_state();
                                        let msg = if c.state.settings.language_en {
                                            format!(
                                                "{} {} · {count} servers",
                                                if is_refresh { "Refreshed" } else { "Imported" },
                                                sub.profile_name
                                            )
                                        } else {
                                            format!(
                                                "{} «{}»: {} серв.",
                                                if is_refresh {
                                                    "Обновлена подписка"
                                                } else {
                                                    "Импортирована подписка"
                                                },
                                                sub.profile_name,
                                                count
                                            )
                                        };
                                        c.toast = msg.clone();
                                        c.push_log(msg);
                                    }
                                    Err(err) => {
                                        let msg = if c.state.settings.language_en {
                                            format!("Import failed — {err}")
                                        } else {
                                            format!("Ошибка импорта: {err}")
                                        };
                                        c.toast = msg.clone();
                                        c.push_log(msg);
                                    }
                                }
                                need_full = true;
                            }
                            UiEvent::SiteCheckResult {
                                generation,
                                site_index,
                                proxy,
                                windows,
                            } => {
                                if generation != c.site_generation || site_index >= c.sites.len() {
                                    continue;
                                }
                                let en = c.state.settings.language_en;
                                let details = |result: &Result<(u16, u32), String>| match result {
                                    Ok((code, ms)) => format!("HTTP {code}, {ms} ms"),
                                    Err(err) => err.clone(),
                                };
                                let mut log = format!(
                                    "{} · Proxy: {}",
                                    c.sites[site_index].host,
                                    details(&proxy)
                                );
                                if let Some(win) = &windows {
                                    log.push_str(&format!(" · TUN IPv4: {}", details(win)));
                                }
                                c.push_log(log);
                                if let Some(st) = c.site_statuses.get_mut(site_index) {
                                    st.status = match &windows {
                                        Some(win) => {
                                            format!(
                                                "TUN {} · Proxy {}",
                                                site_label(win, en),
                                                site_label(&proxy, en)
                                            )
                                        }
                                        None if proxy.is_ok() => {
                                            format!("Proxy {}", details(&proxy))
                                        }
                                        None => format!("Proxy {}", site_label(&proxy, en)),
                                    };
                                    (st.ok, st.failed) = site_flags(&proxy, windows.as_ref());
                                    st.warning = !st.ok && !st.failed;
                                    st.checking = false;
                                }
                                need_full = true;
                            }
                            UiEvent::SetupLaunched(result) => {
                                c.update_busy = false;
                                c.update_downloading = false;
                                match result {
                                    Ok(()) => {
                                        let _ = backend.send(ServiceCmd::Shutdown);
                                        let _ = slint::quit_event_loop();
                                        return;
                                    }
                                    Err(e) => {
                                        c.update_status = if c.state.settings.language_en {
                                            updater::english_error(&e)
                                        } else {
                                            e.clone()
                                        };
                                        c.push_log(e);
                                        need_full = true;
                                    }
                                }
                            }
                            UiEvent::UpdateChecked(res) => {
                                c.update_busy = false;
                                c.update_downloading = false;
                                match res {
                                    Ok(info) => {
                                        c.update_checked_ok = true;
                                        c.update_info = Some(info.clone());
                                        c.update_available = info.has_update;
                                        c.update_url = info.html_url;
                                        c.update_status = if c.state.settings.language_en {
                                            if info.has_update {
                                                format!(
                                                    "Update available — {} ({})",
                                                    info.latest_tag, info.notes
                                                )
                                            } else {
                                                format!(
                                                    "Installed v{} · latest release {}",
                                                    updater::CURRENT_VERSION,
                                                    info.latest_tag
                                                )
                                            }
                                        } else if info.has_update {
                                            format!(
                                                "Доступна новая версия {} ({})",
                                                info.latest_tag, info.notes
                                            )
                                        } else {
                                            format!(
                                                "Установлена v{} · последний релиз {}",
                                                updater::CURRENT_VERSION,
                                                info.latest_tag
                                            )
                                        };
                                        let log = c.update_status.clone();
                                        c.push_log(log);
                                    }
                                    Err(err) => {
                                        c.update_checked_ok = false;
                                        c.update_info = None;
                                        c.update_available = false;
                                        c.update_status = if c.state.settings.language_en {
                                            format!(
                                                "Update check failed — {}",
                                                updater::english_error(&err)
                                            )
                                        } else {
                                            format!("Проверка обновлений: {err}")
                                        };
                                        let log = c.update_status.clone();
                                        c.push_log(log);
                                    }
                                }
                                need_full = true;
                            }
                        }
                    }
                    if window_visible.get() && c.refresh_order_due(std::time::Instant::now()) {
                        need_full = true;
                    }
                    if auto_connect {
                        c.connect_current(&backend);
                    }
                }
                // Пока окно скрыто в системный трей — не тратим CPU на перерисовку графиков и UI.
                if window_visible.get() {
                    if let Some(ui) = ui_weak.upgrade() {
                        if need_full
                            || (logs_dirty.get()
                                && last_logs.get().elapsed()
                                    >= std::time::Duration::from_millis(300))
                        {
                            if !need_full {
                                ctrl.borrow().sync_logs(&ui);
                            }
                            last_logs.set(std::time::Instant::now());
                            logs_dirty.set(false);
                        }
                        if need_full {
                            ctrl.borrow().sync_ui(&ui);
                        } else if need_telemetry {
                            ctrl.borrow().sync_telemetry_only(&ui);
                        }
                    }
                }
            },
        );
    }

    // M-3: регистрируем on_grid_columns_changed до первого sync_ui.
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_grid_columns_changed(move |cols| {
            let next = (cols as usize).clamp(1, 6);
            let Ok(mut c) = ctrl.try_borrow_mut() else {
                return;
            };
            if c.grid_cols != next {
                c.grid_cols = next;
                if let Some(ui) = ui_weak.upgrade() {
                    c.sync_ui(&ui);
                }
            }
        });
    }

    ctrl.borrow().sync_ui(&ui);

    // ==================== КОЛБЭКИ UI ====================
    {
        let ui_weak = ui_weak.clone();
        let window_visible = window_visible.clone();
        ui.on_hide_to_tray(move || {
            if !has_tray {
                return;
            }
            window_visible.set(false);
            service::IN_TRAY.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(ui) = ui_weak.upgrade() {
                let _ = ui.hide();
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_dark_theme(move |dark| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.system_theme = false;
            c.state.settings.dark_theme = dark;
            c.save_state();
            sysinfo::apply_window_titlebar_theme(dark);
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let weak = ui_weak.clone();
        ui.on_set_system_theme(move |enabled| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.system_theme = enabled;
            if enabled {
                c.state.settings.dark_theme =
                    sysinfo::windows_dark().unwrap_or(c.state.settings.dark_theme);
                sysinfo::apply_window_titlebar_theme(c.state.settings.dark_theme);
            }
            c.save_state();
            if let Some(ui) = weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }
    {
        let ctrl = ctrl.clone();
        ui.on_set_grid_density(move |v| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.grid_density = v.clamp(0, 2);
            c.save_state();
        });
    }

    // H-5: сохраняем масштаб только по отпусканию ползунка / клику -/+, без лишнего sync_ui.
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_commit_ui_scale_pct(move |pct| {
            let clamped = pct.clamp(85, 130);
            let mut c = ctrl.borrow_mut();
            c.state.settings.ui_scale_pct = Some(clamped as u16);
            c.state.settings.large_font = clamped >= 110;
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let tray = tray.clone();
        ui.on_set_lang_en(move |en| {
            if let Some(t) = tray.as_ref() {
                t.set_language(en);
            }
            let mut c = ctrl.borrow_mut();
            c.state.settings.language_en = en;
            c.toast.clear();
            if !c.pinging {
                c.ping_status = if en {
                    "Run a ping test to measure latency"
                } else {
                    "Запустите пинг для замера задержки"
                }
                .into();
            }
            for st in &mut c.site_statuses {
                if st.checking {
                    st.status = if en {
                        "Checking".into()
                    } else {
                        "Проверка".into()
                    };
                } else if !st.ok && !st.failed && !st.warning {
                    st.status = if en {
                        "Click to test".into()
                    } else {
                        "Проверить".into()
                    };
                }
            }
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_minimize_to_tray(move |v| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.minimize_to_tray = v;
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_navigate(move |page| {
            let mut c = ctrl.borrow_mut();
            c.current_page = page;
            c.visible_limit = PAGE_STEP;
            c.toast.clear();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_load_more_servers(move || {
            let mut c = ctrl.borrow_mut();
            c.visible_limit += PAGE_STEP;
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_toggle_power(move || {
            let mut c = ctrl.borrow_mut();
            c.toast.clear();
            if c.is_connecting_or_connected() {
                c.disconnect(&backend);
            } else if c.active_server().is_none() {
                c.current_page = 3;
                c.toast = if c.state.settings.language_en {
                    "Import a subscription URL in Profiles first".into()
                } else {
                    "Сначала импортируйте ссылку подписки во вкладке «Профили»".into()
                };
            } else {
                c.connect_current(&backend);
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_set_route_mode(move |idx| {
            let mut c = ctrl.borrow_mut();
            let mode = RouteMode::from_index(idx);
            if c.is_connecting_or_connected() {
                let _ = backend.send(ServiceCmd::SetRouteMode(mode));
            } else {
                c.state.settings.route_mode = mode;
                c.save_state();
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_select_server(move |id| {
            let id_str = id.to_string();
            let mut c = ctrl.borrow_mut();
            c.toast.clear();
            if let Some(srv) = c.state.servers.iter().find(|s| s.id == id_str).cloned() {
                c.select_node(srv, &backend);
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_select_fastest(move || {
            let mut c = ctrl.borrow_mut();
            if let Some((srv, latency)) = c.best() {
                let msg = if c.state.settings.language_en {
                    format!("Fastest — {} ({latency} ms)", srv.city)
                } else {
                    format!("Автовыбор — {} ({latency} мс)", srv.city)
                };
                c.toast = msg.clone();
                c.push_log(msg);
                c.select_node(srv, &backend);
            } else {
                c.toast = if c.state.settings.language_en {
                    "No successful measurements for this filter. Run a ping test first."
                } else {
                    "Для текущего фильтра нет успешных замеров. Запустите пинг."
                }
                .into();
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_toggle_favorite(move |id| {
            let id_str = id.to_string();
            let mut c = ctrl.borrow_mut();
            if let Some(s) = c.state.servers.iter_mut().find(|s| s.id == id_str) {
                s.favorite = !s.favorite;
                c.save_state();
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        let stop_ctrl = ctrl.clone();
        let stop_backend = backend.clone();
        let stop_ui = ui_weak.clone();
        ui.on_stop_ping(move || {
            let mut c = stop_ctrl.borrow_mut();
            c.cancel_ping(&stop_backend);
            if let Some(ui) = stop_ui.upgrade() {
                c.sync_ui(&ui);
            }
        });
        ui.on_ping_one(move |id| {
            let id_str = id.to_string();
            let mut c = ctrl.borrow_mut();
            if c.pinging {
                return;
            }
            if let Some(srv) = c.state.servers.iter().find(|s| s.id == id_str).cloned() {
                c.begin_ping(vec![srv], &backend);
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_ping_favorites(move || {
            let mut c = ctrl.borrow_mut();
            if c.pinging {
                return;
            }
            let batch: Vec<ServerEntry> = c
                .state
                .servers
                .iter()
                .filter(|s| s.profile_id == c.state.active_profile_id && s.favorite)
                .cloned()
                .collect();
            if batch.is_empty() {
                return;
            }
            c.begin_ping(batch, &backend);
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_ping_all(move || {
            let mut c = ctrl.borrow_mut();
            if c.pinging {
                return;
            }
            let mut batch: Vec<ServerEntry> = c
                .state
                .servers
                .iter()
                .filter(|s| s.profile_id == c.state.active_profile_id)
                .cloned()
                .collect();
            if c.state.settings.prefer_favs_on_all_ping {
                batch.sort_by_key(|s| !s.favorite);
            }
            if batch.is_empty() {
                return;
            }
            c.begin_ping(batch, &backend);
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let search_timer = slint::Timer::default();
        ui.on_search_changed(move |q| {
            let mut c = ctrl.borrow_mut();
            c.search = q.to_string();
            c.visible_limit = PAGE_STEP;
            let ctrl = ctrl.clone();
            let ui_weak = ui_weak.clone();
            search_timer.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(100),
                move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ctrl.borrow().sync_ui(&ui);
                    }
                },
            );
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_sort_changed(move |mode| {
            let mut c = ctrl.borrow_mut();
            c.sort_mode = mode;
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_proto_filter_changed(move |pf| {
            let mut c = ctrl.borrow_mut();
            c.proto_filter = pf;
            c.visible_limit = PAGE_STEP;
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_view_mode_changed(move |is_list| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.list_view = is_list;
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_select_profile(move |pid| {
            let pid_str = pid.to_string();
            let mut c = ctrl.borrow_mut();
            if c.state.active_profile_id != pid_str
                && c.state.profiles.iter().any(|p| p.id == pid_str)
            {
                c.cancel_ping(&backend);
                c.remember_current();
                c.switch_profile(pid_str.clone());
                c.save_state();
                c.push_log(format!("Активирован профиль · {pid_str}"));
                if c.is_connecting_or_connected() {
                    c.connect_current(&backend);
                }
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_paste_import_url(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            match arboard::Clipboard::new().and_then(|mut cb| cb.get_text()) {
                Ok(text) => {
                    let clean = text.trim().to_string();
                    if clean.is_empty() {
                        let mut c = ctrl.borrow_mut();
                        c.toast = if c.state.settings.language_en {
                            "Clipboard is empty"
                        } else {
                            "Буфер обмена пуст"
                        }
                        .into();
                        c.sync_ui(&ui);
                    } else {
                        ui.set_import_url(SharedString::from(clean.as_str()));
                        let mut c = ctrl.borrow_mut();
                        c.toast = if c.state.settings.language_en {
                            "Link pasted. Click Import."
                        } else {
                            "Ссылка вставлена — нажмите «Импортировать»"
                        }
                        .into();
                        c.sync_ui(&ui);
                    }
                }
                Err(e) => {
                    let mut c = ctrl.borrow_mut();
                    c.toast = format!("Ошибка буфера обмена: {e}");
                    c.sync_ui(&ui);
                }
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_import_subscription_url(move |url| {
            let url_str = url.trim().to_string();
            if url_str.is_empty() {
                return;
            }
            let mut c = ctrl.borrow_mut();
            if c.import_busy {
                return;
            }
            c.import_busy = true;
            c.toast = if c.state.settings.language_en {
                "Downloading subscription…"
            } else {
                "Загрузка подписки…"
            }
            .into();
            let pid = format!(
                "sub-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(1)
            );
            let _ = backend.send(ServiceCmd::ImportSubscription {
                url: url_str,
                profile_id: pid,
                is_refresh: false,
            });
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_import_url(SharedString::new());
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_refresh_profile(move |pid| {
            let pid_str = pid.to_string();
            let mut c = ctrl.borrow_mut();
            if c.import_busy {
                return;
            }
            if let Some(url) = c
                .state
                .profiles
                .iter()
                .find(|p| p.id == pid_str)
                .map(|p| p.source_url.clone())
                .filter(|u| !u.is_empty())
            {
                c.import_busy = true;
                c.toast = if c.state.settings.language_en {
                    "Refreshing subscription…"
                } else {
                    "Обновление подписки…"
                }
                .into();
                let _ = backend.send(ServiceCmd::ImportSubscription {
                    url,
                    profile_id: pid_str,
                    is_refresh: true,
                });
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_delete_profile(move |pid| {
            let pid_str = pid.to_string();
            let mut c = ctrl.borrow_mut();
            if c.import_busy {
                return;
            }
            let was_active = c.state.active_profile_id == pid_str;
            c.cancel_ping(&backend);
            c.state.last_server_by_profile.remove(&pid_str);
            c.state.profiles.retain(|p| p.id != pid_str);
            c.state.servers.retain(|s| s.profile_id != pid_str);
            c.store.remove_profile_raw_yaml(&pid_str);
            if was_active {
                if c.is_connecting_or_connected() {
                    c.disconnect(&backend);
                }
                let next = c
                    .state
                    .profiles
                    .first()
                    .map(|p| p.id.clone())
                    .unwrap_or_default();
                c.switch_profile(next);
            }
            c.save_state();
            let msg = if c.state.settings.language_en {
                "Subscription removed"
            } else {
                "Подписка удалена"
            }
            .to_owned();
            c.toast = msg.clone();
            c.push_log(msg);
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    bind_rule_controls(&ui, &ctrl, &backend);

    // Тест сайтов (M-6: не шлём в закрытый локальный прокси, если VPN отключён)
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_check_site(move |idx| {
            let i = idx as usize;
            let mut c = ctrl.borrow_mut();
            let Some(site) = c.sites.get(i) else {
                return;
            };
            let (host, path) = (site.host.clone(), site.path.clone());
            if c.telemetry.state != ConnState::Connected {
                c.toast = if c.state.settings.language_en {
                    "Connect to VPN first to test site reachability".into()
                } else {
                    "Сначала подключитесь к VPN, чтобы проверить доступность сайтов".into()
                };
                if let Some(ui) = ui_weak.upgrade() {
                    c.sync_ui(&ui);
                }
                return;
            }
            let en = c.state.settings.language_en;
            if let Some(st) = c.site_statuses.get_mut(i) {
                if st.checking {
                    return;
                }
                st.warning = false;
                st.checking = true;
                st.status = if en {
                    "Checking".into()
                } else {
                    "Проверка".into()
                };
                st.ok = false;
                st.failed = false;
            }
            let _ = backend.send(ServiceCmd::CheckSite {
                generation: c.site_generation,
                site_index: i,
                host,
                path,
                proxy_port: c.state.settings.mixed_port,
                check_tun: c.telemetry.tun_active,
            });
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_check_all_sites(move || {
            let mut c = ctrl.borrow_mut();
            if c.telemetry.state != ConnState::Connected {
                c.toast = if c.state.settings.language_en {
                    "Connect to VPN first to test site reachability".into()
                } else {
                    "Сначала подключитесь к VPN, чтобы проверить доступность сайтов".into()
                };
                if let Some(ui) = ui_weak.upgrade() {
                    c.sync_ui(&ui);
                }
                return;
            }
            let port = c.state.settings.mixed_port;
            let en = c.state.settings.language_en;
            for i in 0..c.sites.len() {
                if let Some(st) = c.site_statuses.get_mut(i) {
                    if st.checking {
                        continue;
                    }
                    st.warning = false;
                    st.checking = true;
                    st.status = if en {
                        "Checking".into()
                    } else {
                        "Проверка".into()
                    };
                    st.ok = false;
                    st.failed = false;
                }
                let _ = backend.send(ServiceCmd::CheckSite {
                    generation: c.site_generation,
                    site_index: i,
                    host: c.sites[i].host.clone(),
                    path: c.sites[i].path.clone(),
                    proxy_port: port,
                    check_tun: c.telemetry.tun_active,
                });
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_clear_logs(move || {
            let mut c = ctrl.borrow_mut();
            c.logs.clear();
            c.push_log("Журнал очищен".into());
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    // Настройки ядра, сети, пинга и GitHub-обновлений
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_pref_favs_first(move |v| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.prefer_favs_on_all_ping = v;
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_pref_auto_sort(move |v| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.auto_sort_after_ping = v;
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_set_core_engine(move |idx| {
            let mut c = ctrl.borrow_mut();
            let eng = CoreEngine::from_index(idx);
            if eng == c.state.settings.core_engine {
                return;
            }
            c.cancel_ping(&backend);
            c.state.settings.core_engine = eng;
            c.save_state();
            let msg = if c.state.settings.language_en {
                format!("Selected core — {}", eng.label())
            } else {
                format!("Выбрано ядро: {}", eng.label())
            };
            c.toast = msg.clone();
            c.push_log(msg);
            if c.is_connecting_or_connected() {
                c.connect_current(&backend);
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_set_system_proxy(move |enable| {
            let mut c = ctrl.borrow_mut();
            c.request_proxy(enable, &backend);
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        ui.on_set_keep_connections(move |keep| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.keep_connections_on_switch = keep;
            c.save_state();
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_set_recovery_block(move |enable| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.block_during_tun_recovery = enable;
            c.save_state();
            if c.is_connecting_or_connected() {
                let _ = backend.send(ServiceCmd::SetRecoveryBlock(enable));
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_set_enable_tun(move |enable| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.enable_tun = enable;
            c.save_state();
            if enable && !c.is_admin {
                let msg = if c.state.settings.language_en {
                    "TUN requires Administrator rights — click «Run as Admin (UAC)»".to_string()
                } else {
                    "Режим TUN требует прав администратора — нажмите «Запустить от админа»"
                        .to_string()
                };
                c.toast = msg.clone();
                c.push_log(msg);
            } else {
                c.push_log(format!(
                    "Режим TUN: {}",
                    if enable {
                        "включён"
                    } else {
                        "выключен"
                    }
                ));
                if matches!(
                    c.telemetry.state,
                    ConnState::Connected | ConnState::Connecting | ConnState::Error(_)
                ) {
                    c.connect_current(&backend);
                }
            }
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_relaunch_as_admin(move || {
            let elevated = ctrl.borrow().is_admin;
            match if elevated {
                sysinfo::relaunch_standard()
            } else {
                sysinfo::relaunch_as_admin()
            } {
                Ok(()) => {
                    let _ = backend.send(ServiceCmd::Shutdown);
                    let _ = slint::quit_event_loop();
                }
                Err(e) => {
                    let mut c = ctrl.borrow_mut();
                    c.toast = e.clone();
                    c.push_log(e);
                    if let Some(ui) = ui_weak.upgrade() {
                        c.sync_ui(&ui);
                    }
                }
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_install_update(move || {
            let mut c = ctrl.borrow_mut();
            if c.update_busy {
                return;
            }
            if let Some(info) = c.update_info.clone().filter(|info| info.has_update) {
                c.update_busy = true;
                c.update_downloading = true;
                c.update_status = if c.state.settings.language_en {
                    "Downloading and verifying Setup. Fjord will close when Setup opens."
                } else {
                    "Загружаем и проверяем установщик. Когда он откроется, Fjord закроется."
                }
                .into();
                let _ = backend.send(ServiceCmd::InstallUpdate(info));
                if let Some(ui) = weak.upgrade() {
                    c.sync_ui(&ui);
                }
            }
        });
    }
    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_auto_check_updates(move |v| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.auto_check_updates = v;
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        ui.on_set_include_beta_updates(move |v| {
            let mut c = ctrl.borrow_mut();
            c.state.settings.include_beta_updates = v;
            c.update_info = None;
            c.update_available = false;
            c.update_checked_ok = false;
            c.update_status.clear();
            c.update_url = "https://github.com/NoLimits97/fjord-vpn/releases".into();
            c.save_state();
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        let ui_weak = ui_weak.clone();
        let backend = backend.clone();
        ui.on_check_github_updates(move || {
            let mut c = ctrl.borrow_mut();
            if c.update_busy {
                return;
            }
            c.update_busy = true;
            c.update_downloading = false;
            c.update_checked_ok = false;
            c.update_status = if c.state.settings.language_en {
                "Checking GitHub releases…"
            } else {
                "Проверка релизов GitHub…"
            }
            .into();
            let _ = backend.send(ServiceCmd::CheckUpdates {
                repo: c.state.settings.github_repo.clone(),
                include_beta: c.state.settings.include_beta_updates,
            });
            if let Some(ui) = ui_weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    {
        let ctrl = ctrl.clone();
        ui.on_open_release_url(move || {
            let url = ctrl.borrow().update_url.clone();
            if !url.is_empty() {
                let _ = webbrowser::open(&url);
            }
        });
    }

    {
        let mut c = ctrl.borrow_mut();
        match recovery {
            Ok(restored) => {
                if restored {
                    c.push_log("Восстановлены прежние настройки прокси Windows".into());
                }
                if c.state.settings.system_proxy || c.state.settings.enable_tun {
                    c.connect_current(&backend);
                }
            }
            Err(e) => c.toast = format!("Не удалось восстановить системный прокси Windows — {e}"),
        }
        c.sync_ui(&ui);
    }

    {
        let ctrl = ctrl.clone();
        let weak = ui.as_weak();
        ui.on_create_admin_shortcut(move || {
            let mut c = ctrl.borrow_mut();
            let en = c.state.settings.language_en;
            c.toast = match sysinfo::admin_shortcut() {
                Ok(()) if en => "Administrator shortcut created on the desktop.",
                Ok(()) => "Ярлык «Fjord VPN (Admin)» создан на рабочем столе.",
                Err(_) if en => "Could not create shortcut. Check desktop permissions or an existing shortcut.",
                Err(_) => "Не удалось создать ярлык. Проверьте права на рабочий стол и наличие одноимённого ярлыка.",
            }.into();
            if let Some(ui) = weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }
    {
        let ctrl = ctrl.clone();
        let weak = ui.as_weak();
        ui.on_add_site(move |raw| {
            let Some(ui) = weak.upgrade() else { return };
            let mut c = ctrl.borrow_mut();
            let en = c.state.settings.language_en;
            let message = match Site::parse(raw.as_str()) {
                None => {
                    if en {
                        "Enter a domain or HTTPS URL without credentials (port 443)."
                    } else {
                        "Введите домен или HTTPS-ссылку без логина и пароля (порт 443)."
                    }
                }
                Some(site)
                    if c.sites
                        .iter()
                        .any(|s| s.host == site.host && s.path == site.path) =>
                {
                    if en {
                        "Site already in list."
                    } else {
                        "Этот сайт уже в списке."
                    }
                }
                Some(site) => {
                    c.sites.push(site);
                    c.site_statuses.push(SiteStatus {
                        status: if en {
                            "Click to test"
                        } else {
                            "Проверить"
                        }
                        .into(),
                        ..Default::default()
                    });
                    c.persist_sites();
                    ui.set_site_url(SharedString::new());
                    ""
                }
            };
            c.toast = message.into();
            c.sync_ui(&ui);
        });
    }
    {
        let ctrl = ctrl.clone();
        let weak = ui.as_weak();
        ui.on_remove_site(move |idx| {
            let mut c = ctrl.borrow_mut();
            let i = idx as usize;
            if !(SITES.len()..c.sites.len()).contains(&i)
                || c.site_statuses.iter().any(|s| s.checking)
            {
                return;
            }
            c.site_generation = c.site_generation.wrapping_add(1);
            c.sites.remove(i);
            c.site_statuses.remove(i);
            c.persist_sites();
            c.toast.clear();
            if let Some(ui) = weak.upgrade() {
                c.sync_ui(&ui);
            }
        });
    }

    // Автопроверка обновлений при запуске (если включена)
    {
        let mut c = ctrl.borrow_mut();
        if c.state.settings.auto_check_updates && !c.state.settings.github_repo.trim().is_empty() {
            c.update_busy = true;
            c.update_downloading = false;
            c.update_checked_ok = false;
            c.update_status = if c.state.settings.language_en {
                "Checking GitHub releases…"
            } else {
                "Проверка релизов GitHub…"
            }
            .into();
            let _ = backend.send(ServiceCmd::CheckUpdates {
                repo: c.state.settings.github_repo.clone(),
                include_beta: c.state.settings.include_beta_updates,
            });
            c.sync_ui(&ui);
        }
    }

    ui.show()?;
    #[cfg(windows)]
    sysinfo::size_for_work_area(ui.window());
    // M-3: синхронизируем фактическое число колонок сетки сразу после показа окна.
    {
        let desired = (ui.get_desired_grid_cols() as usize).clamp(1, 6);
        let mut c = ctrl.borrow_mut();
        if c.grid_cols != desired {
            c.grid_cols = desired;
            c.sync_ui(&ui);
        }
    }
    let initial_dark = ctrl.borrow().state.settings.dark_theme;
    sysinfo::apply_window_titlebar_theme(initial_dark);
    slint::Timer::single_shot(std::time::Duration::from_millis(60), move || {
        sysinfo::apply_window_titlebar_theme(initial_dark);
    });
    let run_res = slint::run_event_loop_until_quit();
    let _ = backend.send(ServiceCmd::Shutdown);
    drop(ctrl.borrow_mut().writer.take());
    let _ = worker.join();
    run_res
}

#[cfg(test)]
mod server_tests {
    use super::*;

    #[test]
    fn http_denial_and_mixed_results_are_not_network_outages() {
        let ok = Ok((200, 1));
        let denied = Ok((403, 2));
        let timeout = Err("таймаут TLS".to_string());
        assert_eq!(site_flags(&ok, Some(&ok)), (true, false));
        assert_eq!(site_flags(&denied, Some(&denied)), (false, false));
        assert_eq!(site_flags(&ok, Some(&timeout)), (false, false));
        assert_eq!(site_flags(&timeout, None), (false, true));
        assert_eq!(site_label(&timeout, false), "таймаут");
    }

    #[test]
    fn selection_uses_current_results_and_confirmed_peer() {
        let dir = std::env::temp_dir().join(format!(
            "fjord-events-{}",
            service::generate_session_secret()
        ));
        let mut c = Controller::new(Store::new(dir.clone()), false);
        c.state.active_profile_id = "demo".into();
        c.state.active_server_id = "A".into();
        for (name, protocol, ms) in [
            ("A", "VLESS", 10),
            ("B", "Hysteria2", 20),
            ("C", "Hysteria2", 30),
        ] {
            c.state.servers.push(serde_json::from_value(serde_json::json!({
                "id":name,"profile_id":"demo","city":name,"country":"DE","flag_code":"de",
                "protocol":protocol,"favorite":true,"latency_ms":ms,"endpoint":"demo.invalid:443",
                "clash_proxy_name":name
            })).unwrap());
        }
        c.proto_filter = 1;
        c.pinging = true;
        c.sort_mode = 1;
        c.order_dirty = true;
        let start = c.last_order;
        assert!(!c.refresh_order_due(start + std::time::Duration::from_millis(999)));
        assert!(c.refresh_order_due(start + std::time::Duration::from_secs(1)));
        assert!(!c.refresh_order_due(start + std::time::Duration::from_secs(2)));
        c.pinging = false;
        assert_eq!(c.best().unwrap().0.id, "B");
        c.measurements
            .insert("B".into(), Err(clash_api::DelayError::Timeout));
        assert_eq!(c.best().unwrap().0.id, "C");
        let mut results = c.filtered();
        results.sort_by_key(|s| c.current_latency(s).unwrap_or(u32::MAX));
        assert_eq!(results[0].id, "C");
        assert_eq!(c.current_latency(results[1]), None);
        c.ping_busy.insert("C".into());
        assert!(c.best().is_none());
        c.ping_busy.clear();
        c.search = "Paris".into();
        assert!(c.best().is_none());
        c.telemetry = TelemetrySnapshot {
            state: ConnState::Connected,
            session_id: 42,
            server_id: "A".into(),
            ..Default::default()
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        c.select_node(c.state.servers[1].clone(), &tx);
        c.select_node(c.state.servers[2].clone(), &tx);
        assert_eq!(c.state.active_server_id, "A");
        let mut snap = c.telemetry.clone();
        snap.server_id = "C".into();
        assert!(c.accept_telemetry(snap.clone()));
        snap.session_id = 41;
        snap.server_id = "B".into();
        assert!(!c.accept_telemetry(snap));
        assert_eq!(c.state.active_server_id, "C");
        assert!(c.pending_server.is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn renamed_single_endpoint_keeps_favorite_and_selection() {
        let mut state = AppState {
            active_profile_id: "demo".into(),
            active_server_id: "old".into(),
            ..Default::default()
        };
        let mut node:ServerEntry=serde_json::from_value(serde_json::json!({"id":"old","profile_id":"demo","city":"Berlin","protocol":"VLESS","endpoint":"demo.invalid:1234","favorite":true})).unwrap();
        state.servers.push(node.clone());
        node.city = "Germany".into();
        node.id = "new".into();
        node.favorite = false;
        assert_eq!(
            reconcile_subscription(&mut state, "demo", vec![node], true).as_deref(),
            Some("new")
        );
        assert!(state.servers[0].favorite);
    }

    #[test]
    fn custom_sites_preserve_https_targets_and_deduplicate() {
        let site = Site::parse(" HTTPS://Example.org:443/test?q=1#fragment ").unwrap();
        assert_eq!(site.url(), "https://example.org/test?q=1");
        assert_eq!(site.name, "example.org/test");
        let (_, host, path) = SITES[0];
        let list = site_list(&[
            format!("https://{host}{path}"),
            site.url(),
            "example.org/test?q=1".into(),
        ]);
        assert_eq!(list.len(), SITES.len() + 1);
        for invalid in [
            "",
            "http://example.org",
            "https://user:pw@example.org",
            "example.org:8080",
            "a b",
            "example.org\nheader",
        ] {
            assert!(Site::parse(invalid).is_none());
        }
    }

    #[test]
    fn each_site_has_a_distinct_target() {
        let hosts: HashSet<_> = SITES.iter().map(|(_, host, _)| host).collect();
        assert_eq!(hosts.len(), SITES.len());
    }

    #[test]
    fn ping_updates_only_matching_cells_even_when_sorted_differently() {
        let models = ServerModels::default();
        let item = |id: &str| ServerItem {
            valid: true,
            id: id.into(),
            latency_ms: -2,
            ..Default::default()
        };
        let a = item("a");
        let b = item("b");
        reconcile(&models.list, vec![a.clone(), b.clone()]);
        reconcile(&models.quick, vec![b.clone(), a.clone()]);
        reconcile(
            &models.grid,
            vec![ServerGridRow {
                col_count: 3,
                c0: a.clone(),
                c1: b.clone(),
                ..Default::default()
            }],
        );
        models.update_latency("b", 30);
        assert_eq!(models.list.row_data(0).unwrap().latency_ms, -2);
        assert_eq!(models.list.row_data(1).unwrap().latency_ms, 30);
        assert_eq!(models.quick.row_data(0).unwrap().latency_ms, 30);
        let row = models.grid.row_data(0).unwrap();
        assert_eq!(row.c0.latency_ms, -2);
        assert_eq!(row.c1.latency_ms, 30);
        assert!(!row.c2.valid);
        reconcile(&models.list, vec![b]);
        assert_eq!(models.list.row_count(), 1);
        assert_eq!(models.list.row_data(0).unwrap().id.as_str(), "b");
    }

    #[test]
    fn strips_duplicate_leading_flag_emoji_only_for_known_flags() {
        assert_eq!(
            display_server_city("🇸🇪 🎮 ⚡ ⭐ LTE Авто - Швеция", "se"),
            "LTE Авто - Швеция"
        );
        assert_eq!(display_server_city("🇩🇪 - Франкфурт", "de"), "Франкфурт");
        assert_eq!(display_server_city("Хельсинки", "fi"), "Хельсинки");
        assert_eq!(display_server_city("🇸🇪 Unknown", "local"), "🇸🇪 Unknown");
    }
}
