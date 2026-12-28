//! Единый фоновый контроллер сетевых ядер Fjord VPN (`mihomo` / `clash-rs`):
//! - Clash Controller API + System Proxy + FjordTUN
//! - Импорт/обновление подписок по URL, параллельный пинг и проверка доступности сайтов.

mod batch;

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time;

use crate::clash_api::{self, LiveConnItem};
use crate::core_manager::{build_clash_runtime_yaml, spawn_external_core, CoreDiscovery};
use crate::store::{CoreEngine, RouteMode, RoutingConfig, ServerEntry};
use crate::subscription::{fetch_subscription, ImportedSubscription};
use crate::sysproxy::SystemProxyGuard;
use crate::updater::{check_github_updates, UpdateInfo};

pub static IN_TRAY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const CHART_POINTS: usize = 36;
pub const SITE_SLOTS: usize = 2;
const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnState {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub state: ConnState,
    pub session_id: u64,
    pub server_id: String,
    pub route_mode: RouteMode,
    pub mode_label: String,
    pub core_version: String,
    pub tunnel_local: String,
    pub tunnel_peer: String,
    pub endpoint: String,
    #[allow(dead_code)]
    pub mtu: u16,
    pub handshake_ok: bool,
    pub connection_count: usize,
    #[allow(dead_code)]
    pub dropped: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub down_bps: f64,
    pub up_bps: f64,
    pub last_rtt_ms: Option<u32>,
    pub uptime_secs: u64,
    pub down_history: Vec<f32>,
    pub up_history: Vec<f32>,
    pub live_connections: Vec<LiveConnItem>,
    pub system_proxy_active: bool,
    pub tun_active: bool,
    pub ipv6_bypass: bool,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            state: ConnState::Disconnected,
            session_id: 0,
            server_id: String::new(),
            route_mode: RouteMode::Rule,
            mode_label: CoreEngine::Mihomo.label().into(),
            core_version: String::new(),
            tunnel_local: "127.0.0.1:17890".into(),
            tunnel_peer: "—".into(),
            endpoint: "—".into(),
            mtu: 1280,
            handshake_ok: false,
            connection_count: 0,
            dropped: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            down_bps: 0.0,
            up_bps: 0.0,
            last_rtt_ms: None,
            uptime_secs: 0,
            down_history: vec![0.0; CHART_POINTS],
            up_history: vec![0.0; CHART_POINTS],
            live_connections: Vec::new(),
            system_proxy_active: false,
            tun_active: false,
            ipv6_bypass: false,
        }
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;

    #[tokio::test]
    async fn stop_does_not_detach_an_unresponsive_session() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let handle = tokio::spawn(async move {
            let _ = rx.recv().await;
            std::future::pending::<()>().await;
        });
        let observer = handle.abort_handle();
        stop_active(&mut Some(tx), &mut Some(handle)).await;
        assert!(observer.is_finished());
    }

    #[cfg(windows)]
    #[test]
    fn unknown_adapter_never_reports_ready() {
        assert!(crate::sysinfo::tun_status(
            "Fjord-absent-unit-test-adapter",
            &[Ipv4Addr::LOCALHOST]
        )
        .is_err());
    }

    #[test]
    fn redacts_subscription_tokens_in_logs() {
        assert_eq!(
            redact_url_for_log("https://sub.example.com/api/v1/client/secret123?token=abc#MyVPN"),
            "https://sub.example.com/…"
        );
        assert_eq!(
            redact_url_for_log("http://127.0.0.1:8080/sub"),
            "http://127.0.0.1:8080/…"
        );
    }
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    Telemetry(TelemetrySnapshot),
    Log(String),
    SwitchFailed {
        session_id: u64,
        server_id: String,
        error: String,
    },
    ProxyApplied {
        session_id: u64,
        requested: bool,
        active: bool,
    },
    SessionWarning {
        session_id: u64,
        error: String,
    },
    PingProgress {
        generation: u64,
        checked: usize,
        total: usize,
        server_id: String,
        result: Result<u32, clash_api::DelayError>,
    },
    PingFinished {
        generation: u64,
        total: usize,
        reason: Option<String>,
    },
    SubscriptionImported {
        profile_id: String,
        is_refresh: bool,
        result: Result<ImportedSubscription, String>,
    },
    SiteCheckResult {
        generation: u64,
        site_index: usize,
        proxy: Result<(u16, u32), String>,
        windows: Option<Result<(u16, u32), String>>,
    },
    UpdateChecked(Result<UpdateInfo, String>),
    SetupLaunched(Result<(), String>),
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ServiceCmd {
    ConnectExternal {
        session_id: u64,
        engine: CoreEngine,
        servers: Vec<ServerEntry>,
        selected: ServerEntry,
        routing: RoutingConfig,
        mixed_port: u16,
        controller_port: u16,
        enable_sysproxy: bool,
        enable_tun: bool,
        route_mode: RouteMode,
        data_dir: PathBuf,
    },
    SetRouteMode(RouteMode),
    InstallUpdate(UpdateInfo),
    CheckUpdates {
        repo: String,
        include_beta: bool,
    },
    SelectExternalProxy {
        server_id: String,
        proxy_name: String,
        endpoint: String,
    },
    SetSystemProxy {
        enable: bool,
        mixed_port: u16,
    },
    Disconnect(u64),
    #[allow(dead_code)]
    SendTestBurst {
        count: usize,
    },
    PingBatch {
        generation: u64,
        servers: Vec<ServerEntry>,
        engine: CoreEngine,
        data_dir: PathBuf,
        use_controller: bool,
    },
    StopPing,
    ImportSubscription {
        url: String,
        profile_id: String,
        is_refresh: bool,
    },
    CheckSite {
        generation: u64,
        site_index: usize,
        host: String,
        path: String,
        proxy_port: u16,
        check_tun: bool,
    },
    Shutdown,
}

#[derive(Clone)]
struct ControllerHandle {
    port: u16,
    secret: String,
}

enum SessionMsg {
    Stop,
    Burst,
    SwitchProxy {
        server_id: String,
        name: String,
        endpoint: String,
    },
    ToggleSysProxy {
        enable: bool,
        mixed_port: u16,
    },
    SwitchMode(RouteMode),
}

pub fn spawn_backend<F>(
    emit: F,
) -> (
    mpsc::UnboundedSender<ServiceCmd>,
    std::thread::JoinHandle<()>,
)
where
    F: Fn(UiEvent) + Send + Sync + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<ServiceCmd>();
    let emit = Arc::new(emit);

    let worker = std::thread::Builder::new()
        .name("fjord-vpn-core".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("Tokio runtime init failed");

            rt.block_on(async move {
                let mut active_task: Option<tokio::task::JoinHandle<()>> = None;
                let mut active_ctrl: Option<mpsc::UnboundedSender<SessionMsg>> = None;
                let mut active_ping = None;
                let mut active_api: Option<ControllerHandle> = None;
                let site_slots = Arc::new(tokio::sync::Semaphore::new(SITE_SLOTS));
                let mut site_tasks: JoinSet<()> = JoinSet::new();

                while let Some(cmd) = rx.recv().await {
                    while site_tasks.try_join_next().is_some() {}
                    if matches!(
                        &cmd,
                        ServiceCmd::ConnectExternal { .. }
                            | ServiceCmd::Shutdown
                            | ServiceCmd::Disconnect(_)
                            | ServiceCmd::StopPing
                            | ServiceCmd::PingBatch { .. }
                    ) {
                        batch::stop(&mut active_ping).await;
                    }
                    if matches!(
                        &cmd,
                        ServiceCmd::ConnectExternal { .. }
                            | ServiceCmd::Disconnect(_)
                            | ServiceCmd::Shutdown
                    ) {
                        site_tasks.abort_all();
                    }
                    match cmd {
                        ServiceCmd::ConnectExternal {
                            session_id,
                            engine,
                            servers,
                            selected,
                            routing,
                            mixed_port,
                            controller_port,
                            enable_sysproxy,
                            enable_tun,
                            route_mode,
                            data_dir,
                        } => {
                            stop_active(&mut active_ctrl, &mut active_task).await;

                            let secret = generate_session_secret();
                            active_api = Some(ControllerHandle {
                                port: controller_port,
                                secret: secret.clone(),
                            });

                            let (s_tx, s_rx) = mpsc::unbounded_channel();
                            active_ctrl = Some(s_tx);
                            let emit_clone = emit.clone();
                            active_task = Some(tokio::spawn(async move {
                                run_external_session(
                                    session_id,
                                    engine,
                                    servers,
                                    selected,
                                    routing,
                                    mixed_port,
                                    controller_port,
                                    secret,
                                    enable_sysproxy,
                                    enable_tun,
                                    route_mode,
                                    data_dir,
                                    s_rx,
                                    emit_clone,
                                )
                                .await;
                            }));
                        }
                        ServiceCmd::SetRouteMode(mode) => {
                            if let Some(ctrl) = &active_ctrl {
                                let _ = ctrl.send(SessionMsg::SwitchMode(mode));
                            }
                        }
                        ServiceCmd::InstallUpdate(info) => {
                            let notify = emit.clone();
                            tokio::spawn(async move {
                                notify(UiEvent::SetupLaunched(
                                    crate::updater::install_update(&info).await,
                                ));
                            });
                        }
                        ServiceCmd::CheckUpdates { repo, include_beta } => {
                            let emit_clone = emit.clone();
                            tokio::spawn(async move {
                                let res = check_github_updates(&repo, include_beta).await;
                                emit_clone(UiEvent::UpdateChecked(res));
                            });
                        }
                        ServiceCmd::SelectExternalProxy {
                            server_id,
                            proxy_name,
                            endpoint,
                        } => {
                            if let Some(ctrl) = &active_ctrl {
                                let _ = ctrl.send(SessionMsg::SwitchProxy {
                                    server_id,
                                    name: proxy_name,
                                    endpoint,
                                });
                            }
                        }
                        ServiceCmd::SetSystemProxy { enable, mixed_port } => {
                            if let Some(ctrl) = &active_ctrl {
                                let _ =
                                    ctrl.send(SessionMsg::ToggleSysProxy { enable, mixed_port });
                            }
                        }
                        ServiceCmd::Disconnect(session_id) => {
                            stop_active(&mut active_ctrl, &mut active_task).await;
                            active_api = None;
                            emit(UiEvent::Log("Отключено пользователем".into()));
                            emit(UiEvent::Telemetry(TelemetrySnapshot {
                                session_id,
                                ..Default::default()
                            }));
                        }
                        ServiceCmd::SendTestBurst { count: _ } => {
                            if let Some(ctrl) = &active_ctrl {
                                let _ = ctrl.send(SessionMsg::Burst);
                            } else {
                                emit(UiEvent::Log(
                                    "Тестовый пакет не отправлен: нет активного подключения".into(),
                                ));
                            }
                        }
                        ServiceCmd::StopPing => {}
                        ServiceCmd::PingBatch {
                            generation,
                            servers,
                            engine,
                            data_dir,
                            use_controller,
                        } => {
                            let api = if use_controller
                                && active_task.as_ref().is_some_and(|t| !t.is_finished())
                            {
                                active_api.clone()
                            } else {
                                None
                            };
                            active_ping = Some(batch::start(
                                generation,
                                servers,
                                engine,
                                data_dir,
                                api,
                                emit.clone(),
                            ));
                        }
                        ServiceCmd::ImportSubscription {
                            url,
                            profile_id,
                            is_refresh,
                        } => {
                            let emit_clone = emit.clone();
                            tokio::spawn(async move {
                                emit_clone(UiEvent::Log(format!(
                                    "{}: {}",
                                    if is_refresh {
                                        "Обновление подписки"
                                    } else {
                                        "Загрузка подписки"
                                    },
                                    redact_url_for_log(&url)
                                )));
                                let result = fetch_subscription(&url, &profile_id).await;
                                emit_clone(UiEvent::SubscriptionImported {
                                    profile_id,
                                    is_refresh,
                                    result,
                                });
                            });
                        }
                        ServiceCmd::CheckSite {
                            generation,
                            site_index,
                            host,
                            path,
                            proxy_port,
                            check_tun,
                        } => {
                            let emit_clone = emit.clone();
                            let slots = site_slots.clone();
                            site_tasks.spawn(async move {
                                let Ok(_permit) = slots.acquire_owned().await else {
                                    return;
                                };
                                let proxy =
                                    clash_api::check_site(Some(proxy_port), &host, &path).await;
                                let windows = if check_tun {
                                    Some(clash_api::check_site(None, &host, &path).await)
                                } else {
                                    None
                                };
                                emit_clone(UiEvent::SiteCheckResult {
                                    generation,
                                    site_index,
                                    proxy,
                                    windows,
                                });
                            });
                        }
                        ServiceCmd::Shutdown => {
                            stop_active(&mut active_ctrl, &mut active_task).await;
                            break;
                        }
                    }
                }
                site_tasks.abort_all();
                batch::stop(&mut active_ping).await;
            });
        })
        .expect("failed to spawn fjord-vpn-core thread");

    (tx, worker)
}

pub(crate) fn generate_session_secret() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u128(nanos);
    h1.write_u64(seq);
    h1.write_u32(pid);

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(h1.finish());
    h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));

    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

fn redact_url_for_log(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(pos) = trimmed.find("://") {
        let rest = &trimmed[pos + 3..];
        let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        format!("{}://{}/…", &trimmed[..pos], &rest[..host_end])
    } else {
        "***".into()
    }
}

async fn stop_active(
    ctrl: &mut Option<mpsc::UnboundedSender<SessionMsg>>,
    task: &mut Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(tx) = ctrl.take() {
        let _ = tx.send(SessionMsg::Stop);
    }
    if let Some(mut handle) = task.take() {
        if time::timeout(Duration::from_secs(3), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
}

fn check_ports(mixed: u16, controller: u16) -> Result<(), String> {
    if mixed == controller || mixed == 0 || controller == 0 {
        return Err("Для прокси и контроллера нужны разные ненулевые порты".into());
    }
    for port in [mixed, controller] {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .map_err(|e| format!("Порт 127.0.0.1:{port} занят или недоступен ({e})"))?;
    }
    Ok(())
}

// The controller can be healthy even when another process owns the proxy listener.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn check_listeners(pid: u32, ports: &[u16]) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    let mut buffer = vec![0u32; 1024];
    for _ in 0..4 {
        let mut bytes = (buffer.len() * 4) as u32;
        // SAFETY: IP Helper receives the allocated byte count and a DWORD-aligned buffer.
        let rc = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut bytes,
                0,
                2,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == 122 {
            buffer.resize((bytes as usize).div_ceil(4), 0);
            continue;
        }
        if rc != 0 {
            return Err(format!("Windows TCP table: {rc}"));
        }
        let n = buffer[0] as usize;
        if n > (buffer.len() - 1) * 4 / std::mem::size_of::<MIB_TCPROW_OWNER_PID>() {
            return Err("Некорректная таблица портов Windows".into());
        }
        // SAFETY: the count prefix is followed by n DWORD-aligned TCP rows, checked above.
        let rows = unsafe {
            std::slice::from_raw_parts(buffer[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>(), n)
        };
        for &port in ports {
            if !rows.iter().any(|r| {
                r.dwOwningPid == pid
                    && r.dwLocalAddr.to_ne_bytes() == [127, 0, 0, 1]
                    && u16::from_be(r.dwLocalPort as u16) == port
            }) {
                return Err(format!(
                    "Ядро не открыло 127.0.0.1:{port}. Проверьте конфликт портов."
                ));
            }
        }
        return Ok(());
    }
    Err("Не удалось проверить владельца порта".into())
}

#[cfg(not(windows))]
pub(crate) fn check_listeners(_: u32, ports: &[u16]) -> Result<(), String> {
    for &port in ports {
        std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn rejects_an_occupied_port_and_checks_ownership() {
    let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = occupied.local_addr().unwrap().port();
    assert!(check_ports(port, if port == 19091 { 19092 } else { 19091 }).is_err());
    assert!(check_ports(17890, 17890).is_err());
    check_listeners(std::process::id(), &[port]).unwrap();
    #[cfg(windows)]
    assert!(check_listeners(0, &[port]).is_err());
}

async fn verify_node(
    port: u16,
    secret: &str,
    name: &str,
    mode: RouteMode,
) -> Result<Option<u32>, String> {
    if mode == RouteMode::Direct {
        return Ok(None);
    }
    match clash_api::delay_proxy(port, secret, name, DELAY_TEST_URL, 3500).await {
        Ok(ms) => Ok(Some(ms)),
        Err(clash_api::DelayError::Controller(e)) => Err(e),
        Err(first) => clash_api::delay_proxy(
            port,
            secret,
            name,
            "https://www.cloudflare.com/cdn-cgi/trace",
            3500,
        )
        .await
        .map(Some)
        .map_err(|e| format!("«{name}»: обе проверки HTTPS через узел не прошли ({first}, {e})")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_external_session<F>(
    session_id: u64,
    engine: CoreEngine,
    servers: Vec<ServerEntry>,
    selected: ServerEntry,
    routing: RoutingConfig,
    mixed_port: u16,
    controller_port: u16,
    secret: String,
    enable_sysproxy: bool,
    enable_tun: bool,
    route_mode: RouteMode,
    data_dir: PathBuf,
    mut ctrl: mpsc::UnboundedReceiver<SessionMsg>,
    emit: Arc<F>,
) where
    F: Fn(UiEvent) + Send + Sync + 'static,
{
    let mut sysproxy = SystemProxyGuard::new();
    let mut snap = TelemetrySnapshot {
        state: ConnState::Connecting,
        session_id,
        server_id: selected.id.clone(),
        route_mode,
        mode_label: engine.label().into(),
        tunnel_local: format!("127.0.0.1:{mixed_port}"),
        tunnel_peer: selected.proxy_name().to_string(),
        endpoint: selected.endpoint.clone(),
        mtu: selected.mtu,
        ..TelemetrySnapshot::default()
    };
    emit(UiEvent::Telemetry(snap.clone()));

    let discovery = CoreDiscovery::find(&data_dir);
    let Some(binary) = discovery.path_for(engine).map(PathBuf::from) else {
        let msg = format!(
            "Ядро {} не найдено. Положите бинарник в папку cores/ или выберите другое ядро в Настройках.",
            engine.label()
        );
        snap.state = ConnState::Error(msg.clone());
        emit(UiEvent::Log(msg));
        emit(UiEvent::Telemetry(snap));
        return;
    };

    let elevated = crate::sysinfo::is_elevated();
    let effective_tun = enable_tun && elevated;
    if enable_tun && !elevated {
        emit(UiEvent::Log(
            "Режим TUN не запущен: требуются права администратора Windows (нажмите «Запустить от админа»)".into(),
        ));
    }

    if enable_tun && !elevated && !enable_sysproxy {
        snap.state = ConnState::Error("Для TUN запустите Fjord от имени администратора".into());
        emit(UiEvent::Telemetry(snap));
        return;
    }

    let profile = if engine == CoreEngine::Mihomo
        && effective_tun
        && !selected.profile_id.contains(['/', '\\'])
    {
        let path =
            crate::store::Store::new(data_dir.clone()).profile_raw_yaml_path(&selected.profile_id);
        fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_yaml::from_str::<serde_yaml::Value>(&text).ok())
    } else {
        None
    };

    let cfg_result = build_clash_runtime_yaml(
        &servers,
        selected.proxy_name(),
        &routing,
        mixed_port,
        controller_port,
        &secret,
        effective_tun,
        // Never start in GLOBAL while its initial choice may still be DIRECT.
        if route_mode == RouteMode::Global {
            "rule"
        } else {
            route_mode.as_clash()
        },
        (engine == CoreEngine::Mihomo)
            .then_some(profile.as_ref().unwrap_or(&serde_yaml::Value::Null)),
    );

    let config_text = match cfg_result {
        Ok(c) => c,
        Err(err) => {
            snap.state = ConnState::Error(err.clone());
            emit(UiEvent::Log(err));
            emit(UiEvent::Telemetry(snap));
            return;
        }
    };

    emit(UiEvent::Log(format!(
        "Запуск {} ({}) · mixed 127.0.0.1:{mixed_port}",
        engine.label(),
        binary
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("core")
    )));

    if let Err(error) = check_ports(mixed_port, controller_port) {
        snap.state = ConnState::Error(error.clone());
        emit(UiEvent::Log(error));
        emit(UiEvent::Telemetry(snap));
        return;
    }
    let (mut child, _cfg_path, _job_guard) =
        match spawn_external_core(engine, &binary, &data_dir, &config_text, effective_tun) {
            Ok(v) => v,
            Err(err) => {
                snap.state = ConnState::Error(err.clone());
                emit(UiEvent::Log(err));
                emit(UiEvent::Telemetry(snap));
                return;
            }
        };

    if let Some(stdout) = child.stdout.take() {
        let emit_log = emit.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    emit_log(UiEvent::Log(format!(
                        "[core] {}",
                        truncate_line(&line, 180)
                    )));
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let emit_log = emit.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !line.trim().is_empty() {
                    emit_log(UiEvent::Log(format!(
                        "[core] {}",
                        truncate_line(&line, 180)
                    )));
                }
            }
        });
    }

    let mut ready_ver = None;
    for _ in 0..30 {
        if let Ok(Some(status)) = child.try_wait() {
            let msg = format!(
                "Ядро {} завершилось сразу после старта ({status}). Проверьте журнал.",
                engine.label()
            );
            snap.state = ConnState::Error(msg.clone());
            emit(UiEvent::Log(msg));
            emit(UiEvent::Telemetry(snap));
            return;
        }
        if let Ok(ver) = clash_api::get_version(controller_port, &secret).await {
            ready_ver = Some(ver);
            break;
        }
        time::sleep(Duration::from_millis(200)).await;
    }

    let Some(ver) = ready_ver else {
        let _ = child.kill().await;
        let msg = format!(
            "Контроллер {} (127.0.0.1:{controller_port}) не ответил за 6 с",
            engine.label()
        );
        snap.state = ConnState::Error(msg.clone());
        emit(UiEvent::Log(msg));
        emit(UiEvent::Telemetry(snap));
        return;
    };

    let probes = [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(208, 67, 222, 222)];
    let mut baseline = None;
    if effective_tun {
        match wait_for_routes("FjordTUN", &probes).await {
            Ok(counters) => {
                baseline = Some(counters);
                snap.tun_active = true;
                snap.ipv6_bypass = crate::sysinfo::ipv6_outside_tun();
            }
            Err(reason) => {
                let _ = child.kill().await;
                let msg = format!("TUN не запущен: {reason}. Проверьте журнал ядра и wintun.dll.");
                snap.state = ConnState::Error(msg.clone());
                emit(UiEvent::Log(msg));
                emit(UiEvent::Telemetry(snap));
                return;
            }
        }
    }

    let core_pid = child.id().unwrap_or_default();
    let setup = async {
        for _ in 0..15 {
            if check_listeners(core_pid, &[controller_port, mixed_port]).is_ok() {
                break;
            }
            time::sleep(Duration::from_millis(100)).await;
        }
        check_listeners(core_pid, &[controller_port, mixed_port])?;
        clash_api::select_checked(controller_port, &secret, "FJORD", selected.proxy_name()).await?;
        clash_api::apply_mode(controller_port, &secret, route_mode).await?;
        let delay =
            verify_node(controller_port, &secret, selected.proxy_name(), route_mode).await?;
        check_listeners(core_pid, &[controller_port, mixed_port])?;
        if enable_sysproxy {
            sysproxy.enable(&format!("127.0.0.1:{mixed_port}"))?;
        }
        Ok::<_, String>(delay)
    }
    .await;
    match setup {
        Ok(delay) => snap.last_rtt_ms = delay,
        Err(msg) => {
            let _ = child.kill().await;
            snap.tun_active = false;
            snap.state = ConnState::Error(msg.clone());
            emit(UiEvent::Log(msg));
            emit(UiEvent::Telemetry(snap));
            return;
        }
    }

    let started = Instant::now();
    snap.state = ConnState::Connected;
    snap.handshake_ok = snap.last_rtt_ms.is_some();
    snap.core_version = ver.clone();
    snap.system_proxy_active = sysproxy.is_active();
    let mut route_failures = 0;
    emit(UiEvent::Log(format!(
        "Ядро запущено · {} ({ver}) · узел {}{}",
        engine.label(),
        selected.proxy_name(),
        if snap.tun_active {
            " · FjordTUN: маршруты IPv4 проверены"
        } else {
            ""
        }
    )));
    emit(UiEvent::Telemetry(snap.clone()));

    let mut stats_tick = time::interval(Duration::from_millis(500));
    stats_tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut last_stats_at = Instant::now();
    let mut prev_rx: u64 = 0;
    let mut prev_tx: u64 = 0;
    type SwitchCheck = (
        String,
        String,
        String,
        RouteMode,
        Result<Option<u32>, String>,
    );
    let mut switching: std::pin::Pin<Box<dyn std::future::Future<Output = SwitchCheck> + Send>> =
        Box::pin(std::future::pending());
    type HealthResult = (String, RouteMode, Result<Option<u32>, String>);
    let mut health: std::pin::Pin<Box<dyn std::future::Future<Output = HealthResult> + Send>> =
        Box::pin(std::future::pending());
    let mut last_tick = SystemTime::now();
    let mut next_health = Instant::now() + Duration::from_secs(120);
    let mut stats_failures = 0;
    let mut ownership_check = Instant::now();
    loop {
        tokio::select! {
            biased;
            msg = ctrl.recv() => {
                match msg {
                    None | Some(SessionMsg::Stop) => break,
                    Some(SessionMsg::Burst) => {
                        let name = snap.tunnel_peer.clone();
                        match clash_api::delay_proxy(controller_port, &secret, &name, DELAY_TEST_URL, 5000).await {
                            Ok(ms) => {
                                snap.last_rtt_ms = Some(ms);
                                emit(UiEvent::Log(format!("Проверка узла «{name}»: {ms} мс")));
                            }
                            Err(e) => emit(UiEvent::Log(format!("Проверка узла «{name}»: {e}"))),
                        }
                        emit(UiEvent::Telemetry(snap.clone()));
                    }
                    Some(SessionMsg::SwitchProxy { server_id, name, endpoint }) => {
                        // Replacing the future cancels only a read-only delay probe. Never
                        // cancel a selector write whose acknowledgement might be in flight.
                        let token=secret.clone();
                        let mode=snap.route_mode;
                        switching=Box::pin(async move {
                            let res=verify_node(controller_port,&token,&name,mode).await;
                            (server_id,name,endpoint,mode,res)
                        });
                    }
                    Some(SessionMsg::ToggleSysProxy { enable, mixed_port: mp }) => {
                        let res=if enable {check_listeners(core_pid,&[mp,controller_port]).and_then(|_|sysproxy.enable(&format!("127.0.0.1:{mp}")))}  else {
                            sysproxy.restore();
                            if sysproxy.is_active(){Err("Не удалось восстановить системный прокси Windows".into())}else{Ok(())}
                        };
                        snap.system_proxy_active=sysproxy.is_active();
                        emit(UiEvent::ProxyApplied{session_id,requested:enable,active:snap.system_proxy_active});
                        emit(UiEvent::Telemetry(snap.clone()));
                        if let Err(error)=res {emit(UiEvent::SessionWarning{session_id,error});}
                    }
                    Some(SessionMsg::SwitchMode(mode)) => {
                        if mode!=snap.route_mode {
                            let delay=if snap.route_mode==RouteMode::Direct {
                                verify_node(controller_port,&secret,&snap.tunnel_peer,mode).await
                            } else if mode==RouteMode::Direct {Ok(None)} else {Ok(snap.last_rtt_ms)};
                            match delay {
                                Err(error)=>emit(UiEvent::SessionWarning{session_id,error}),
                                Ok(delay)=>match clash_api::apply_mode(controller_port,&secret,mode).await {
                                    Ok(())=>{
                                        snap.route_mode=mode;
                                        snap.last_rtt_ms=delay;
                                        snap.handshake_ok=delay.is_some();
                                        emit(UiEvent::Log(format!("Режим маршрутизации: {}", mode.as_clash())));
                                        emit(UiEvent::Telemetry(snap.clone()));
                                    }
                                    Err(error)=>{
                                        if let Err(rollback)=clash_api::apply_mode(controller_port,&secret,snap.route_mode).await {
                                            snap.state=ConnState::Error(format!("{error}. Не удалось восстановить режим: {rollback}"));
                                            break;
                                        }
                                        emit(UiEvent::SessionWarning{session_id,error});
                                    }
                                },
                            }
                        }
                    }
                }
            }
            (server_id,name,endpoint,mode,verified) = &mut switching => {
                switching=Box::pin(std::future::pending());
                if mode != snap.route_mode {
                    let token=secret.clone();
                    let mode=snap.route_mode;
                    switching=Box::pin(async move {
                        let res=verify_node(controller_port,&token,&name,mode).await;
                        (server_id,name,endpoint,mode,res)
                    });
                    continue;
                }
                        let outcome=match verified {
                            Err(e)=>Err(e),
                            Ok(delay)=>match clash_api::select_checked(controller_port,&secret,"FJORD",&name).await {
                                Ok(())=>Ok(delay),
                                Err(e)=>{
                                    // A lost write acknowledgement is ambiguous. Reconfirm the previous node.
                                    if let Err(rollback)=clash_api::select_checked(controller_port,&secret,"FJORD",&snap.tunnel_peer).await {
                                        snap.state=ConnState::Error(format!("{e}. Не удалось восстановить выбор узла: {rollback}"));
                                        break;
                                    }
                                    Err(e)
                                }
                            }
                        };
                        match outcome {
                            Ok(delay)=>{
                                snap.server_id=server_id;
                                snap.tunnel_peer=name.clone();
                                snap.endpoint=endpoint;
                                snap.last_rtt_ms=delay;
                                snap.handshake_ok=delay.is_some();
                                emit(UiEvent::Log(format!("Переключено на «{name}»")));
                                emit(UiEvent::Telemetry(snap.clone()));
                            }
                            Err(error)=>emit(UiEvent::SwitchFailed{session_id,server_id,error}),
                        }

            }
            (peer,mode,result) = &mut health => {
                health=Box::pin(std::future::pending());
                if snap.tunnel_peer==peer && snap.route_mode==mode {
                    match result {
                        Ok(delay)=>{snap.handshake_ok=true;snap.last_rtt_ms=delay;}
                        Err(error)=>{
                            if snap.handshake_ok{emit(UiEvent::Log(error));}
                            snap.handshake_ok=false;snap.last_rtt_ms=None;
                            next_health=Instant::now()+Duration::from_secs(20);
                        }
                    }
                    emit(UiEvent::Telemetry(snap.clone()));
                }
            }
            _ = stats_tick.tick() => {
                let resumed=last_tick.elapsed().is_ok_and(|d|d>Duration::from_secs(12));
                last_tick=SystemTime::now();
                if (resumed || Instant::now()>=next_health) && snap.route_mode!=RouteMode::Direct {
                    let token=secret.clone();
                    let peer=snap.tunnel_peer.clone();
                    let mode=snap.route_mode;
                    if resumed {snap.handshake_ok=false;emit(UiEvent::Telemetry(snap.clone()));}
                    health=Box::pin(async move {
                        let outcome=verify_node(controller_port,&token,&peer,mode).await;
                        (peer,mode,outcome)
                    });
                    next_health=Instant::now()+Duration::from_secs(120);
                }
                if ownership_check.elapsed() >= Duration::from_secs(5) {
                    ownership_check=Instant::now();
                    if effective_tun {snap.ipv6_bypass=crate::sysinfo::ipv6_outside_tun();}
                    if let Err(reason)=check_listeners(core_pid,&[controller_port,mixed_port])
                        .and_then(|_|sysproxy.check_active()) {
                        snap.state=ConnState::Error(reason);
                        break;
                    }
                }
                if let Ok(Some(status)) = child.try_wait() {
                    let msg = format!("Ядро {} неожиданно остановилось ({status})", engine.label());
                    sysproxy.restore();
                    snap.state = ConnState::Error(msg.clone());
                    snap.system_proxy_active = false;
                    snap.tun_active = false;
                    emit(UiEvent::Log(msg));
                    emit(UiEvent::Telemetry(snap));
                    return;
                }
                if effective_tun {
                    match crate::sysinfo::tun_status("FjordTUN", &probes) {
                        Ok((rx, tx)) => {
                            route_failures = 0;
                            if baseline.is_some_and(|(r,t)| rx > r && tx > t) {
                                emit(UiEvent::Log("FjordTUN: зарегистрирован трафик в обе стороны".into()));
                                baseline = None;
                            }
                        }
                        Err(reason) => {
                            route_failures += 1;
                            if route_failures >= 3 {
                                let msg = format!("Потерян маршрут TUN: {reason}");
                                sysproxy.restore();
                                let _ = child.kill().await;
                                snap.state = ConnState::Error(msg.clone());
                                snap.tun_active = false;
                                snap.system_proxy_active = false;
                                emit(UiEvent::Log(msg));
                                emit(UiEvent::Telemetry(snap));
                                return;
                            }
                        }
                    }
                }
                if IN_TRAY.load(Ordering::Relaxed) && last_stats_at.elapsed()<Duration::from_secs(4){continue;}
                if let Ok(conn_resp) = clash_api::get_connections(controller_port, &secret).await {
                    stats_failures=0;
                    let now = Instant::now();
                    let dt = now.duration_since(last_stats_at).as_secs_f64().max(0.05);
                    last_stats_at = now;

                    let rx_now = conn_resp.download_total;
                    let tx_now = conn_resp.upload_total;
                    let d_rx = rx_now.saturating_sub(prev_rx) as f64 / dt;
                    let d_tx = tx_now.saturating_sub(prev_tx) as f64 / dt;
                    prev_rx = rx_now;
                    prev_tx = tx_now;

                    let conns = conn_resp.connections.unwrap_or_default();
                    snap.connection_count=conns.len();
                    snap.rx_bytes = rx_now;
                    snap.tx_bytes = tx_now;
                    snap.down_bps = d_rx;
                    snap.up_bps = d_tx;
                    snap.uptime_secs = started.elapsed().as_secs();
                    push_sample(&mut snap.down_history, d_rx as f32);
                    push_sample(&mut snap.up_history, d_tx as f32);

                    snap.live_connections = conns
                        .into_iter()
                        .take(30)
                        .map(|c| {
                            let proc_name = if !c.metadata.process.is_empty() {
                                c.metadata.process
                            } else {
                                c.metadata
                                    .process_path
                                    .rsplit(['\\', '/'])
                                    .next()
                                    .unwrap_or("—")
                                    .to_string()
                            };
                            let host = if !c.metadata.host.is_empty() {
                                format!("{}:{}", c.metadata.host, c.metadata.destination_port)
                            } else {
                                format!(
                                    "{}:{}",
                                    c.metadata.destination_ip, c.metadata.destination_port
                                )
                            };
                            let chain = c
                                .chains
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "DIRECT".into());
                            let rule = if c.rule_payload.is_empty() {
                                c.rule
                            } else {
                                format!("{} ({})", c.rule, c.rule_payload)
                            };
                            LiveConnItem {
                                process: proc_name,
                                target: host,
                                chain,
                                rule,
                                bytes_text: format!(
                                    "↓{} ↑{}",
                                    fmt_short_bytes(c.download),
                                    fmt_short_bytes(c.upload)
                                ),
                            }
                        })
                        .collect();

                    emit(UiEvent::Telemetry(snap.clone()));
                } else {
                    stats_failures+=1;
                    if stats_failures>=3 {
                        snap.state=ConnState::Error("Контроллер не отвечает. Соединение остановлено.".into());
                        break;
                    }
                }
            }
        }
    }

    sysproxy.restore();
    let _ = child.kill().await;
    let _ = child.wait().await;
    if let ConnState::Error(msg) = &snap.state {
        emit(UiEvent::Log(msg.clone()));
        emit(UiEvent::Telemetry(TelemetrySnapshot {
            session_id,
            state: snap.state,
            ..Default::default()
        }));
    }
}

async fn wait_for_routes(name: &str, probes: &[Ipv4Addr]) -> Result<(u64, u64), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let result = crate::sysinfo::tun_status(name, probes);
        if result.is_ok() || Instant::now() >= deadline {
            return result;
        }
        time::sleep(Duration::from_millis(150)).await;
    }
}

fn push_sample(history: &mut Vec<f32>, val: f32) {
    if history.len() >= CHART_POINTS {
        history.remove(0);
    }
    history.push(val.max(0.0));
}

fn fmt_short_bytes(b: u64) -> String {
    if b >= 1_048_576 {
        format!("{:.1}M", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.0}K", b as f64 / 1024.0)
    } else {
        format!("{b}B")
    }
}

fn truncate_line(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}
