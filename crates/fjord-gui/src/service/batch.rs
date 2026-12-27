//! A single cancellable owner of the queue, workers and optional probe-only core.
use super::*;
use crate::clash_api::DelayError as Failure;
use std::collections::{HashMap, VecDeque};
use tokio::{
    sync::oneshot,
    task::{JoinHandle, JoinSet},
};

const MAX_ACTIVE: usize = 16;
const NORMAL: u32 = 5000;
const SHORT: u32 = 1500;
type Measurement = Result<u32, Failure>;

#[derive(Default)]
struct Gateway {
    nodes: VecDeque<ServerEntry>,
    running: usize,
    limit: usize,
    fast: usize,
    timeouts: usize,
    successes: usize,
}
impl Gateway {
    fn feedback(&mut self, value: &Measurement, elapsed: Duration) {
        self.running -= 1;
        if value.is_ok() {
            self.successes += 1;
            self.timeouts = 0;
            if elapsed < Duration::from_secs(2) {
                self.fast += 1;
                if self.fast >= self.limit {
                    self.limit = (self.limit + 1).min(6);
                    self.fast = 0;
                }
            } else {
                self.fast = 0;
                self.limit = self.limit.saturating_sub(1).max(2);
            }
        } else {
            self.fast = 0;
            self.limit = (self.limit / 2).max(2);
            match value {
                Err(Failure::Timeout) if elapsed >= Duration::from_millis(4800) => {
                    self.timeouts += 1
                }
                Err(Failure::Recheck) => {}
                _ => self.timeouts = 0,
            }
        }
    }
}

struct Queue {
    groups: Vec<Gateway>,
    next: usize,
}
impl Queue {
    fn new(nodes: Vec<ServerEntry>) -> Self {
        let mut index = HashMap::new();
        let mut groups = Vec::<Gateway>::new();
        for node in nodes {
            let host = node
                .endpoint
                .rsplit_once(':')
                .map_or(node.endpoint.as_str(), |(host, _)| host)
                .trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let key = host
                .parse::<std::net::IpAddr>()
                .map_or(host, |ip| ip.to_string());
            let i = *index.entry(key).or_insert_with(|| {
                groups.push(Gateway {
                    limit: 2,
                    ..Default::default()
                });
                groups.len() - 1
            });
            groups[i].nodes.push_back(node);
        }
        Self { groups, next: 0 }
    }
    fn take(&mut self) -> Option<(usize, ServerEntry, u32)> {
        for _ in 0..self.groups.len() {
            let i = self.next;
            self.next = (i + 1) % self.groups.len();
            let g = &mut self.groups[i];
            if g.running >= g.limit {
                continue;
            }
            if let Some(node) = g.nodes.pop_front() {
                g.running += 1;
                let timeout = if g.timeouts >= 8 && g.successes == 0 {
                    SHORT
                } else {
                    NORMAL
                };
                return Some((i, node, timeout));
            }
        }
        None
    }
}

pub(super) struct Active {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}
pub(super) async fn stop(current: &mut Option<Active>) {
    if let Some(active) = current.take() {
        let _ = active.stop.send(());
        let _ = active.task.await;
    }
}

struct ProbeDir(PathBuf);
impl ProbeDir {
    fn create(data: &std::path::Path) -> Result<Self, String> {
        let id = generate_session_secret();
        let path = data.join(format!("ping-{}", &id[..24]));
        fs::create_dir(&path).map_err(|e| e.to_string())?;
        Ok(Self(path))
    }
}
impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct ProbeCore {
    child: tokio::process::Child,
    _job: Option<crate::sysinfo::ChildJobGuard>,
    _dir: ProbeDir,
    api: ControllerHandle,
}

fn isolated_config(
    engine: CoreEngine,
    nodes: &[ServerEntry],
    port: u16,
    secret: &str,
) -> Result<String, String> {
    let name = nodes
        .iter()
        .find(|s| s.raw_clash_yaml.is_some())
        .ok_or("Нет узлов подписки")?
        .proxy_name();
    let mut routing = RoutingConfig::default();
    routing.applications.clear();
    routing.domain_rules.clear();
    routing.cidr_rules.clear();
    build_clash_runtime_yaml(
        nodes,
        name,
        &routing,
        0,
        port,
        secret,
        false,
        "rule",
        (engine == CoreEngine::Mihomo).then_some(&serde_yaml::Value::Null),
    )
}

impl ProbeCore {
    fn start(
        engine: CoreEngine,
        data: &std::path::Path,
        nodes: &[ServerEntry],
    ) -> Result<Self, String> {
        let found = CoreDiscovery::find(data);
        Self::start_with(engine, data, nodes, found)
    }

    fn start_with(
        engine: CoreEngine,
        data: &std::path::Path,
        nodes: &[ServerEntry],
        found: CoreDiscovery,
    ) -> Result<Self, String> {
        let binary = found
            .path_for(engine)
            .ok_or_else(|| format!("Нет ядра {} для проверки", engine.label()))?
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let dir = ProbeDir::create(data)?;
        let socket =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        let secret = generate_session_secret();
        let config = isolated_config(engine, nodes, port, &secret)?;
        drop(socket);
        let (mut child, _, job) = spawn_external_core(engine, &binary, &dir.0, &config, false)?;
        // Drain output to avoid filling a pipe on a long run.
        if let Some(mut out) = child.stdout.take() {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut out, &mut tokio::io::sink()).await;
            });
        }
        if let Some(mut out) = child.stderr.take() {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut out, &mut tokio::io::sink()).await;
            });
        }
        Ok(Self {
            child,
            _job: job,
            _dir: dir,
            api: ControllerHandle { port, secret },
        })
    }
    async fn ready(&mut self) -> Result<(), String> {
        for _ in 0..60 {
            if self.child.try_wait().map_err(|e| e.to_string())?.is_some() {
                return Err("Ядро проверки завершилось при запуске".into());
            }
            if matches!(
                time::timeout(
                    Duration::from_millis(350),
                    clash_api::get_version(self.api.port, &self.api.secret)
                )
                .await,
                Ok(Ok(_))
            ) {
                return Ok(());
            }
            time::sleep(Duration::from_millis(100)).await;
        }
        Err("Контроллер проверки не ответил".into())
    }
    async fn close(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

async fn probe(node: ServerEntry, api: Option<ControllerHandle>, timeout: u32) -> Measurement {
    let api = api.ok_or(Failure::Missing)?;
    match clash_api::delay_proxy(
        api.port,
        &api.secret,
        node.proxy_name(),
        DELAY_TEST_URL,
        timeout,
    )
    .await
    {
        Err(Failure::Timeout) if timeout == SHORT => Err(Failure::Recheck),
        other => other,
    }
}

async fn measure(
    nodes: Vec<ServerEntry>,
    api: Option<ControllerHandle>,
    generation: u64,
    emit: &impl Fn(UiEvent),
) -> Result<(), String> {
    let total = nodes.len();
    let mut queue = Queue::new(nodes);
    let mut jobs = JoinSet::new();
    let mut checked = 0;
    loop {
        while jobs.len() < MAX_ACTIVE {
            let Some((index, node, timeout)) = queue.take() else {
                break;
            };
            let handle = api.clone();
            jobs.spawn(async move {
                let id = node.id.clone();
                let start = Instant::now();
                let result = probe(node, handle, timeout).await;
                (index, id, result, start.elapsed())
            });
        }
        let Some(done) = jobs.join_next().await else {
            return Ok(());
        };
        let (i, id, result, elapsed) = done.map_err(|e| e.to_string())?;
        match &result {
            Err(Failure::Unauthorized) => return Err("401 · сессия контроллера изменилась".into()),
            Err(Failure::Controller(e)) => return Err(format!("Контроллер: {e}")),
            _ => {}
        }
        queue.groups[i].feedback(&result, elapsed);
        checked += 1;
        emit(UiEvent::PingProgress {
            generation,
            checked,
            total,
            server_id: id,
            result,
        });
    }
}

pub(super) fn start<F: Fn(UiEvent) + Send + Sync + 'static>(
    generation: u64,
    nodes: Vec<ServerEntry>,
    engine: CoreEngine,
    data: PathBuf,
    api: Option<ControllerHandle>,
    emit: Arc<F>,
) -> Active {
    let (stop, mut cancel) = oneshot::channel();
    let task = tokio::spawn(async move {
        let total = nodes.len();
        let mut core = None;
        let run = async {
            let handle = if api.is_none() && nodes.iter().any(|n| n.raw_clash_yaml.is_some()) {
                let instance = core.insert(ProbeCore::start(engine, &data, &nodes)?);
                instance.ready().await?;
                Some(instance.api.clone())
            } else {
                api
            };
            measure(nodes, handle, generation, emit.as_ref()).await
        };
        let outcome = tokio::select! {
            biased;
            _=&mut cancel=>Err("Остановлено".to_string()),
            result=run=>result,
        };
        if let Some(instance) = core {
            instance.close().await;
        }
        emit(UiEvent::PingFinished {
            generation,
            total,
            reason: outcome.err(),
        });
    });
    Active { stop, task }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> ServerEntry {
        ServerEntry {
            id: "fixture-1".into(),
            profile_id: "sub-1".into(),
            city: "local-fixture".into(),
            country: "Test".into(),
            flag_code: "fi".into(),
            protocol: "VLESS".into(),
            favorite: true,
            latency_ms: None,
            ping_history: Default::default(),
            interface_name: String::new(),
            local_ip: String::new(),
            peer_ip: String::new(),
            bind_addr: String::new(),
            endpoint: "127.0.0.1:1080".into(),
            private_key_file: String::new(),
            peer_public: String::new(),
            mtu: 1280,
            local_stand_ready: false,
            clash_proxy_name: Some("local-fixture".into()),
            raw_clash_yaml: Some(
                "name: local-fixture\ntype: socks5\nserver: 127.0.0.1\nport: 1080".into(),
            ),
        }
    }

    #[test]
    fn interleaves_gateways_and_counts_ports_together() {
        let mut nodes = vec![];
        for host in [1, 1, 1, 2, 2, 2] {
            let mut node = fixture();
            node.endpoint = format!("192.0.2.{host}:{}", 1000 + nodes.len());
            nodes.push(node);
        }
        let mut q = Queue::new(nodes);
        for i in [0, 1, 0, 1] {
            assert_eq!(q.take().unwrap().0, i);
        }
        assert!(q.take().is_none());
        q.groups[0].feedback(&Ok(34), Duration::from_millis(100));
        assert_eq!(q.take().unwrap().0, 0);
    }

    #[test]
    fn adaptive_limits_and_short_retry() {
        let mut q = Queue::new(vec![fixture(); 50]);
        for _ in 0..24 {
            q.take().unwrap();
            q.groups[0].feedback(&Ok(20), Duration::from_millis(100));
        }
        assert_eq!(q.groups[0].limit, 6);
        for _ in 0..8 {
            q.take().unwrap();
            q.groups[0].feedback(&Err(Failure::Timeout), Duration::from_secs(5));
        }
        assert_eq!(q.groups[0].limit, 2);
        assert_eq!(q.take().unwrap().2, NORMAL);
        let mut q = Queue::new(vec![fixture(); 25]);
        for _ in 0..8 {
            q.take().unwrap();
            q.groups[0].feedback(&Err(Failure::Unavailable), Duration::from_millis(250));
        }
        for _ in 0..8 {
            assert_eq!(q.take().unwrap().2, NORMAL);
            q.groups[0].feedback(&Err(Failure::Timeout), Duration::from_secs(5));
        }
        assert_eq!(q.take().unwrap().2, SHORT);
        q.groups[0].feedback(&Ok(30), Duration::from_millis(200));
        assert_eq!(q.take().unwrap().2, NORMAL);
    }

    #[tokio::test]
    async fn preserves_history_across_recheck_and_timeout() {
        let mut srv = fixture();
        srv.record_probe(&Ok(37));
        srv.record_probe(&Err(Failure::Recheck));
        assert_eq!(srv.ping_display(), -4);
        assert_eq!(srv.ping_history.last_valid_ms, Some(37));
        assert_eq!(srv.ping_history.consecutive_failures, 0);
        srv.record_probe(&Err(Failure::Timeout));
        assert_eq!(srv.ping_history.consecutive_failures, 1);
        assert_eq!(srv.ping_history.last_valid_ms, Some(37));
        assert!(srv.ping_history.checked_at_unix > 0);
        srv.record_probe(&Ok(45));
        assert_eq!(srv.ping_history.consecutive_failures, 0);
        assert!(srv.ping_history.error.is_none());
        let mut json = serde_json::to_value(&srv).unwrap();
        json.as_object_mut().unwrap().remove("ping_history");
        assert!(serde_json::from_value::<ServerEntry>(json).is_ok());
    }
    #[test]
    fn isolated_config_has_no_inbound_listener_or_tun() {
        for engine in [CoreEngine::Mihomo, CoreEngine::ClashRs] {
            let cfg = isolated_config(engine, &[fixture()], 19000, "fixture").unwrap();
            let doc: serde_yaml::Value = serde_yaml::from_str(&cfg).unwrap();
            for key in ["tun", "dns", "mixed-port", "port", "socks-port"] {
                assert!(doc.get(key).is_none());
            }
            assert_eq!(
                doc["external-controller"],
                "127.0.0.1:19091".replace("19091", "19000")
            );
        }
    }
    #[tokio::test]
    async fn stop_cancels_pending_requests() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ControllerHandle {
            port: listener.local_addr().unwrap().port(),
            secret: "fixture".into(),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut job = Some(start(
            12,
            vec![fixture(); 10],
            CoreEngine::Mihomo,
            PathBuf::new(),
            Some(api),
            Arc::new(move |ev| tx.send(ev).unwrap()),
        ));
        let _socket = time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        time::timeout(Duration::from_secs(1), stop(&mut job))
            .await
            .unwrap();
        assert!(matches!(
            rx.try_recv(),
            Ok(UiEvent::PingFinished {
                generation: 12,
                reason: Some(_),
                ..
            })
        ));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn batch_of_668_and_expired_controller() {
        use tokio::io::AsyncWriteExt;
        for code in [200, 401] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = ControllerHandle {
                port: listener.local_addr().unwrap().port(),
                secret: "fixture".into(),
            };
            let server = tokio::spawn(async move {
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    tokio::spawn(async move {
                        let mut buf = [0; 1024];
                        let _ = tokio::io::AsyncReadExt::read(&mut client, &mut buf).await;
                        let payload = r#"{"delay":18}"#;
                        let msg=format!("HTTP/1.1 {code} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",payload.len());
                        let _ = client.write_all(msg.as_bytes()).await;
                    });
                }
            });
            let sample = fixture();
            let nodes = (0..668)
                .map(|i| {
                    let mut n = sample.clone();
                    n.id = i.to_string();
                    let host = match i {
                        0..274 => 1,
                        274..394 => 2,
                        _ => 3 + i % 68,
                    };
                    n.endpoint = format!("192.0.2.{host}:443");
                    n
                })
                .collect();
            let seen = std::cell::RefCell::new(std::collections::HashSet::new());
            let outcome = measure(nodes, Some(api), 88, &|ev| {
                let UiEvent::PingProgress {
                    server_id,
                    result,
                    generation,
                    checked,
                    ..
                } = ev
                else {
                    panic!()
                };
                assert_eq!(generation, 88);
                assert_eq!(result, Ok(18));
                assert!(seen.borrow_mut().insert(server_id));
                assert_eq!(seen.borrow().len(), checked);
            })
            .await;
            server.abort();
            if code == 200 {
                outcome.unwrap();
                assert_eq!(seen.borrow().len(), 668);
            } else {
                assert!(outcome.unwrap_err().contains("401"));
                assert!(seen.borrow().is_empty());
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires local cores"]
    async fn headless_lifecycle() {
        for engine in [CoreEngine::Mihomo, CoreEngine::ClashRs] {
            let parent = ProbeDir::create(&std::env::temp_dir()).unwrap();
            let node = fixture();
            let found = CoreDiscovery::find(
                &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
            );
            let mut core = ProbeCore::start_with(engine, &parent.0, &[node], found).unwrap();
            let port = core.api.port;
            let ready = core.ready().await;
            if ready.is_ok() && engine == CoreEngine::Mihomo {
                use tokio::io::AsyncWriteExt;
                let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}/generate_204", local.local_addr().unwrap());
                let responder = tokio::spawn(async move {
                    while let Ok((mut conn, _)) = local.accept().await {
                        let mut buf = [0; 1024];
                        let _ = tokio::io::AsyncReadExt::read(&mut conn, &mut buf).await;
                        time::sleep(Duration::from_millis(20)).await;
                        let _ = conn
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
                let delay =
                    clash_api::delay_proxy(port, &core.api.secret, "DIRECT", &url, 5000).await;
                responder.abort();
                assert!(delay.is_ok(), "{delay:?}");
            }
            core.close().await;
            assert!(ready.is_ok(), "{engine:?} {ready:?}");
            assert!(parent.0.read_dir().unwrap().next().is_none());
            assert!(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
        }
    }
}
