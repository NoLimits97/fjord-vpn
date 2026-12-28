//! Opt-in release QA checks. These tests are ignored because they start real core processes
//! and write preview buffers to a caller-selected directory.

#[tokio::test]
#[ignore = "manual QA: requires real cores in ../../cores"]
async fn real_cores_apply_proxy_selection_and_route_mode() {
    use std::{net::SocketAddr, path::Path, time::Duration};
    use tokio::{io::AsyncWriteExt, net::TcpListener, process::Child, time::timeout};

    let cores = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../cores")
        .canonicalize()
        .expect("cores directory");
    let targets = [
        (crate::store::CoreEngine::Mihomo, cores.join("mihomo.exe")),
        (
            crate::store::CoreEngine::ClashRs,
            cores.join("clash-rs.exe"),
        ),
    ];
    let token = crate::service::generate_session_secret();
    let secret = token.as_str();

    async fn accept_once(listener: TcpListener) -> SocketAddr {
        listener.accept().await.unwrap().0.peer_addr().unwrap()
    }

    async fn shutdown(child: &mut Child) {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    for (engine, binary) in targets {
        assert!(binary.is_file(), "missing core: {}", binary.display());
        let binary = binary.canonicalize().unwrap();
        for mode in [
            crate::store::RouteMode::Rule,
            crate::store::RouteMode::Global,
            crate::store::RouteMode::Direct,
        ] {
            let a_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let b_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let dest_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let a_port = a_listener.local_addr().unwrap().port();
            let b_port = b_listener.local_addr().unwrap().port();
            let dest_port = dest_listener.local_addr().unwrap().port();
            let mixed_reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let control_reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let mixed_port = mixed_reservation.local_addr().unwrap().port();
            let control_port = control_reservation.local_addr().unwrap().port();
            drop((mixed_reservation, control_reservation));
            let servers: Vec<crate::store::ServerEntry> = [
                ("A", a_port),
                ("B", b_port),
            ]
            .into_iter()
            .map(|(name, port)| {
                serde_json::from_value(serde_json::json!({
                    "id": name, "profile_id": "qa", "city": name, "country": "QA",
                    "flag_code": "local", "protocol": "SOCKS5", "favorite": false,
                    "latency_ms": null, "endpoint": format!("127.0.0.1:{port}"),
                    "clash_proxy_name": name,
                    "raw_clash_yaml": format!("name: {name}\ntype: socks5\nserver: 127.0.0.1\nport: {port}\n")
                }))
                .unwrap()
            })
            .collect();
            let routing = crate::store::RoutingConfig {
                default_route: crate::store::RoutePolicy::Vpn,
                ..Default::default()
            };
            let yaml = crate::core_manager::build_clash_runtime_yaml(
                &servers,
                "A",
                &routing,
                mixed_port,
                control_port,
                secret,
                false,
                "rule",
                (engine == crate::store::CoreEngine::Mihomo).then_some(&serde_yaml::Value::Null),
            )
            .unwrap();
            let temp = std::env::temp_dir().join(format!(
                "fjord-core-qa-{}-{}-{}",
                std::process::id(),
                engine.index(),
                mode.index()
            ));
            std::fs::create_dir_all(&temp).unwrap();
            let (mut child, _, _job) =
                crate::core_manager::spawn_external_core(engine, &binary, &temp, &yaml, false)
                    .unwrap();

            let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let mut selected = false;
            while tokio::time::Instant::now() < ready_deadline {
                if crate::clash_api::select_checked(control_port, secret, "FJORD", "B")
                    .await
                    .is_ok()
                {
                    selected = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(selected, "{engine:?} controller did not become ready");
            crate::service::check_listeners(child.id().unwrap(), &[control_port, mixed_port])
                .unwrap();
            crate::clash_api::apply_mode(control_port, secret, mode)
                .await
                .unwrap();

            let a_seen = accept_once(a_listener);
            let b_seen = accept_once(b_listener);
            let dest_seen = accept_once(dest_listener);
            let mut client = tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
                .await
                .unwrap();
            client
                .write_all(
                    format!("CONNECT 127.0.0.1:{dest_port} HTTP/1.1\r\nHost: 127.0.0.1:{dest_port}\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let expected = if mode == crate::store::RouteMode::Direct {
                "destination"
            } else {
                "B"
            };
            let observed = timeout(Duration::from_secs(8), async {
                tokio::select! {
                    _ = a_seen => "A",
                    _ = b_seen => "B",
                    _ = dest_seen => "destination",
                }
            })
            .await
            .expect("no listener accepted the CONNECT");
            println!("{engine:?} {mode:?} → {observed}");
            assert_eq!(observed, expected, "{engine:?} mode {mode:?}");

            shutdown(&mut child).await;
            let _ = std::fs::remove_dir_all(temp);
        }
    }
}

#[test]
#[ignore = "manual QA: writes raw RGBA UI previews to FJORD_PREVIEW_DIR"]
fn headless_ui_previews() {
    use slint::platform::{
        self,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    };
    use slint::ComponentHandle;
    use std::{path::PathBuf, rc::Rc};

    struct Headless(Rc<MinimalSoftwareWindow>);
    impl platform::Platform for Headless {
        fn create_window_adapter(
            &self,
        ) -> Result<Rc<dyn platform::WindowAdapter>, slint::PlatformError> {
            Ok(self.0.clone())
        }
    }

    let output = PathBuf::from(std::env::var_os("FJORD_PREVIEW_DIR").expect("FJORD_PREVIEW_DIR"));
    std::fs::create_dir_all(&output).unwrap();
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(Headless(window.clone()))).unwrap();
    let ui = crate::AppWindow::new().unwrap();
    let mut controller =
        crate::Controller::new(crate::store::Store::new(output.join("mock")), true);
    ui.set_server_list_items(controller.models.list.clone().into());
    ui.set_server_grid_rows(controller.models.grid.clone().into());
    ui.set_quick_fav_items(controller.models.quick.clone().into());
    ui.set_live_connections(controller.models.live.clone().into());
    ui.set_site_checks(controller.models.sites.clone().into());
    controller.is_admin = false;
    ui.show().unwrap();

    let variant = std::env::var("FJORD_PREVIEW_VARIANT").unwrap_or_default();
    for (width, height) in [(680, 560), (920, 700), (1240, 800)] {
        for scale in [85, 100, 130] {
            controller.state = crate::store::AppState::default();
            controller.telemetry = crate::service::TelemetrySnapshot::default();
            controller.state.settings.ui_scale_pct = Some(scale);
            if variant == "light-en" {
                controller.state.settings.dark_theme = false;
                controller.state.settings.language_en = true;
                controller.state.settings.list_view = true;
                controller.state.settings.route_mode = crate::store::RouteMode::Global;
                controller.ping_status = "Run a ping test to measure latency".into();
                controller.clear_sites();
                controller.telemetry.state = crate::service::ConnState::Connected;
                controller.telemetry.handshake_ok = true;
                controller.telemetry.route_mode = crate::store::RouteMode::Global;
                controller.telemetry.system_proxy_active = true;
                controller.telemetry.server_id = "0".into();
            }
            window.set_size(slint::PhysicalSize::new(width, height));
            ui.set_ui_scale_pct(scale as i32);
            controller.grid_cols = ui.get_desired_grid_cols().clamp(1, 6) as usize;
            controller.state.profiles.push(crate::store::ProfileEntry {
                id: "qa-profile".into(),
                name: "QA demo subscription".into(),
                description: "Mock subscription preview".into(),
                source_url: "https://example.invalid".into(),
                userinfo_summary: "217.60 GB / 3.81 TB".into(),
                updated_at: "10:42:50".into(),
                quota_used_bytes: 217_600_000_000,
                quota_total_bytes: 3_810_000_000_000,
                expires_unix: (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 172800) as _,
            });
            controller.state.active_profile_id = "qa-profile".into();
            controller.state.active_server_id = "0".into();
            for i in 0..24 {
                let server: crate::store::ServerEntry = serde_json::from_value(serde_json::json!({
                    "id": i.to_string(), "city": format!("🇩🇪 🎮 ⚡ ⭐ Frankfurt LTE #{i}"),
                    "country": "Germany", "profile_id": "qa-profile", "flag_code": "de",
                    "protocol": (["VLESS", "Hysteria2", "Shadowsocks", "Trojan"][i % 4]),
                    "favorite": i < 10, "latency_ms": 34 + i, "endpoint": "demo.invalid:443"
                }))
                .unwrap();
                let mut server = server;
                if variant == "light-en" && i == 0 {
                    server.city = "🇹🇷 Istanbul • [EU] _long_ server name #42".into();
                    server.flag_code = "tr".into();
                }
                controller.state.servers.push(server);
            }
            if variant == "custom-sites" {
                controller.is_admin = true;
                controller.sites =
                    crate::site_list(&["example.org/test".into(), "example.net".into()]);
                controller
                    .site_statuses
                    .resize_with(controller.sites.len(), Default::default);
                controller.clear_sites();
            }
            if variant == "empty" {
                controller.state = crate::store::AppState::default();
                controller.state.settings.ui_scale_pct = Some(scale);
            }
            for page in 0..=7 {
                controller.current_page = page;
                controller.sync_ui(&ui);
                for _ in 0..3 {
                    platform::update_timers_and_animations();
                }
                let picture = ui.window().take_snapshot().unwrap();
                let path = output.join(format!("Fjord-{width}-{scale}-{page}.rgba"));
                std::fs::write(path, picture.as_bytes()).unwrap();
            }
        }
    }
}
