//! UI regression tests and opt-in release checks for previews and external cores.

use slint::platform::{
    self,
    software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
};
use slint::ComponentHandle;
use std::rc::Rc;

fn headless_window() -> Rc<MinimalSoftwareWindow> {
    struct Headless(Rc<MinimalSoftwareWindow>);
    impl platform::Platform for Headless {
        fn create_window_adapter(
            &self,
        ) -> Result<Rc<dyn platform::WindowAdapter>, slint::PlatformError> {
            Ok(self.0.clone())
        }
    }
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    platform::set_platform(Box::new(Headless(window.clone()))).unwrap();
    window
}

// Exercise the actual Slint popup, not just the Rust save callback.
// Coordinates are for the Windows layout with Segoe UI at 100%.
#[cfg(windows)]
#[test]
fn preset_controls() {
    use platform::{PointerEventButton, WindowEvent};
    let window = headless_window();
    let ui = crate::AppWindow::new().unwrap();
    let dir = std::env::temp_dir().join(format!(
        "fjord-presets-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut c = crate::Controller::new(crate::store::Store::new(dir.clone()), false);
    c.current_page = 4;
    c.state.active_profile_id = "qa".into();
    c.state
        .servers
        .push(serde_json::from_str(r#"{"id":"server","profile_id":"qa","city":"qa"}"#).unwrap());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let ctrl = Rc::new(std::cell::RefCell::new(c));
    crate::bind_rule_controls(&ui, &ctrl, &tx);
    ui.show().unwrap();
    window.set_size(slint::PhysicalSize::new(920, 560));
    ctrl.borrow().sync_ui(&ui);
    let render = || {
        platform::update_timers_and_animations();
        ui.window().take_snapshot().unwrap();
    };
    let click = |x, y| {
        render();
        let position = slint::LogicalPosition::new(x, y);
        let button = PointerEventButton::Left;
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    let type_text = |text: &str| {
        for ch in text.chars() {
            window.dispatch_event(WindowEvent::KeyPressed {
                text: ch.to_string().into(),
            });
            window.dispatch_event(WindowEvent::KeyReleased {
                text: ch.to_string().into(),
            });
        }
    };
    let original = ctrl.borrow().state.routing.to_yaml();
    click(650., 86.); // Presets
    click(475., 130.); // Add
    click(250., 183.);
    type_text("Дом");
    click(850., 182.); // Create
    let id = ctrl.borrow().state.active_rule_preset_id.clone();
    assert!(!id.is_empty());
    assert_eq!(ctrl.borrow().store.load().rule_presets[0].name, "Дом");
    click(650., 143.);
    click(585., 190.); // Rename
    click(250., 183.);
    type_text("а");
    click(850., 182.);
    assert_eq!(ctrl.borrow().store.load().rule_presets[0].name, "Дома");
    assert_eq!(ctrl.borrow().state.active_rule_preset_id, id);

    ui.invoke_set_default_route(0);
    assert!(ctrl.borrow().state.active_rule_preset_id.is_empty());
    ui.invoke_add_app_rule("other.exe".into(), 1);
    assert_ne!(ctrl.borrow().state.routing.to_yaml(), original);
    ctrl.borrow_mut().telemetry.state = crate::ConnState::Connected;
    ui.set_apps_tab(1);
    ui.invoke_apply_rule_preset(id.clone().into());
    assert!(ctrl.borrow().rules_pending);
    assert_eq!(ctrl.borrow().store.load().routing.to_yaml(), original);
    assert_eq!(
        std::fs::read_to_string(ctrl.borrow().store.routing_yaml_path()).unwrap(),
        original
    );
    assert!(rx.is_empty());
    click(810., 150.); // Apply now on YAML tab
    let crate::ServiceCmd::ConnectExternal { routing, .. } = rx.try_recv().unwrap() else {
        panic!("expected reconnect");
    };
    assert_eq!(routing.to_yaml(), original);
    assert!(!ctrl.borrow().rules_pending);
    ui.set_apps_tab(0);
    click(650., 86.);
    click(672., 132.); // Delete
    click(770., 180.); // Cancel
    assert_eq!(ctrl.borrow().state.active_rule_preset_id, id);
    click(650., 86.);
    click(672., 132.);
    click(850., 180.); // Confirm
    let saved = ctrl.borrow().store.load();
    assert!(saved.rule_presets.is_empty() && saved.active_rule_preset_id.is_empty());
    assert_eq!(saved.routing.to_yaml(), original);
    assert!(rx.is_empty());

    // The fixed footer must not obscure the last rows of a scrolling popup.
    {
        let mut c = ctrl.borrow_mut();
        c.toast.clear();
        for i in 1..=18 {
            c.state.save_preset("", &format!("Preset {i}")).unwrap();
        }
        c.sync_ui(&ui);
    }
    click(650., 86.);
    render();
    let position = slint::LogicalPosition::new(415., 184.);
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerScrolled {
        position,
        delta_x: 0.,
        delta_y: -1000.,
    });
    click(415., 244.);
    let saved = ctrl.borrow().store.load();
    assert_eq!(saved.active_rule_preset_id, saved.rule_presets[16].id);
    std::fs::remove_dir_all(dir).unwrap();
}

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
    use std::path::PathBuf;
    let window = headless_window();
    let output = PathBuf::from(std::env::var_os("FJORD_PREVIEW_DIR").expect("FJORD_PREVIEW_DIR"));
    std::fs::create_dir_all(&output).unwrap();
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
