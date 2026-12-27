use super::*;
use boringtun::x25519::{PublicKey, StaticSecret};
use rust_vpn::loopback;

fn config() -> Config {
    Config {
        name: "rvpn0".into(),
        local: Ipv4Addr::new(10, 77, 0, 1),
        peer: Ipv4Addr::new(10, 77, 0, 2),
        bind: "127.0.0.1:41401".parse().unwrap(),
        endpoint: "127.0.0.1:41402".parse().unwrap(),
        private_key: "a.key".into(),
        peer_public: "ab".repeat(32),
        mtu: 1280,
    }
}
fn ip(a: u8, b: u8) -> Vec<u8> {
    let mut ip = vec![0; 1280];
    ip[0] = 0x45;
    ip[2] = 5;
    ip[12..20].copy_from_slice(&[10, 77, 0, a, 10, 77, 0, b]);
    ip
}
#[test]
fn filters_both_inner_addresses() {
    let mut n = Endpoint::new(config(), loopback()).unwrap();
    for p in [ip(3, 2), ip(1, 3), ip(2, 1)] {
        assert!(n.handle(Input::Ip(&p)).is_empty())
    }
    assert_eq!(n.stats(), "STATS tx=0 rx=0 dropped=3");
    assert_eq!(n.handle(Input::Ip(&ip(1, 2))).len(), 1)
}
#[test]
fn independent_endpoints() {
    let a = StaticSecret::random_from_rng(rand_core::OsRng);
    let b = StaticSecret::random_from_rng(rand_core::OsRng);
    let pa = PublicKey::from(&a);
    let pb = PublicKey::from(&b);
    let mut reverse = config();
    std::mem::swap(&mut reverse.local, &mut reverse.peer);
    let mut one = Endpoint::new(config(), wireguard_node(a, pb)).unwrap();
    let mut two = Endpoint::new(reverse, wireguard_node(b, pa)).unwrap();
    let p = ip(1, 2);
    let result = rust_vpn::exchange(&mut one.engine, &mut two.engine, &p, 32).unwrap();
    assert!(result.frames >= 3);
    assert_eq!(result.delivered, [p]);
}
#[test]
fn oversized_input_resynchronizes() {
    let line = format!("{}\nSTATS\r\nSTOP\n", "x".repeat(9000));
    let mut buf = io::BufReader::with_capacity(19, line.as_bytes());
    assert_eq!(next_command(&mut buf).unwrap(), Command::Invalid);
    assert_eq!(next_command(&mut buf).unwrap(), Command::Stats);
    assert_eq!(next_command(&mut buf).unwrap(), Command::Stop);
}
#[test]
fn input_queue_backpressure() {
    let (tx, mut rx) = mpsc::channel(QUEUE);
    for _ in 0..QUEUE {
        tx.try_send(Command::Stats).unwrap()
    }
    assert!(matches!(
        tx.try_send(Command::Stop),
        Err(mpsc::error::TrySendError::Full(_))
    ));
    assert_eq!(rx.try_recv().unwrap(), Command::Stats);
    tx.try_send(Command::Stop).unwrap();
}
#[test]
fn packet_format_and_eof() {
    assert_eq!(
        parse_line(b"SEND 001fab"),
        Command::Packet(vec![0, 31, 171])
    );
    for line in ["SEND 0", "SEND AF", "STATS bad"] {
        assert_eq!(parse_line(line.as_bytes()), Command::Invalid)
    }
    assert_eq!(next_command(&mut "".as_bytes()).unwrap(), Command::Stop);
}
struct Fake(Option<io::ErrorKind>);
impl Port for Fake {
    async fn read(&self, _: &mut [u8]) -> io::Result<usize> {
        std::future::pending().await
    }
    fn write_packet(&self, p: &[u8]) -> io::Result<usize> {
        match self.0 {
            Some(k) => Err(k.into()),
            None => Ok(p.len()),
        }
    }
}
#[test]
fn writes_count_only_completed_ips() {
    let mut n = Endpoint::new(config(), loopback()).unwrap();
    let p = ip(2, 1);
    deliver(&mut n, Some(&Fake(None)), &ip(2, 3)).unwrap();
    deliver(&mut n, Some(&Fake(Some(io::ErrorKind::WouldBlock))), &p).unwrap();
    assert_eq!(n.stats(), "STATS tx=0 rx=0 dropped=2");
    deliver(&mut n, Some(&Fake(None)), &p).unwrap();
    assert!(deliver(&mut n, Some(&Fake(Some(io::ErrorKind::BrokenPipe))), &p).is_err());
    assert_eq!(n.rx, 1)
}
#[tokio::test(flavor = "current_thread")]
async fn cancellation_of_idle_read() {
    let mut buf = [0; 64];
    assert!(time::timeout(
        Duration::from_millis(10),
        read_device(Some(&Fake(None)), &mut buf)
    )
    .await
    .is_err())
}
#[tokio::test(flavor = "current_thread")]
async fn failed_start_releases_socket() {
    let mut c = config();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    drop(socket);
    c.bind = address;
    c.mtu = 1;
    assert!(run(c, loopback(), false).await.is_err());
    assert!(UdpSocket::bind(address).await.is_ok());
}
#[test]
fn inbound_bad_source_and_wrong_destination() {
    let mut n = Endpoint::new(config(), loopback()).unwrap();
    assert!(n.handle(Input::Wire(&ip(3, 1))).is_empty());
    deliver(&mut n, Some(&Fake(None)), &ip(2, 4)).unwrap();
    assert_eq!(n.stats(), "STATS tx=0 rx=0 dropped=2")
}
#[test]
fn ready_and_stopped_are_not_control_commands() {
    for s in ["READY", "STOPPED", "stop", "STATS ", ""] {
        assert_eq!(parse_line(s.as_bytes()), Command::Invalid)
    }
}
#[test]
fn rejects_cli_before_io() {
    for args in [
        vec!["run", "missing", "bogus"],
        vec!["check"],
        vec!["keygen", "a", "b"],
    ] {
        assert!(matches!(
            command(&args.into_iter().map(str::to_string).collect::<Vec<_>>()),
            Err(Failure::Usage)
        ));
    }
}
#[test]
fn bind_failure_does_not_replace_first_socket() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut cfg = config();
    cfg.bind = socket.local_addr().unwrap();
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run(cfg, loopback(), false));
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
}
