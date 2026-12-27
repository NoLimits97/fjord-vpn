mod common;
use rust_vpn::*;
#[test]
fn ipv4() {
    let p = common::packet(1, 2);
    assert_eq!(
        parse_ip(&p),
        Ok(Packet {
            src: "10.0.0.1".parse().unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
            len: 24
        })
    );
    for n in 0..p.len() {
        assert_eq!(parse_ip(&p[..n]), Err(Error::Malformed));
    }
}
#[test]
fn ipv6() {
    let mut p = [0u8; 41];
    p[0] = 0x60;
    p[23] = 1;
    p[39] = 2;
    assert_eq!(parse_ip(&p), Err(Error::Malformed));
    p[5] = 1;
    assert_eq!(
        parse_ip(&p).unwrap().dst,
        "::2".parse::<std::net::IpAddr>().unwrap()
    );
}
