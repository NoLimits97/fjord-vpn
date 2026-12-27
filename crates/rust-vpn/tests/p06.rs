#![cfg(feature = "wg")]
mod common;
use rust_vpn::*;
fn node(p: Box<dyn Protocol>, remote: u8) -> Engine {
    let mut r = Routes::default();
    r.insert(&format!("10.0.0.{remote}/32"), 1).unwrap();
    let mut e = Engine::new(1, r, p, 1500).unwrap();
    assert!(e.handle(Input::Start).unwrap().is_empty());
    e
}
#[test]
fn handshake_and_reply() {
    let (x, y) = wireguard_pair().unwrap();
    let (mut a, mut b) = (node(x, 2), node(y, 1));
    let p = common::packet(1, 2);
    let out = exchange(&mut a, &mut b, &p, 32).unwrap();
    assert!(out.frames >= 3);
    assert_eq!(out.delivered, [p]);
    let q = common::packet(2, 1);
    assert_eq!(exchange(&mut b, &mut a, &q, 32).unwrap().delivered, [q]);
}
