mod common;
use rust_vpn::*;
fn node() -> Engine {
    let mut r = Routes::default();
    r.insert("10.0.0.0/8", 1).unwrap();
    let mut e = Engine::new(1, r, loopback(), 1500).unwrap();
    e.handle(Input::Start).unwrap();
    e
}
#[test]
fn one() {
    let p = common::packet(1, 2);
    assert_eq!(
        exchange(&mut node(), &mut node(), &p, 1),
        Ok(Exchange {
            frames: 1,
            delivered: vec![p]
        })
    );
}
#[test]
fn zero() {
    let mut a = node();
    assert_eq!(
        exchange(&mut a, &mut node(), &common::packet(1, 2), 0),
        Err(Error::Limit)
    );
    assert_eq!(a.stats(), Stats::default());
}
