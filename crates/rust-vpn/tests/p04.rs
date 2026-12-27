mod common;
use rust_vpn::*;
#[test]
fn lifecycle() {
    let mut e = Engine::new(1, Routes::default(), loopback(), 68).unwrap();
    assert!(!e.running());
    assert_eq!(e.handle(Input::Tick), Err(Error::NotRunning));
    e.handle(Input::Start).unwrap();
    assert_eq!(e.handle(Input::Start), Err(Error::AlreadyRunning));
    assert_eq!(
        e.handle(Input::Ip(&common::packet(1, 2))),
        Err(Error::NoRoute)
    );
    e.handle(Input::Stop).unwrap();
    assert_eq!(e.stats().dropped, 3);
}
#[test]
fn direction() {
    let mut r = Routes::default();
    r.insert("10.0.0.1/32", 1).unwrap();
    r.insert("10.0.0.2/32", 2).unwrap();
    let mut e = Engine::new(2, r, loopback(), 68).unwrap();
    e.handle(Input::Start).unwrap();
    let p = common::packet(1, 2);
    e.handle(Input::Ip(&p)).unwrap();
    assert_eq!(e.handle(Input::Wire(&p)), Err(Error::WrongPeer));
    assert_eq!(
        e.stats(),
        Stats {
            tx: 1,
            rx: 0,
            wire_out: 1,
            dropped: 1
        }
    );
}
