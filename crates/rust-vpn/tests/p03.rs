use rust_vpn::*;
#[test]
fn names() {
    let mut r = Registry::default();
    assert_eq!(r.register("X", loopback), Err(Error::InvalidName));
    for s in ["z", "a-b_0"] {
        r.register(s, loopback).unwrap();
    }
    assert_eq!(r.names(), ["a-b_0", "z"]);
    assert!(matches!(r.create("none"), Err(Error::Unknown)));
}
#[test]
fn echo() {
    let mut p = loopback();
    assert_eq!(p.handle(Input::Start), Ok(vec![]));
    assert_eq!(p.handle(Input::Ip(&[9])), Ok(vec![Output::Wire(vec![9])]));
    assert_eq!(p.handle(Input::Wire(&[8])), Ok(vec![Output::Ip(vec![8])]));
}
