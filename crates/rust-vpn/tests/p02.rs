use rust_vpn::*;
#[test]
fn longest() {
    let mut r = Routes::default();
    let ip = "10.0.1.1".parse().unwrap();
    r.insert("10.0.0.0/8", 3).unwrap();
    r.insert("0.0.0.0/0", 0).unwrap();
    assert_eq!(r.lookup(ip), Some(3));
    assert_eq!(r.remove("10.0.0.0/8"), Ok(true));
    assert_eq!(r.lookup(ip), Some(0));
    assert_eq!(r.lookup("::1".parse().unwrap()), None);
}
#[test]
fn strict() {
    let mut r = Routes::default();
    assert_eq!(r.insert("::1/64", 1), Err(Error::BadRoute));
    r.insert("::/0", 7).unwrap();
    assert_eq!(r.insert("::/0", 0), Err(Error::Duplicate));
    assert_eq!(r.lookup("::".parse().unwrap()), Some(7));
}
