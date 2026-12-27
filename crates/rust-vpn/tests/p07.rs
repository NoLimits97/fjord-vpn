use std::process::Command;
#[test]
fn demo() {
    let o = Command::new(env!("CARGO_BIN_EXE_rust-vpn"))
        .args(["demo", "loopback"])
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(o.stdout, b"OK protocol=loopback delivered=1 frames=1\n");
}
#[test]
fn usage() {
    let o = Command::new(env!("CARGO_BIN_EXE_rust-vpn"))
        .arg("demo")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    assert!(o.stderr.starts_with(b"usage:"));
}
