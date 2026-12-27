pub fn packet(a: u8, b: u8) -> Vec<u8> {
    let mut p = vec![
        0x45, 0, 0, 24, 0, 1, 0, 0, 64, 253, 0, 0, 10, 0, 0, a, 10, 0, 0, b, 1, 2, 3, 4,
    ];
    let mut s: u32 = p[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u16::from_be_bytes(*w) as u32)
        .sum();
    while s > 65535 {
        s = (s & 65535) + (s >> 16);
    }
    p[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());
    p
}
