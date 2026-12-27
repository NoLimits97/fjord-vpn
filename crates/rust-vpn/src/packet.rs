//! Разбор заголовка и длины сетевого уровня (этап 1).
//!
//! Проверяются только версия, длина заголовка и согласованность общей длины
//! с размером буфера. Контрольная сумма, фрагментация и поля транспортного
//! уровня не проверяются; полезная нагрузка не копируется.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::Error;

/// Разобранный заголовок пакета: адреса и полная длина.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Адрес отправителя.
    pub src: IpAddr,
    /// Адрес получателя.
    pub dst: IpAddr,
    /// Полная длина буфера, согласованная с заголовком.
    pub len: usize,
}

/// Разбирает IPv4/IPv6-пакет из буфера.
///
/// Ошибки: усечённый буфер, неизвестная версия, несовпадение общей длины
/// (лишний хвост) или неполный заголовок — все как [`Error::Malformed`].
pub fn parse_ip(bytes: &[u8]) -> Result<Packet, Error> {
    let Some(&first) = bytes.first() else {
        return Err(Error::Malformed);
    };
    match first >> 4 {
        4 => parse_ipv4(bytes),
        6 => parse_ipv6(bytes),
        _ => Err(Error::Malformed),
    }
}

fn parse_ipv4(bytes: &[u8]) -> Result<Packet, Error> {
    // Минимальный заголовок IPv4 — 20 байт (IHL = 5 слов по 4 байта).
    if bytes.len() < 20 {
        return Err(Error::Malformed);
    }
    let ihl = usize::from(bytes[0] & 0x0f);
    if !(5..=15).contains(&ihl) {
        return Err(Error::Malformed);
    }
    let header_len = ihl * 4;
    let total_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    // Общая длина равна всему буферу, заголовок целиком помещается.
    if total_len != bytes.len() || header_len > bytes.len() {
        return Err(Error::Malformed);
    }
    let src = IpAddr::from(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]));
    let dst = IpAddr::from(Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]));
    Ok(Packet {
        src,
        dst,
        len: bytes.len(),
    })
}

fn parse_ipv6(bytes: &[u8]) -> Result<Packet, Error> {
    // Фиксированный заголовок IPv6 — 40 байт.
    if bytes.len() < 40 {
        return Err(Error::Malformed);
    }
    let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    // Payload length + 40 должно равняться длине всего буфера:
    // отсекаются и усечение, и лишний хвост.
    if payload_len.checked_add(40) != Some(bytes.len()) {
        return Err(Error::Malformed);
    }
    let src = IpAddr::from(addr_v6(&bytes[8..24]));
    let dst = IpAddr::from(addr_v6(&bytes[24..40]));
    Ok(Packet {
        src,
        dst,
        len: bytes.len(),
    })
}

fn addr_v6(slice: &[u8]) -> Ipv6Addr {
    let bytes: [u8; 16] = slice.try_into().expect("срез уже проверен на length >= 40");
    Ipv6Addr::from(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Собирает IPv4-пакет с заданным IHL, общей длиной и адресами.
    fn v4(ihl: u8, total: u16, src: [u8; 4], dst: [u8; 4], tail: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; total as usize];
        p[0] = 0x40 | ihl;
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..20 + tail.len()].copy_from_slice(tail);
        p
    }

    #[test]
    fn ipv4_extended_header() {
        // IHL = 6: заголовок 24 байта с опциями, общая длина 24.
        let p = v4(6, 24, [10, 0, 0, 1], [10, 0, 0, 2], &[7, 7, 7, 7]);
        let parsed = parse_ip(&p).unwrap();
        assert_eq!(parsed.src.to_string(), "10.0.0.1");
        assert_eq!(parsed.dst.to_string(), "10.0.0.2");
        assert_eq!(parsed.len, 24);
    }

    #[test]
    fn ipv4_ihl_bounds() {
        // IHL = 15 (60 байт) допустим, IHL = 4 (16 байт) — нет.
        let big = v4(15, 60, [1, 2, 3, 4], [5, 6, 7, 8], &[]);
        assert!(parse_ip(&big).is_ok());
        // IHL = 4 (16 байт) вне диапазона 5..=15, даже при согласованной длине.
        let mut small = vec![0u8; 20];
        small[0] = 0x44;
        small[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(parse_ip(&small), Err(Error::Malformed));
    }

    #[test]
    fn ipv4_trailing_and_truncated() {
        // Общая длина 20, но буфер 22 байта — лишний хвост.
        let mut p = v4(5, 20, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
        p.extend_from_slice(&[0, 0]);
        assert_eq!(parse_ip(&p), Err(Error::Malformed));
        // Общая длина 24, но буфер усечён до 23 — Malformed.
        let full = v4(5, 24, [10, 0, 0, 1], [10, 0, 0, 2], &[0, 0, 0, 0]);
        assert_eq!(parse_ip(&full[..23]), Err(Error::Malformed));
        // Пустой буфер и 19-байтный обрывок.
        assert_eq!(parse_ip(&[]), Err(Error::Malformed));
        assert_eq!(parse_ip(&full[..19]), Err(Error::Malformed));
    }

    #[test]
    fn unknown_version() {
        for version in [0u8, 5, 7, 15] {
            let mut p = vec![0u8; 24];
            p[0] = version << 4 | 5;
            assert_eq!(parse_ip(&p), Err(Error::Malformed));
        }
    }

    #[test]
    fn ipv6_payload_and_length() {
        let mut p = vec![0u8; 43];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&3u16.to_be_bytes()); // payload 3 + 40 = 43
        p[8..24].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..].copy_from_slice(&[9, 9, 9]);
        let parsed = parse_ip(&p).unwrap();
        assert_eq!(parsed.src.to_string(), "::1");
        assert_eq!(parsed.dst.to_string(), "::2");
        assert_eq!(parsed.len, 43);
    }

    #[test]
    fn ipv6_empty_payload_allowed() {
        // Ровно 40 байт, payload length = 0 — допустимо.
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        assert!(parse_ip(&p).is_ok());
        // 39 байт — усечение.
        assert_eq!(parse_ip(&p[..39]), Err(Error::Malformed));
        // Payload заявляет 10, буфер 41 — лишний хвост/несогласованность.
        let mut bad = vec![0u8; 41];
        bad[0] = 0x60;
        bad[4..6].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(parse_ip(&bad), Err(Error::Malformed));
    }

    #[test]
    fn checksum_not_verified() {
        // Произвольная нагрузка с мусором в заголовке (кроме проверяемых полей)
        // принимается: контрольная сумма не проверяется.
        let mut p = v4(5, 24, [10, 0, 0, 1], [10, 0, 0, 2], &[0xff; 4]);
        p[10..12].copy_from_slice(&[0, 0]); // заведомо неверная сумма
        assert!(parse_ip(&p).is_ok());
    }
}
