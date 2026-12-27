//! CLI бинарник `rust-vpn` (этап 7).
//!
//! Команды:
//!
//! - `rust-vpn demo loopback` — прогон синтетического IPv4-пакета через пару
//!   конечных точек с адаптером [`rust_vpn::loopback`];
//! - `rust-vpn demo wireguard` — то же через пару адаптеров WireGuard
//!   ([`rust_vpn::wireguard_pair`]); доступно только при сборке с feature `wg`.
//!
//! Ровно два аргумента; имена чувствительны к регистру. Только при успехе —
//! код 0 и ровно одна строка stdout `OK protocol=<имя> delivered=1 frames=N`.
//! Иное число аргументов, неизвестное имя или `wireguard` без feature `wg` —
//! код 2, пустой stdout и stderr со строкой, начинающейся с `usage:`.
//! Реальная ошибка выполнения — код 1 и краткая причина в stderr.
//!
//! Режим demo работает в памяти. Команды vpn управляют одной точкой.
#![forbid(unsafe_code)]
#[cfg(feature = "vpn")]
mod keys;
#[cfg(feature = "vpn")]
mod vpn;

use std::process::ExitCode;

use rust_vpn::{exchange, Engine, Input, Protocol, Routes};

/// Строка справки; stderr при ошибках использования начинается с `usage:`.
#[cfg(not(feature = "vpn"))]
const USAGE: &str = "usage: rust-vpn demo <loopback|wireguard>";
#[cfg(feature = "vpn")]
const USAGE: &str = "usage: rust-vpn demo <loopback|wireguard>\n       rust-vpn vpn keygen PATH | check CONFIG | run CONFIG pipe|tun";
/// Код возврата при ошибке использования.
const EXIT_USAGE: u8 = 2;
/// Код возврата при реальной ошибке выполнения.
const EXIT_RUNTIME: u8 = 1;
/// Запас доставок для обмена: очередь опустеет раньше, лимит лишь защита.
const EXCHANGE_LIMIT: usize = 64;
/// MTU демонстрационных конечных точек.
const DEMO_MTU: usize = 1500;

/// Причина завершения с ненулевым кодом. `Debug` нужен cfg(test)-проверкам
/// с `unwrap` на `Result<_, Failure>`.
#[derive(Debug)]
enum Failure {
    #[cfg(feature = "vpn")]
    Config(String),
    /// Ошибка использования: справка, код 2.
    Usage,
    /// Реальная ошибка выполнения: краткая причина, код 1.
    Runtime(String),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        #[cfg(feature = "vpn")]
        Err(Failure::Config(msg)) => {
            eprintln!("config: {msg}");
            ExitCode::from(EXIT_USAGE)
        }
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage) => {
            eprintln!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
        Err(Failure::Runtime(reason)) => {
            eprintln!("rust-vpn: {reason}");
            ExitCode::from(EXIT_RUNTIME)
        }
    }
}

/// Разбор аргументов и запуск демо. Ровно два аргумента, имена чувствительны
/// к регистру; `wireguard` известен только при собранной библиотеке с `wg`.
fn run(args: &[String]) -> Result<(), Failure> {
    #[cfg(feature = "vpn")]
    if args.first().is_some_and(|s| s == "vpn") {
        return vpn::command(&args[1..]);
    }
    if args.len() != 2 || args[0] != "demo" {
        return Err(Failure::Usage);
    }
    let name = args[1].as_str();
    if name == "loopback" {
        return run_demo(name, rust_vpn::loopback(), rust_vpn::loopback());
    }
    #[cfg(feature = "wg")]
    if name == "wireguard" {
        let (a, b) = rust_vpn::wireguard_pair()
            .map_err(|e| Failure::Runtime(format!("пара wireguard: {e:?}")))?;
        return run_demo(name, a, b);
    }
    Err(Failure::Usage)
}

/// Синтетический IPv4-пакет с непустой нагрузкой: 20-байтовый заголовок
/// (версия 4, IHL 5) плюс полезная нагрузка; total length равен длине всего
/// буфера, как требует [`rust_vpn::parse_ip`].
fn synthetic_packet() -> Vec<u8> {
    let payload = b"rust-vpn demo payload";
    let total = 20 + payload.len();
    let mut p = Vec::with_capacity(total);
    p.push(0x45); // версия 4, IHL 5 (32-битных слов)
    p.push(0); // DSCP/ECN
    p.extend_from_slice(&(total as u16).to_be_bytes()); // total length, big endian
    p.extend_from_slice(&[0u8; 8]); // идентификация, флаги, TTL, протокол, checksum
    p.extend_from_slice(&[10, 0, 0, 1]); // src
    p.extend_from_slice(&[10, 0, 0, 2]); // dst
    p.extend_from_slice(payload);
    p
}

/// Конечная точка с маршрутом /32 на удалённый адрес; пир — 1.
fn node(protocol: Box<dyn Protocol>, remote: u8) -> Result<Engine, Failure> {
    let mut routes = Routes::default();
    routes
        .insert(&format!("10.0.0.{remote}/32"), 1)
        .map_err(|e| Failure::Runtime(format!("маршрут 10.0.0.{remote}/32: {e:?}")))?;
    Engine::new(1, routes, protocol, DEMO_MTU).map_err(|e| Failure::Runtime(format!("ядро: {e:?}")))
}

/// Прогоняет синтетический пакет через пару конечных точек и детерминированный
/// обмен [`rust_vpn::exchange`], проверяет байтовую доставку и при успехе
/// печатает ровно одну строку `OK protocol=<имя> delivered=1 frames=N`.
fn run_demo(name: &str, pa: Box<dyn Protocol>, pb: Box<dyn Protocol>) -> Result<(), Failure> {
    // A маршрутизирует назначение 10.0.0.2, B — источник доставляемого пакета.
    let mut a = node(pa, 2)?;
    let mut b = node(pb, 1)?;
    a.handle(Input::Start)
        .map_err(|e| Failure::Runtime(format!("запуск A: {e:?}")))?;
    b.handle(Input::Start)
        .map_err(|e| Failure::Runtime(format!("запуск B: {e:?}")))?;

    let packet = synthetic_packet();
    let out = exchange(&mut a, &mut b, &packet, EXCHANGE_LIMIT)
        .map_err(|e| Failure::Runtime(format!("обмен: {e:?}")))?;

    // Проверка байтовой доставки: доставленный пакет совпадает с входным.
    if out.delivered != vec![packet] {
        return Err(Failure::Runtime(
            "доставка не совпала с отправленным пакетом".to_string(),
        ));
    }
    println!("OK protocol={name} delivered=1 frames={}", out.frames);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Синтетический пакет разборозначим и содержит непустую нагрузку.
    #[test]
    fn synthetic_packet_is_valid() {
        let p = synthetic_packet();
        assert!(p.len() > 20, "нагрузка должна быть непустой");
        let parsed = rust_vpn::parse_ip(&p).expect("пакет должен разбираться");
        assert_eq!(parsed.src.to_string(), "10.0.0.1");
        assert_eq!(parsed.dst.to_string(), "10.0.0.2");
        assert_eq!(parsed.len, p.len());
    }

    /// Демо loopback через внутреннюю функцию: одна доставка, один кадр.
    #[test]
    fn demo_delivers_single_frame() {
        let mut a = node(rust_vpn::loopback(), 2).unwrap();
        let mut b = node(rust_vpn::loopback(), 1).unwrap();
        a.handle(Input::Start).unwrap();
        b.handle(Input::Start).unwrap();
        let p = synthetic_packet();
        let out = exchange(&mut a, &mut b, &p, EXCHANGE_LIMIT).unwrap();
        assert_eq!(out.frames, 1);
        assert_eq!(out.delivered, vec![p]);
    }

    /// Пары аргументов: только ровно два аргумента с `demo` и известным именем.
    #[test]
    fn argument_parsing() {
        assert!(matches!(run(&[]), Err(Failure::Usage)));
        assert!(matches!(run(&["demo".to_string()]), Err(Failure::Usage)));
        assert!(matches!(
            run(&["demo".to_string(), "loopback".to_string(), "x".to_string()]),
            Err(Failure::Usage)
        ));
        assert!(matches!(
            run(&["Demo".to_string(), "loopback".to_string()]),
            Err(Failure::Usage)
        ));
        // Имена чувствительны к регистру.
        assert!(matches!(
            run(&["demo".to_string(), "Loopback".to_string()]),
            Err(Failure::Usage)
        ));
        assert!(matches!(
            run(&["demo".to_string(), "unknown".to_string()]),
            Err(Failure::Usage)
        ));
    }
}
