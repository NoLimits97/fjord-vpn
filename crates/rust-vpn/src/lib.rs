//! `rust_vpn` — учебное ядро VPN для локального эксперимента.
//!
//! Библиотека проверяет IP-пакеты, выбирает маршрут по таблице, вызывает
//! подключаемый протокол через [`Protocol`] и ведёт учёт трафика.
//! Этапы 1–5: разбор пакетов ([`parse_ip`], [`Packet`]), общий [`Error`],
//! таблица маршрутов ([`Routes`]), контракт протокола ([`Protocol`],
//! [`Registry`], [`loopback`]), ядро конечной точки ([`Engine`], [`Stats`])
//! и детерминированный обмен ([`exchange`], [`Exchange`]).
//! Этап 6 (feature `wg`): адаптер WireGuard через boringtun (`wireguard_pair`).
//! v2 (feature `vpn`): отдельная точка WireGuard и контракт конфигурации ([`parse_config`],
//! [`Config`], [`ConfigError`]).
//!
//! Полное описание, схема событий и пример подключения внешнего адаптера —
//! в README.md (его блоки `rust` компилируются как doctest).
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

#[cfg(feature = "vpn")]
mod config;
mod engine;
mod error;
mod exchange;
#[cfg(feature = "vpn")]
pub mod facade;
mod packet;
mod protocol;
mod routes;
#[cfg(feature = "wg")]
mod wireguard;

#[cfg(feature = "vpn")]
pub use config::{parse_config, Config, ConfigError, MAX_DOC};
pub use engine::{Engine, Stats};
pub use error::Error;
pub use exchange::{exchange, Exchange};
pub use packet::{parse_ip, Packet};
pub use protocol::{loopback, Factory, Input, Output, Protocol, Registry};
pub use routes::Routes;
#[cfg(feature = "vpn")]
pub use wireguard::wireguard_node;
#[cfg(feature = "wg")]
pub use wireguard::wireguard_pair;
