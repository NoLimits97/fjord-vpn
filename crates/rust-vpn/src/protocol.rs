//! Контракт адаптеров протокола, реестр и loopback (этап 3).
//!
//! [`Protocol`] — объект с динамической диспетчеризацией, который [`crate::Routes`]
//! и ядро вызывают через [`Box<dyn Protocol>`]. [`Registry`] хранит имена и
//! фабрики; каждое [`Registry::create`] заново вызывает фабрику. [`loopback`] —
//! учебный адаптер строго для тестов, данные он не защищает.

use crate::error::Error;

/// Событие, которое ядро передаёт адаптеру протокола.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input<'a> {
    /// Запуск конечной точки.
    Start,
    /// Входной IP-пакет.
    Ip(&'a [u8]),
    /// Входной кадр Wire.
    Wire(&'a [u8]),
    /// Тик таймера.
    Tick,
    /// Остановка конечной точки.
    Stop,
}

/// Выход адаптера: байты для Wire-стороны или IP-пакет локальному стеку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Байты, которые ядро отправит на Wire-сторону.
    Wire(Vec<u8>),
    /// Байты IP-пакета, которые ядро выдаст как входящий IP.
    Ip(Vec<u8>),
}

/// Контракт адаптера протокола.
///
/// Адаптер отвечает только за собственную логику протокола: проверку
/// состояния, размера и адресов выполняет ядро (этап 4), в адаптере её
/// дублировать нельзя.
pub trait Protocol: Send {
    /// Обрабатывает одно событие и возвращает список выходов.
    ///
    /// Ошибку ядра адаптер передаёт как есть; ядро не подменяет её.
    fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error>;
}

/// Фабрика: создаёт новый экземпляр протокола.
///
/// Обычная функция-указатель, поэтому [`Registry`] остаётся `Send`-совместимым
/// и не требует замыканий с захватом.
pub type Factory = fn() -> Box<dyn Protocol>;

/// Реестр протоколов: имя → фабрика.
///
/// Имя строго `[a-z][a-z0-9_-]{0,31}` (до 32 символов), без нормализации.
/// Пустой реестр создаётся [`Default::default`].
#[derive(Default)]
pub struct Registry {
    entries: Vec<(String, Factory)>,
}

impl Registry {
    /// Регистрирует фабрику `make` под именем `name`.
    ///
    /// Ошибки: [`Error::InvalidName`] — имя не соответствует маске;
    /// [`Error::Duplicate`] — такое имя уже зарегистрировано (старая фабрика
    /// не заменяется).
    pub fn register(&mut self, name: &str, make: Factory) -> Result<(), Error> {
        if !is_valid_name(name) {
            return Err(Error::InvalidName);
        }
        if self.entries.iter().any(|(n, _)| n == name) {
            return Err(Error::Duplicate);
        }
        self.entries.push((name.to_owned(), make));
        Ok(())
    }

    /// Создаёт новый экземпляр протокола по имени, заново вызывая фабрику.
    ///
    /// Ошибки: [`Error::InvalidName`] — имя не соответствует маске;
    /// [`Error::Unknown`] — имя не зарегистрировано.
    pub fn create(&self, name: &str) -> Result<Box<dyn Protocol>, Error> {
        if !is_valid_name(name) {
            return Err(Error::InvalidName);
        }
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, make)| make())
            .ok_or(Error::Unknown)
    }

    /// Имена всех зарегистрированных протоколов, отсортированные
    /// лексикографически.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.entries.iter().map(|(n, _)| n.clone()).collect();
        names.sort();
        names
    }
}

/// Проверяет имя по маске `[a-z][a-z0-9_-]{0,31}` без нормализации.
fn is_valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

/// Учебный loopback-адаптер: возвращает байты как есть.
///
/// Строго для тестов: данные не защищает, состояние, размер и адреса не
/// проверяет — это задача ядра.
struct Loopback;

impl Protocol for Loopback {
    fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
        Ok(match event {
            Input::Start | Input::Stop | Input::Tick => vec![],
            Input::Ip(bytes) => vec![Output::Wire(bytes.to_vec())],
            Input::Wire(bytes) => vec![Output::Ip(bytes.to_vec())],
        })
    }
}

/// Создаёт loopback-адаптер. Строго для тестов, данные не защищает.
pub fn loopback() -> Box<dyn Protocol> {
    Box::new(Loopback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Тестовый адаптер со счётчиком вызовов `handle` (только в тестах).
    #[derive(Default)]
    struct Counter {
        handled: usize,
    }

    /// Счётчик вызовов фабрики `counter_factory` (только в тестах).
    static FACTORY_CALLS: AtomicUsize = AtomicUsize::new(0);

    impl Protocol for Counter {
        fn handle(&mut self, _event: Input<'_>) -> Result<Vec<Output>, Error> {
            self.handled += 1;
            Ok(vec![Output::Wire(vec![self.handled as u8])])
        }
    }

    fn counter_factory() -> Box<dyn Protocol> {
        FACTORY_CALLS.fetch_add(1, Ordering::Relaxed);
        Box::new(Counter::default())
    }

    #[test]
    fn loopback_echoes_without_checks() {
        let mut p = loopback();
        assert_eq!(p.handle(Input::Start), Ok(vec![]));
        assert_eq!(p.handle(Input::Tick), Ok(vec![]));
        assert_eq!(p.handle(Input::Stop), Ok(vec![]));

        let packet = vec![0x45, 0, 0, 24];
        assert_eq!(p.handle(Input::Ip(&packet)), Ok(vec![Output::Wire(packet)]));

        let frame = vec![1, 2, 3];
        assert_eq!(p.handle(Input::Wire(&frame)), Ok(vec![Output::Ip(frame)]));

        // Пустые байты проходят без проверок: проверка размера — задача ядра.
        assert_eq!(p.handle(Input::Ip(&[])), Ok(vec![Output::Wire(vec![])]));
        assert_eq!(p.handle(Input::Wire(&[])), Ok(vec![Output::Ip(vec![])]));

        // Loopback не дублирует проверки ядра: oversized-вход тоже echoing.
        let big = vec![7u8; 70_000];
        assert_eq!(
            p.handle(Input::Wire(&big)),
            Ok(vec![Output::Ip(vec![7u8; 70_000])])
        );
    }

    #[test]
    fn registry_default_is_empty() {
        let r = Registry::default();
        assert!(r.names().is_empty());
        assert!(matches!(r.create("loopback"), Err(Error::Unknown)));
        assert!(matches!(r.create(""), Err(Error::InvalidName)));
    }

    #[test]
    fn registry_name_rules() {
        let mut r = Registry::default();

        // Невалидные имена: InvalidName и на register, и на create.
        for bad in [
            "",
            "X",
            "Z9",
            "-a",
            "_a",
            "0abc",
            "a b",
            "a\tb",
            "a.b",
            "a/b",
            "a\n",
            "привет",
        ] {
            assert_eq!(
                r.register(bad, loopback),
                Err(Error::InvalidName),
                "register {bad:?}"
            );
            assert!(
                matches!(r.create(bad), Err(Error::InvalidName)),
                "create {bad:?}"
            );
        }

        // Граница длины: 32 символа валидны, 33 — нет.
        let max_ok = format!("a{}", "b".repeat(31));
        assert_eq!(max_ok.len(), 32);
        r.register(&max_ok, loopback).unwrap();
        let too_long = format!("a{}", "b".repeat(32));
        assert_eq!(r.register(&too_long, loopback), Err(Error::InvalidName));

        // Валидные имена с цифрами, дефисом и подчёркиванием.
        for good in ["z", "a", "a-b_0", "a1", "a_b-c9"] {
            r.register(good, loopback).unwrap();
        }

        // Повторное имя — Duplicate без замены фабрики.
        assert_eq!(r.register("z", loopback), Err(Error::Duplicate));
        // Валидное, но незарегистрированное имя — Unknown.
        assert!(matches!(r.create("no_such"), Err(Error::Unknown)));
    }

    #[test]
    fn registry_names_sorted() {
        let mut r = Registry::default();
        for name in ["zeta", "alpha", "mid", "a-b"] {
            r.register(name, loopback).unwrap();
        }
        assert_eq!(r.names(), ["a-b", "alpha", "mid", "zeta"]);
    }

    #[test]
    fn create_invokes_factory_each_time() {
        let mut r = Registry::default();

        // Регистрация фабрику не вызывает.
        FACTORY_CALLS.store(0, Ordering::Relaxed);
        r.register("counter", counter_factory).unwrap();
        assert_eq!(FACTORY_CALLS.load(Ordering::Relaxed), 0);

        // Каждый create зовёт фабрику заново — новый независимый экземпляр.
        let mut p1 = r.create("counter").unwrap();
        let mut p2 = r.create("counter").unwrap();
        assert_eq!(FACTORY_CALLS.load(Ordering::Relaxed), 2);

        // Состояние экземпляров раздельно: счётчик каждого начинается с нуля.
        assert_eq!(p1.handle(Input::Tick), Ok(vec![Output::Wire(vec![1])]));
        assert_eq!(p2.handle(Input::Tick), Ok(vec![Output::Wire(vec![1])]));
        assert_eq!(p1.handle(Input::Tick), Ok(vec![Output::Wire(vec![2])]));
        assert_eq!(p2.handle(Input::Tick), Ok(vec![Output::Wire(vec![2])]));

        // Третий create — снова новый экземпляр, третий вызов фабрики.
        let p3 = r.create("counter").unwrap();
        assert_eq!(FACTORY_CALLS.load(Ordering::Relaxed), 3);
        drop(p3);
    }
}
