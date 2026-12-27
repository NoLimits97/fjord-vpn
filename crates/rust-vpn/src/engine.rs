//! Ядро одной конечной точки (этап 4).
//!
//! [`Engine`] объединяет таблицу маршрутов ([`crate::Routes`]) и адаптер
//! протокола ([`crate::Protocol`]): проверяет входящие события в строгом
//! порядке, передаёт их адаптеру, валидирует выходы и ведёт учёт трафика
//! ([`Stats`]).

use crate::error::Error;
use crate::packet::parse_ip;
use crate::protocol::{Input, Output, Protocol};
use crate::routes::Routes;

/// Максимальное число выходов, которые адаптер может вернуть за один вызов.
const MAX_OUTPUTS: usize = 64;
/// Минимально допустимый MTU.
const MIN_MTU: usize = 68;
/// Максимально допустимый MTU.
const MAX_MTU: usize = 65_535;
/// Максимальный размер кадра Wire в байтах.
const MAX_WIRE: usize = 65_535;

/// Счётчики трафика одной конечной точки.
///
/// [`Default`](Default::default) даёт нули; [`Copy`](Copy) позволяет
/// сравнивать снимки статистики.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Успешных входных IP-пакетов принято.
    pub tx: u64,
    /// Выданных IP-пакетов (выходов [`Output::Ip`]).
    pub rx: u64,
    /// Отброшено событий: на любой [`Err`] из [`Engine::handle`] ровно +1.
    pub dropped: u64,
    /// Выданных кадров Wire (включая служебные пакеты).
    pub wire_out: u64,
}

/// Ядро одной конечной точки VPN.
///
/// Изначально выключено; [`Engine::handle`] с [`Input::Start`] запускает,
/// [`Input::Stop`] — останавливает. Состояние меняется только при успехе,
/// статистика после [`Input::Stop`] сохраняется, экземпляр можно запустить
/// снова.
pub struct Engine {
    peer: u32,
    routes: Routes,
    protocol: Box<dyn Protocol>,
    mtu: usize,
    running: bool,
    stats: Stats,
}

impl Engine {
    /// Создаёт конечную точку с пиром `peer`, таблицей `routes`, адаптером
    /// `protocol` и MTU `mtu`.
    ///
    /// Ошибка: [`Error::TooLarge`] — `mtu` вне диапазона 68..=65535
    /// включительно. Изначально выключена.
    pub fn new(
        peer: u32,
        routes: Routes,
        protocol: Box<dyn Protocol>,
        mtu: usize,
    ) -> Result<Engine, Error> {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(Error::TooLarge);
        }
        Ok(Engine {
            peer,
            routes,
            protocol,
            mtu,
            running: false,
            stats: Stats::default(),
        })
    }

    /// Обрабатывает одно событие.
    ///
    /// Порядок проверок: состояние → размер → IP → маршрут → адаптер → все
    /// его выходы → учёт. Ошибку адаптера передаёт как есть. При любой
    /// ошибке возвращает [`Err`] и увеличивает только `dropped` на 1.
    pub fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
        match self.dispatch(event) {
            Ok(outputs) => Ok(outputs),
            Err(err) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Снимок счётчиков трафика.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Запущена ли конечная точка.
    pub fn running(&self) -> bool {
        self.running
    }

    fn dispatch(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
        match event {
            Input::Start => self.start(),
            Input::Stop => self.stop(),
            Input::Tick => self.forward(Input::Tick),
            Input::Ip(bytes) => self.on_ip(bytes),
            Input::Wire(bytes) => self.on_wire(bytes),
        }
    }

    fn start(&mut self) -> Result<Vec<Output>, Error> {
        if self.running {
            return Err(Error::AlreadyRunning);
        }
        // Состояние меняется только при успехе всего вызова.
        let outputs = self.protocol.handle(Input::Start)?;
        self.check_outputs(&outputs)?;
        self.account(&outputs);
        self.running = true;
        Ok(outputs)
    }

    fn stop(&mut self) -> Result<Vec<Output>, Error> {
        if !self.running {
            return Err(Error::NotRunning);
        }
        let outputs = self.protocol.handle(Input::Stop)?;
        self.check_outputs(&outputs)?;
        self.account(&outputs);
        self.running = false;
        // Статистика сохраняется; экземпляр можно запустить снова.
        Ok(outputs)
    }

    fn forward(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
        if !self.running {
            return Err(Error::NotRunning);
        }
        let outputs = self.protocol.handle(event)?;
        self.check_outputs(&outputs)?;
        self.account(&outputs);
        Ok(outputs)
    }

    fn on_ip(&mut self, bytes: &[u8]) -> Result<Vec<Output>, Error> {
        if !self.running {
            return Err(Error::NotRunning);
        }
        // Размер: длина <= mtu, иначе TooLarge; затем разбор заголовка.
        if bytes.len() > self.mtu {
            return Err(Error::TooLarge);
        }
        let packet = parse_ip(bytes)?;
        // Маршрут по назначению входя пакета: нет маршрута — NoRoute,
        // чужой пир — WrongPeer.
        self.peer_for(packet.dst)?;
        let outputs = self.protocol.handle(Input::Ip(bytes))?;
        self.check_outputs(&outputs)?;
        // Учёт: успешный вход Ip — tx+1; выходы считаются в account.
        self.stats.tx = self.stats.tx.saturating_add(1);
        self.account(&outputs);
        Ok(outputs)
    }

    fn on_wire(&mut self, bytes: &[u8]) -> Result<Vec<Output>, Error> {
        if !self.running {
            return Err(Error::NotRunning);
        }
        // Кадр Wire: 1..=65535 байт; пустой — Malformed, превышение —
        // TooLarge. Разбор IP и маршрут здесь не выполняются: кадр может
        // быть служебным (например, рукопожатие WireGuard).
        check_wire_len(bytes.len())?;
        let outputs = self.protocol.handle(Input::Wire(bytes))?;
        self.check_outputs(&outputs)?;
        self.account(&outputs);
        Ok(outputs)
    }

    /// Пир маршрута для адреса: нет маршрута — [`Error::NoRoute`], чужой пир —
    /// [`Error::WrongPeer`].
    fn peer_for(&self, ip: std::net::IpAddr) -> Result<u32, Error> {
        match self.routes.lookup(ip) {
            None => Err(Error::NoRoute),
            Some(peer) if peer == self.peer => Ok(peer),
            Some(_) => Err(Error::WrongPeer),
        }
    }

    /// Последовательно проверяет выходы адаптера; при ошибке не возвращает
    /// ни одного. Лимит — [`MAX_OUTPUTS`] за вызов.
    fn check_outputs(&self, outputs: &[Output]) -> Result<(), Error> {
        if outputs.len() > MAX_OUTPUTS {
            return Err(Error::Capacity);
        }
        for output in outputs {
            match output {
                Output::Wire(bytes) => check_wire_len(bytes.len())?,
                Output::Ip(bytes) => {
                    if bytes.len() > self.mtu {
                        return Err(Error::TooLarge);
                    }
                    let packet = parse_ip(bytes)?;
                    // Маршрут по источнику выданного IP-пакета.
                    self.peer_for(packet.src)?;
                }
            }
        }
        Ok(())
    }

    /// Учёт выходов: каждый [`Output::Ip`] — rx+1, каждый [`Output::Wire`] —
    /// wire_out+1 (включая служебные пакеты). Счётчики насыщаются.
    fn account(&mut self, outputs: &[Output]) {
        for output in outputs {
            match output {
                Output::Ip(_) => self.stats.rx = self.stats.rx.saturating_add(1),
                Output::Wire(_) => self.stats.wire_out = self.stats.wire_out.saturating_add(1),
            }
        }
    }
}

/// Проверяет размер кадра Wire: 1..=65535 байт.
fn check_wire_len(len: usize) -> Result<(), Error> {
    if len == 0 {
        Err(Error::Malformed)
    } else if len > MAX_WIRE {
        Err(Error::TooLarge)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{loopback, Registry};

    /// Тестовый адаптер: успешен на [`Input::Start`]/[`Input::Stop`],
    /// возвращает [`Error::Protocol`] на прочие события.
    struct Failing;
    impl Protocol for Failing {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            match event {
                Input::Start | Input::Stop => Ok(vec![]),
                _ => Err(Error::Protocol),
            }
        }
    }

    /// Тестовый адаптер: отказывает на [`Input::Start`], остальное эхо.
    struct StartRefuses;
    impl Protocol for StartRefuses {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            match event {
                Input::Start => Err(Error::Protocol),
                Input::Ip(bytes) => Ok(vec![Output::Wire(bytes.to_vec())]),
                Input::Wire(bytes) => Ok(vec![Output::Ip(bytes.to_vec())]),
                Input::Tick | Input::Stop => Ok(vec![]),
            }
        }
    }

    /// Тестовый адаптер: на [`Input::Tick`] выдаёт `n` выходов `Wire`;
    /// на прочие события — пустой список.
    struct MultiWire(usize);
    impl Protocol for MultiWire {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            if matches!(event, Input::Tick) {
                Ok((1..=self.0)
                    .map(|i| Output::Wire(vec![i as u8; 4]))
                    .collect())
            } else {
                Ok(vec![])
            }
        }
    }

    /// Тестовый адаптер: на [`Input::Tick`] выдаёт список, где второй выход —
    /// невалидный `Ip` (ошибка в середине списка).
    struct MidBad;
    impl Protocol for MidBad {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            if matches!(event, Input::Tick) {
                Ok(vec![
                    Output::Wire(vec![1, 2, 3, 4]),
                    Output::Ip(vec![0xff]), // версия 15 → Malformed
                    Output::Wire(vec![5, 6, 7, 8]),
                ])
            } else {
                Ok(vec![])
            }
        }
    }

    /// Тестовый адаптер: пустые выходы на все события.
    struct Null;
    impl Protocol for Null {
        fn handle(&mut self, _event: Input<'_>) -> Result<Vec<Output>, Error> {
            Ok(vec![])
        }
    }

    /// Собирает валидный IPv4-пакет 24 байта: src=10.0.0.a, dst=10.0.0.b.
    fn packet(a: u8, b: u8) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p[12..16].copy_from_slice(&[10, 0, 0, a]);
        p[16..20].copy_from_slice(&[10, 0, 0, b]);
        p
    }

    fn routes_for(peer: u32) -> Routes {
        let mut r = Routes::default();
        r.insert("10.0.0.0/8", peer).unwrap();
        r
    }

    #[test]
    fn mtu_bounds() {
        // Границы 68 и 65535 допустимы, 67 и 65536 — TooLarge.
        assert!(Engine::new(1, Routes::default(), loopback(), 68).is_ok());
        assert!(Engine::new(1, Routes::default(), loopback(), 65_535).is_ok());
        assert_eq!(
            Engine::new(1, Routes::default(), loopback(), 67).err(),
            Some(Error::TooLarge)
        );
        assert_eq!(
            Engine::new(1, Routes::default(), loopback(), 65_536).err(),
            Some(Error::TooLarge)
        );
        // Нулевой и заведомо малый MTU тоже отклоняются.
        assert_eq!(
            Engine::new(1, Routes::default(), loopback(), 0).err(),
            Some(Error::TooLarge)
        );
    }

    #[test]
    fn lifecycle_and_restart() {
        let mut e = Engine::new(1, routes_for(1), loopback(), 68).unwrap();
        assert!(!e.running());
        // Пока выключено, любое событие кроме Start — NotRunning.
        assert_eq!(e.handle(Input::Tick), Err(Error::NotRunning));
        assert_eq!(e.handle(Input::Stop), Err(Error::NotRunning));
        assert_eq!(e.handle(Input::Wire(&[1, 2, 3])), Err(Error::NotRunning));

        e.handle(Input::Start).unwrap();
        assert!(e.running());
        // Повторный Start — AlreadyRunning.
        assert_eq!(e.handle(Input::Start), Err(Error::AlreadyRunning));

        e.handle(Input::Stop).unwrap();
        assert!(!e.running());
        // Статистика сохраняется после Stop; экземпляр запускается снова.
        let before = e.stats();
        assert!(before.dropped > 0);
        e.handle(Input::Start).unwrap();
        assert_eq!(e.stats().dropped, before.dropped);
        e.handle(Input::Stop).unwrap();
        assert!(!e.running());
    }

    #[test]
    fn start_refusal_keeps_state() {
        // Отказ Start через тестовый адаптер: состояние не меняется.
        let mut e = Engine::new(1, routes_for(1), Box::new(StartRefuses), 68).unwrap();
        assert_eq!(e.handle(Input::Start), Err(Error::Protocol));
        assert!(!e.running());
        // Остальные события до Start — NotRunning.
        assert_eq!(e.handle(Input::Tick), Err(Error::NotRunning));
        // Ошибки увеличивали только dropped.
        assert_eq!(
            e.stats(),
            Stats {
                dropped: 2,
                ..Stats::default()
            }
        );
    }

    #[test]
    fn ip_route_checks() {
        // Чужой пир — WrongPeer.
        let mut e = Engine::new(2, routes_for(1), loopback(), 68).unwrap();
        e.handle(Input::Start).unwrap();
        // dst=10.0.0.2 → маршрут 10.0.0.0/8 → пир 1 ≠ 2 → WrongPeer.
        assert_eq!(e.handle(Input::Ip(&packet(1, 2))), Err(Error::WrongPeer));
        // Пустая таблица — NoRoute.
        let mut empty = Engine::new(1, Routes::default(), loopback(), 68).unwrap();
        empty.handle(Input::Start).unwrap();
        assert_eq!(empty.handle(Input::Ip(&packet(1, 2))), Err(Error::NoRoute));
    }

    #[test]
    fn ip_and_wire_size_checks() {
        let mut e = Engine::new(1, routes_for(1), Box::new(Null), 68).unwrap();
        e.handle(Input::Start).unwrap();
        // Входной Ip длиннее mtu — TooLarge (до разбора и адаптера).
        let big = vec![0u8; 69];
        assert_eq!(e.handle(Input::Ip(&big)), Err(Error::TooLarge));
        // Пустой входной Ip проходит размер, но не разбор — Malformed.
        assert_eq!(e.handle(Input::Ip(&[])), Err(Error::Malformed));
        // Пустой кадр Wire — Malformed; oversized — TooLarge.
        assert_eq!(e.handle(Input::Wire(&[])), Err(Error::Malformed));
        let huge = vec![7u8; 65_536];
        assert_eq!(e.handle(Input::Wire(&huge)), Err(Error::TooLarge));
        // Граница Wire 65535 допустима по размеру (адаптер Null молчит).
        let edge = vec![7u8; 65_535];
        assert!(e.handle(Input::Wire(&edge)).is_ok());
    }

    #[test]
    fn adapter_error_passthrough() {
        // Ошибка адаптера передаётся без замены.
        let mut e = Engine::new(1, routes_for(1), Box::new(Failing), 68).unwrap();
        e.handle(Input::Start).unwrap();
        assert_eq!(e.handle(Input::Tick), Err(Error::Protocol));
        assert_eq!(e.stats().dropped, 1);
    }

    #[test]
    fn mid_list_error_returns_nothing() {
        // Ошибка в середине списка выходов: ни одного выхода не возвращено,
        // учёт выходов не производится.
        let mut e = Engine::new(1, routes_for(1), Box::new(MidBad), 68).unwrap();
        e.handle(Input::Start).unwrap();
        assert_eq!(e.handle(Input::Tick), Err(Error::Malformed));
        assert_eq!(
            e.stats(),
            Stats {
                dropped: 1,
                ..Stats::default()
            }
        );
    }

    #[test]
    fn output_count_limit() {
        // 65 выходов за вызов — Capacity; учёт не срабатывает.
        let mut e = Engine::new(1, routes_for(1), Box::new(MultiWire(65)), 68).unwrap();
        e.handle(Input::Start).unwrap();
        assert_eq!(e.handle(Input::Tick), Err(Error::Capacity));
        assert_eq!(e.stats().wire_out, 0);
        // Ровно 64 выходов допустимы.
        let mut ok = Engine::new(1, routes_for(1), Box::new(MultiWire(64)), 68).unwrap();
        ok.handle(Input::Start).unwrap();
        assert_eq!(ok.handle(Input::Tick).unwrap().len(), 64);
        assert_eq!(ok.stats().wire_out, 64);
    }

    #[test]
    fn tx_rx_wire_out_counting() {
        // Успешный вход Ip → tx+1; выход Wire → wire_out+1.
        let mut e = Engine::new(1, routes_for(1), loopback(), 68).unwrap();
        e.handle(Input::Start).unwrap();
        assert_eq!(e.stats(), Stats::default());
        e.handle(Input::Ip(&packet(1, 2))).unwrap();
        assert_eq!(
            e.stats(),
            Stats {
                tx: 1,
                rx: 0,
                wire_out: 1,
                dropped: 0
            }
        );
        // Кадр Wire → выход Ip → rx+1.
        e.handle(Input::Wire(&packet(2, 1))).unwrap();
        assert_eq!(
            e.stats(),
            Stats {
                tx: 1,
                rx: 1,
                wire_out: 1,
                dropped: 0
            }
        );
    }

    #[test]
    fn counters_saturate() {
        // Счётчики насыщаются, а не переполняются (инвариант учёта).
        let mut s = Stats::default();
        s.tx = u64::MAX;
        s.tx = s.tx.saturating_add(1);
        assert_eq!(s.tx, u64::MAX);
        s.dropped = u64::MAX;
        s.dropped = s.dropped.saturating_add(1);
        assert_eq!(s.dropped, u64::MAX);
    }

    #[test]
    fn registry_create_feeds_engine() {
        // Адаптер можно получить из реестра и передать Engine.
        let mut reg = Registry::default();
        reg.register("echo", loopback).unwrap();
        let proto = reg.create("echo").unwrap();
        let mut e = Engine::new(1, routes_for(1), proto, 68).unwrap();
        e.handle(Input::Start).unwrap();
        assert!(e.handle(Input::Ip(&packet(1, 2))).is_ok());
    }
}
