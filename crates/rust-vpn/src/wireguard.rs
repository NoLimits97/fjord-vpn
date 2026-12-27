//! Адаптер WireGuard через библиотеку boringtun (этап 6, feature `wg`).
//!
//! [`wireguard_pair`] создаёт две независимые конечные точки: каждая оборачивает
//! свой `boringtun::noise::Tunn` со свежими временными приватными ключами
//! (источник случайности — `rand_core::OsRng` через `getrandom`, тот же, что
//! использует сама boringtun) и взаимно настроенными открытыми ключами.
//! Криптография целиком берётся из boringtun 0.7.1; собственных крипто-
//! примитивов нет. Закрытые ключи живут только в памяти адаптера: никогда не
//! печатаются, не логируются и не сохраняются на диск.
//!
//! Адаптеры принимаются [`crate::Engine`] без особой ветки: [`Input::Start`]
//! не генерирует пакетов, первое [`Input::Ip`] инициирует штатное рукопожатие,
//! [`Input::Wire`] обрабатывается библиотекой, после входящего кадра извлекаются
//! все отложенные ответы (включая первый IP после рукопожатия), [`Input::Tick`]
//! вызывает штатную обработку таймера, результат `Done` библиотеки завершает
//! обработку, ошибки библиотеки отображаются в [`Error::Protocol`]. После
//! [`Input::Stop`] при повторном [`Input::Start`] Tunn пересоздаётся, поэтому
//! отложенные старые IP не выдаются.

use crate::error::Error;
use crate::protocol::{Input, Output, Protocol};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::{OsRng, RngCore};

/// Минимальный размер выходного буфера: кадр рукопожатия WireGuard — 148 байт.
const MIN_BUF: usize = 148;
/// Служебные расходы DATA-пакета boringtun (заголовок 16 + тег 16).
const DATA_OVERHEAD: usize = 32;
/// Ограничение числа итераций извлечения отложенных ответов после одного
/// входящего кадра. Внутренняя очередь `Tunn` вмещает не более 256 пакетов,
/// поэтому 512 итераций заведомо достаточно; превышение — [`Error::Limit`].
const MAX_DRAIN_ITERATIONS: usize = 512;

/// Адаптер одной конечной точки WireGuard поверх `Tunn`.
struct WireGuard {
    tunn: Tunn,
    /// Приватный ключ только для пересоздания Tunn при перезапуске;
    /// не печатается, не логируется, не сохраняется.
    secret: StaticSecret,
    peer_public: PublicKey,
    index: u32,
    /// Максимальная длина виденных `Ip`-пакетов: ограниченная сверху величина
    /// пакетов во внутренней очереди `Tunn` (пакеты в неё попадают только
    /// из событий `Ip`). Нужна для безопасного размера буфера при извлечении
    /// отложенных ответов.
    max_ip_len: usize,
}

impl WireGuard {
    fn new(secret: StaticSecret, peer_public: PublicKey, index: u32) -> Self {
        // PublicKey — Copy, поэтому передаётся копией; поле остаётся у адаптера.
        let tunn = Tunn::new(secret.clone(), peer_public, None, None, index, None);
        WireGuard {
            tunn,
            secret,
            peer_public,
            index,
            max_ip_len: 0,
        }
    }

    /// Пересоздаёт Tunn с теми же ключами: без старых сессий и без отложенных
    /// старых IP после перезапуска.
    fn reset(&mut self) {
        self.tunn = Tunn::new(
            self.secret.clone(),
            self.peer_public,
            None,
            None,
            self.index,
            None,
        );
    }
}

impl Protocol for WireGuard {
    fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
        match event {
            // Start не генерирует пакетов; перезапуск со свежим Tunn.
            Input::Start => {
                self.reset();
                Ok(vec![])
            }
            Input::Stop => Ok(vec![]),
            Input::Tick => self.on_tick(),
            Input::Ip(bytes) => self.on_ip(bytes),
            Input::Wire(bytes) => self.on_wire(bytes),
        }
    }
}

impl WireGuard {
    /// Первое `Ip` инициирует штатное рукопожатие: без сессии пакет становится
    /// в очередь Tunn и уходит кадр рукопожатия; с сессией — зашифрованный кадр.
    fn on_ip(&mut self, bytes: &[u8]) -> Result<Vec<Output>, Error> {
        self.max_ip_len = self.max_ip_len.max(bytes.len());
        // Буфер: не меньше src.len() + 32 (DATA) и не меньше 148 (рукопожатие);
        // меньший буфер заставил бы boringtun паниковать — размер гарантируем.
        let cap = bytes.len().saturating_add(DATA_OVERHEAD).max(MIN_BUF);
        let mut dst = vec![0u8; cap];
        match self.tunn.encapsulate(bytes, &mut dst) {
            TunnResult::WriteToNetwork(frame) => Ok(vec![Output::Wire(frame.to_vec())]),
            // Рукопожатие уже в процессе: пакет остаётся в очереди Tunn, кадров нет.
            TunnResult::Done => Ok(vec![]),
            // Из инкапсуляции туннельных IP не бывает; прочее — ошибка протокола.
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                Err(Error::Protocol)
            }
            TunnResult::Err(_) => Err(Error::Protocol),
        }
    }

    /// Входящий кадр обрабатывает библиотека; после него извлекаются все
    /// отложенные ответы повторными вызовами с пустым датаграмом до `Done`.
    fn on_wire(&mut self, bytes: &[u8]) -> Result<Vec<Output>, Error> {
        // Буфер покрывает: прямой ответ (не больше max(bytes.len(), 148)) и
        // инкапсуляцию пакетов из внутренней очереди Tunn (не больше
        // max_ip_len + 32). Короткие кадры библиотека отклоняет без паники.
        let cap = bytes
            .len()
            .max(MIN_BUF)
            .max(self.max_ip_len.saturating_add(DATA_OVERHEAD));
        let mut dst = vec![0u8; cap];
        let mut outputs: Vec<Output> = Vec::new();
        let mut result = self.tunn.decapsulate(None, bytes, &mut dst);
        let mut iterations = 0;
        loop {
            match result {
                // Done завершает обработку.
                TunnResult::Done => break,
                TunnResult::WriteToNetwork(frame) => {
                    outputs.push(Output::Wire(frame.to_vec()));
                    iterations += 1;
                    if iterations > MAX_DRAIN_ITERATIONS {
                        return Err(Error::Limit);
                    }
                    result = self.tunn.decapsulate(None, &[], &mut dst);
                }
                // Расшифрованный IP-пакет (в том числе первый после рукопожатия).
                TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                    outputs.push(Output::Ip(packet.to_vec()));
                    iterations += 1;
                    if iterations > MAX_DRAIN_ITERATIONS {
                        return Err(Error::Limit);
                    }
                    result = self.tunn.decapsulate(None, &[], &mut dst);
                }
                // Ошибки библиотеки — Protocol; короткий или некорректный кадр
                // отклоняется разбором в библиотеке, без паники.
                TunnResult::Err(_) => return Err(Error::Protocol),
            }
        }
        Ok(outputs)
    }

    /// Tick вызывает штатную обработку таймера: keepalive или повтор
    /// рукопожатия — один кадр; иначе пусто. Ошибки библиотеки — Protocol.
    fn on_tick(&mut self) -> Result<Vec<Output>, Error> {
        // update_timers записывает не больше 148 байт (кадр рукопожатия).
        let mut dst = vec![0u8; MIN_BUF];
        match self.tunn.update_timers(&mut dst) {
            TunnResult::WriteToNetwork(frame) => Ok(vec![Output::Wire(frame.to_vec())]),
            TunnResult::Done => Ok(vec![]),
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                Err(Error::Protocol)
            }
            TunnResult::Err(_) => Err(Error::Protocol),
        }
    }
}

/// Пара адаптеров WireGuard: `(сторона A, сторона B)`. Внутренний псевдоним
/// для сигнатуры, заданной контрактом SPEC.md; контракт не меняется.
type Pair = (Box<dyn Protocol>, Box<dyn Protocol>);

/// Single endpoint. The remote secret is never needed.
#[cfg(feature = "vpn")]
pub fn wireguard_node(secret: StaticSecret, peer: PublicKey) -> Box<dyn Protocol> {
    Box::new(WireGuard::new(secret, peer, random_index()))
}

/// Создаёт пару независимых адаптеров WireGuard с взаимно настроенными
/// открытыми ключами и свежими временными приватными ключами, без системных
/// интерфейсов. [`Tunn::new`] не может завершиться ошибкой, поэтому возврат —
/// [`Ok`] с парой; сигнатура с [`Result`] сохранена по контракту SPEC.md.
pub fn wireguard_pair() -> Result<Pair, Error> {
    let secret_a = StaticSecret::random_from_rng(OsRng);
    let public_a = PublicKey::from(&secret_a);
    let secret_b = StaticSecret::random_from_rng(OsRng);
    let public_b = PublicKey::from(&secret_b);
    let a = WireGuard::new(secret_a, public_b, random_index());
    let b = WireGuard::new(secret_b, public_a, random_index());
    Ok((Box::new(a), Box::new(b)))
}

/// Случайный 24-битный ненулевой индекс отправителя (как в device-модуле
/// boringtun). boringtun сдвигает индекс на 8 бит, поэтому младшие 8 бит
/// всегда нулевые и первая сессия любой стороны занимает слот 0.
fn random_index() -> u32 {
    let idx = OsRng.next_u32() >> 8;
    if idx == 0 {
        1
    } else {
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use crate::exchange::exchange;
    use crate::routes::Routes;

    /// Валидный IPv4-пакет 24 байта: src=10.0.0.a, dst=10.0.0.b.
    fn packet(a: u8, b: u8) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p[12..16].copy_from_slice(&[10, 0, 0, a]);
        p[16..20].copy_from_slice(&[10, 0, 0, b]);
        p
    }

    /// Конечная точка с маршрутом /32 на удалённый адрес и запущенным адаптером.
    fn node(protocol: Box<dyn Protocol>, remote: u8) -> Engine {
        let mut routes = Routes::default();
        routes.insert(&format!("10.0.0.{remote}/32"), 1).unwrap();
        let mut e = Engine::new(1, routes, protocol, 1500).unwrap();
        assert!(e.handle(Input::Start).unwrap().is_empty());
        e
    }

    /// Единственный выход Wire из списка.
    fn single_wire(outputs: &[Output]) -> Vec<u8> {
        match outputs {
            [Output::Wire(frame)] => frame.clone(),
            _ => panic!("ожидался один выход Wire, получено {}", outputs.len()),
        }
    }

    #[test]
    fn pair_delivers_packets_both_directions() {
        // Двунаправленная доставка реального пакета с полезной нагрузкой.
        let (x, y) = wireguard_pair().unwrap();
        let mut a = node(x, 2);
        let mut b = node(y, 1);
        let p = packet(1, 2);
        let out = exchange(&mut a, &mut b, &p, 32).unwrap();
        // Рукопожатие: init, response, keepalive, затем зашифрованный пакет.
        assert!(out.frames >= 3, "frames = {}", out.frames);
        assert_eq!(out.delivered, vec![p]);
        assert_eq!(a.stats().tx, 1);
        assert_eq!(b.stats().rx, 1);
        // Обратное направление: сессия уже есть, пакет уходит одним кадром.
        let q = packet(2, 1);
        let out2 = exchange(&mut b, &mut a, &q, 32).unwrap();
        assert_eq!(out2.delivered, vec![q]);
        assert_eq!(b.stats().tx, 1);
        assert_eq!(a.stats().rx, 1);
    }

    #[test]
    fn pairs_are_independent() {
        // Независимость двух пар: кадр рукопожатия первой пары чужой стороне
        // второй пары не подходит — другие ключи, ошибка протокола.
        let (x1, _y1) = wireguard_pair().unwrap();
        let (_x2, y2) = wireguard_pair().unwrap();
        let mut a1 = x1;
        let mut b2 = y2;
        a1.handle(Input::Start).unwrap();
        b2.handle(Input::Start).unwrap();
        let init = single_wire(&a1.handle(Input::Ip(&packet(1, 2))).unwrap());
        // MAC рукопожатия вычисляется по открытому ключу получателя: чужой
        // ключ -> библиотека отклоняет кадр, адаптер возвращает Protocol.
        assert_eq!(b2.handle(Input::Wire(&init)), Err(Error::Protocol));
        // Свежая третья пара работает независимо от первых двух.
        let (x3, y3) = wireguard_pair().unwrap();
        let mut a3 = node(x3, 2);
        let mut b3 = node(y3, 1);
        let out3 = exchange(&mut a3, &mut b3, &packet(1, 2), 32).unwrap();
        assert_eq!(out3.delivered.len(), 1);
        assert!(out3.frames >= 3);
    }

    #[test]
    fn restart_drops_delayed_packets() {
        // После Stop не выдавай отложенные старые IP при повторном Start.
        let (x, y) = wireguard_pair().unwrap();
        let mut a = node(x, 2);
        let mut b = node(y, 1);
        let p = packet(1, 2);
        // Вход Ip без сессии: пакет становится в очередь Tunn, уходит init.
        let init1 = single_wire(&a.handle(Input::Ip(&p)).unwrap());
        assert!(!init1.is_empty());
        // Перезапуск: отложенный пакет должен исчезнуть из очереди Tunn.
        a.handle(Input::Stop).unwrap();
        a.handle(Input::Start).unwrap();
        // Новый handshake до завершения: тот же пакет p снова в очередь.
        let init2 = single_wire(&a.handle(Input::Ip(&p)).unwrap());
        // Сторона b отвечает на init2 (init1 ей не доставлялся).
        let resp = single_wire(&b.handle(Input::Wire(&init2)).unwrap());
        // a обрабатывает ответ: keepalive + зашифрованный p; старой копии нет.
        let outs = a.handle(Input::Wire(&resp)).unwrap();
        assert_eq!(
            outs.len(),
            2,
            "ожидались keepalive и data(p), получено {}",
            outs.len()
        );
        let data_p = match &outs[1] {
            Output::Wire(frame) => frame.clone(),
            _ => panic!("второй выход должен быть Wire"),
        };
        // Доставка p стороне b: расшифрованный пакет совпадает с исходным.
        assert_eq!(b.handle(Input::Wire(&data_p)).unwrap(), vec![Output::Ip(p)]);
        // Учёт a: init1, init2, keepalive, data(p) — ровно 4 кадра; если бы
        // отложенная копия выжила, кадров было бы 5 и b получил бы её тоже.
        assert_eq!(a.stats().wire_out, 4);
    }

    #[test]
    fn tick_quiet_and_short_frames_rejected() {
        // Tick сразу после Start: таймеры ещё ничего не должны — пусто.
        let (x, y) = wireguard_pair().unwrap();
        let mut a = node(x, 2);
        let mut b = node(y, 1);
        assert_eq!(a.handle(Input::Tick).unwrap(), vec![]);
        // Полный обмен; Tick после рукопожатия — штатная обработка таймера,
        // время не продвинулось, поэтому выходов нет и ошибки нет.
        exchange(&mut a, &mut b, &packet(1, 2), 32).unwrap();
        assert_eq!(a.handle(Input::Tick).unwrap(), vec![]);
        assert_eq!(b.handle(Input::Tick).unwrap(), vec![]);
        // Короткие кадры отклоняются библиотекой без паники: Engine пропускает
        // непустые кадры 1..=65535, адаптер возвращает Protocol.
        for short in [vec![1u8], vec![1, 2, 3], vec![7u8; 31], vec![0u8; 100]] {
            assert_eq!(a.handle(Input::Wire(&short)), Err(Error::Protocol));
        }
    }
}
