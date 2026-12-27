//! Детерминированный обмен между двумя конечными точками (этап 5).
//!
//! [`exchange`] вводит IP-пакет в одну сторону и доставляет все выданные
//! Wire-кадры на другую сторону через общую очередь FIFO, без рекурсии и без
//! автоматического [`Input::Tick`]. Результат — [`Exchange`]: доставленные
//! IP-пакеты и число кадров.

use std::collections::VecDeque;

use crate::engine::Engine;
use crate::error::Error;
use crate::protocol::{Input, Output};

/// Максимальное число кадров в общей очереди обмена.
const MAX_QUEUE: usize = 256;

/// Результат обмена между двумя конечными точками.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Exchange {
    /// Каждый выданный `Output::Ip` с любой стороны, в порядке появления.
    pub delivered: Vec<Vec<u8>>,
    /// Число доставленных Wire-кадров: один доставленный кадр — один frame.
    pub frames: usize,
}

/// Вводит `packet` в [`Engine::handle`] стороны `a` и доставляет все кадры
/// на другую сторону через общую очередь FIFO.
///
/// Вызывающий заранее запускает обе стороны. Проверки до любых изменений:
/// хотя бы одна сторона остановлена — [`Error::NotRunning`]; `limit == 0` —
/// [`Error::Limit`] до вызова адаптеров. Очередь вмещает не более
/// [`MAX_QUEUE`] кадров; попытка добавить следующий — [`Error::Capacity`].
/// Если после `limit` доставок очередь непуста — [`Error::Limit`]; если
/// опустела ровно на границе — успех. Ошибки передаются вызывающему как есть,
/// уже обработанные события не откатываются. [`Input::Tick`] не вызывается
/// автоматически; память не выделяется пропорционально `limit`.
pub fn exchange(
    a: &mut Engine,
    b: &mut Engine,
    packet: &[u8],
    limit: usize,
) -> Result<Exchange, Error> {
    // Проверки до изменения любой из сторон.
    if !a.running() || !b.running() {
        return Err(Error::NotRunning);
    }
    if limit == 0 {
        return Err(Error::Limit);
    }

    let mut delivered: Vec<Vec<u8>> = Vec::new();
    // Очередь FIFO: (производитель кадра, байты). Кадр от `a` доставляется
    // стороне `b`, кадр от `b` — стороне `a`.
    let mut queue: VecDeque<(bool, Vec<u8>)> = VecDeque::new();

    // Входной Ip в A: выходы Wire — в очередь, выходы Ip — в delivered.
    let outputs = a.handle(Input::Ip(packet))?;
    drain(&mut queue, &mut delivered, outputs, true)?;

    // Общая очередь без рекурсии: пока непуста — доставляем по одному кадру.
    let mut frames = 0;
    while !queue.is_empty() {
        // После limit доставок очередь непуста — Limit; на границе очередь
        // как раз опустела, и цикл завершается успехом.
        if frames >= limit {
            return Err(Error::Limit);
        }
        if let Some((from_a, bytes)) = queue.pop_front() {
            frames += 1;
            // Один доставленный Wire — один Input::Wire на другую сторону.
            let outputs = if from_a {
                b.handle(Input::Wire(&bytes))?
            } else {
                a.handle(Input::Wire(&bytes))?
            };
            drain(&mut queue, &mut delivered, outputs, !from_a)?;
        }
    }

    Ok(Exchange { delivered, frames })
}

/// Распределяет выходы адаптера: `Wire` — в очередь (лимит [`MAX_QUEUE`]),
/// `Ip` — в `delivered` в порядке появления.
fn drain(
    queue: &mut VecDeque<(bool, Vec<u8>)>,
    delivered: &mut Vec<Vec<u8>>,
    outputs: Vec<Output>,
    from_a: bool,
) -> Result<(), Error> {
    for output in outputs {
        match output {
            Output::Wire(bytes) => {
                if queue.len() >= MAX_QUEUE {
                    return Err(Error::Capacity);
                }
                queue.push_back((from_a, bytes));
            }
            Output::Ip(bytes) => delivered.push(bytes),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{loopback, Protocol};
    use crate::routes::Routes;

    /// Бесконечный источник кадров: любой рабочий вход эхо-возвращается
    /// как `Wire` — очередь никогда не опустеет сама.
    struct WireEcho;
    impl Protocol for WireEcho {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            match event {
                Input::Ip(bytes) | Input::Wire(bytes) => Ok(vec![Output::Wire(bytes.to_vec())]),
                Input::Start | Input::Stop | Input::Tick => Ok(vec![]),
            }
        }
    }

    /// На вход `Ip` выдаёт три одинаковых кадра `Wire`; на `Wire` молчит.
    struct ThreeWires;
    impl Protocol for ThreeWires {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            match event {
                Input::Ip(bytes) => Ok(vec![
                    Output::Wire(bytes.to_vec()),
                    Output::Wire(bytes.to_vec()),
                    Output::Wire(bytes.to_vec()),
                ]),
                Input::Start | Input::Stop | Input::Tick | Input::Wire(_) => Ok(vec![]),
            }
        }
    }

    /// На вход `Wire` выдаёт сначала `Ip` (те же байты), затем `Wire` —
    /// кадры ходят в обе стороны.
    struct IpThenWire;
    impl Protocol for IpThenWire {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            match event {
                Input::Wire(bytes) => Ok(vec![
                    Output::Ip(bytes.to_vec()),
                    Output::Wire(bytes.to_vec()),
                ]),
                Input::Start | Input::Stop | Input::Tick | Input::Ip(_) => Ok(vec![]),
            }
        }
    }

    /// На каждый рабочий вход выдаёт 64 кадра `Wire` — очередь быстро
    /// упирается в лимит 256.
    struct Burst64;
    impl Protocol for Burst64 {
        fn handle(&mut self, event: Input<'_>) -> Result<Vec<Output>, Error> {
            match event {
                Input::Ip(bytes) | Input::Wire(bytes) => Ok((0..64)
                    .map(|i| Output::Wire(vec![(i as u8).wrapping_add(1), bytes[0]]))
                    .collect()),
                Input::Start | Input::Stop | Input::Tick => Ok(vec![]),
            }
        }
    }

    /// Валидный IPv4-пакет 24 байта: src=10.0.0.1, dst=10.0.0.2.
    fn packet() -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&24u16.to_be_bytes());
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p
    }

    fn node(peer: u32, protocol: Box<dyn Protocol>) -> Engine {
        let mut routes = Routes::default();
        routes.insert("10.0.0.0/8", peer).unwrap();
        let mut e = Engine::new(peer, routes, protocol, 1500).unwrap();
        e.handle(Input::Start).unwrap();
        e
    }

    #[test]
    fn loopback_single_frame() {
        // Один пакет loopback проходит за один frame.
        let p = packet();
        let mut a = node(1, loopback());
        let mut b = node(1, loopback());
        assert_eq!(
            exchange(&mut a, &mut b, &p, 1).unwrap(),
            Exchange {
                frames: 1,
                delivered: vec![p],
            }
        );
        // Учёт сторон: вход Ip — tx+1, выданный Ip — rx+1, кадры Wire — +1.
        assert_eq!(a.stats().tx, 1);
        assert_eq!(a.stats().wire_out, 1);
        assert_eq!(b.stats().rx, 1);
    }

    #[test]
    fn infinite_response_hits_limit() {
        // Бесконечный ответ: при конечном limit очередь не опустеет — Limit.
        let mut a = node(1, Box::new(WireEcho));
        let mut b = node(1, Box::new(WireEcho));
        assert_eq!(
            exchange(&mut a, &mut b, &packet(), 5).unwrap_err(),
            Error::Limit
        );
    }

    #[test]
    fn multiple_frames_drain_queue() {
        // Три кадра из одного входа доставляются все: frames == 3,
        // очередь опустела ровно на границе — успех.
        let p = packet();
        let mut a = node(1, Box::new(ThreeWires));
        let mut b = node(1, loopback());
        assert_eq!(
            exchange(&mut a, &mut b, &p, 3).unwrap(),
            Exchange {
                frames: 3,
                delivered: vec![p.clone(), p.clone(), p.clone()],
            }
        );
        // Меньший limit: после трёх доставок… нет — очередь опустеет раньше;
        // при limit=2 после двух доставок очередь непуста → Limit.
        let mut a2 = node(1, Box::new(ThreeWires));
        let mut b2 = node(1, loopback());
        assert_eq!(exchange(&mut a2, &mut b2, &p, 2).unwrap_err(), Error::Limit);
    }

    #[test]
    fn direction_change_both_sides() {
        // Смена направления: кадр a→b, затем b выдаёт Ip и Wire обратно,
        // кадр b→a возвращает Ip. Один exchange — кадры в обе стороны.
        let p = packet();
        let mut a = node(1, loopback());
        let mut b = node(1, Box::new(IpThenWire));
        assert_eq!(
            exchange(&mut a, &mut b, &p, 2).unwrap(),
            Exchange {
                frames: 2,
                delivered: vec![p.clone(), p.clone()],
            }
        );
        assert_eq!(b.stats().rx, 1); // Ip выдан стороной b
        assert_eq!(b.stats().wire_out, 1); // Wire выдан стороной b
    }

    #[test]
    fn not_running_before_changes() {
        // Остановленная сторона — NotRunning до изменения любой из них.
        let mut a = node(1, loopback());
        let mut b = node(1, loopback());
        b.handle(Input::Stop).unwrap();
        let before_a = a.stats();
        assert_eq!(
            exchange(&mut a, &mut b, &packet(), 4).unwrap_err(),
            Error::NotRunning
        );
        // Ни одна сторона не изменена неудачным обменом.
        assert_eq!(a.stats(), before_a);
        assert!(a.running());
        assert_eq!(
            exchange(&mut a, &mut b, &packet(), 4).unwrap_err(),
            Error::NotRunning
        );
    }

    #[test]
    fn queue_capacity_256() {
        // По 64 кадра за вызов: очередь растёт на 63 за итерацию и упирается
        // в 256 — попытка добавить 257-й даёт Capacity.
        let mut a = node(1, Box::new(Burst64));
        let mut b = node(1, Box::new(Burst64));
        assert_eq!(
            exchange(&mut a, &mut b, &packet(), 1000).unwrap_err(),
            Error::Capacity
        );
    }
}
