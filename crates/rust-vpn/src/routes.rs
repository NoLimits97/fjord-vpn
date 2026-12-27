//! Таблица маршрутов: сеть → пир (этап 2).
//!
//! Хранит сети вида `IP/префикс` для обоих семейств адресов и ищет самый
//! длинный подходящий префикс своей семьи. Разбор строки строгий: только
//! `IP/префикс` без пробелов, префикс — непустые ASCII-цифры без знака,
//! нулевые биты хоста обязательны.

use std::net::IpAddr;

use crate::error::Error;

/// Сеть в числовом виде: адрес сети (уже с нулевыми битами хоста) и префикс.
///
/// Семья задаётся вариантом enum, поэтому IPv4 и IPv6 никогда не смешиваются
/// при поиске. Префикс хранится как `u8` (максимум 128).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Net {
    /// Сеть IPv4: адрес в host-order `u32` и префикс 0..=32.
    V4(u32, u8),
    /// Сеть IPv6: адрес в host-order `u128` и префикс 0..=128.
    V6(u128, u8),
}

/// Таблица маршрутов «сеть → пир».
///
/// Пир — произвольный `u32`, включая ноль. Повторное добавление той же сети
/// отклоняется как [`Error::Duplicate`] без замены пира. При любой ошибке
/// таблица остаётся неизменной.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Routes {
    routes: Vec<(Net, u32)>,
}

impl Routes {
    /// Добавляет сеть `cidr` с пиром `peer`.
    ///
    /// Ошибки: [`Error::BadRoute`] — строка не `IP/префикс`, пробелы,
    /// неизвестный адрес, пропущенная маска, лишний слеш, нецифровой или
    /// внедиапазонный префикс, ненулевые биты хоста; [`Error::Duplicate`] —
    /// такая сеть уже есть (пир при этом не заменяется).
    pub fn insert(&mut self, cidr: &str, peer: u32) -> Result<(), Error> {
        let net = parse_cidr(cidr)?;
        if self.routes.iter().any(|(n, _)| *n == net) {
            return Err(Error::Duplicate);
        }
        self.routes.push((net, peer));
        Ok(())
    }

    /// Возвращает пир самого длинного подходящего префикса семьи `ip`.
    ///
    /// Ищутся только сети своей семьи; порядок вставки не важен. Если
    /// подходящей сети нет — `None`.
    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                longest(&self.routes, |net| match net {
                    Net::V4(n, p) => bits & mask32(u32::from(p)) == n,
                    Net::V6(_, _) => false,
                })
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                longest(&self.routes, |net| match net {
                    Net::V6(n, p) => bits & mask128(u32::from(p)) == n,
                    Net::V4(_, _) => false,
                })
            }
        }
    }

    /// Удаляет сеть `cidr`. Возвращает `Ok(true)`, если сеть была в таблице,
    /// и `Ok(false)`, если корректной, но отсутствующей. Ошибка разбора —
    /// [`Error::BadRoute`], таблица при этом не меняется.
    pub fn remove(&mut self, cidr: &str) -> Result<bool, Error> {
        let net = parse_cidr(cidr)?;
        let len = self.routes.len();
        self.routes.retain(|(n, _)| *n != net);
        Ok(self.routes.len() != len)
    }
}

/// Возвращает пир записи с максимальным префиксом, удовлетворяющим `accept`.
///
/// Одинаковая сеть не может встречаться дважды (проверяет `insert`), поэтому
/// при равных префиксах совпадение единственно и ничью разрешать не нужно.
fn longest(routes: &[(Net, u32)], accept: impl Fn(Net) -> bool) -> Option<u32> {
    let mut best: Option<(u8, u32)> = None;
    for (net, peer) in routes {
        if !accept(*net) {
            continue;
        }
        let prefix = match net {
            Net::V4(_, p) => *p,
            Net::V6(_, p) => *p,
        };
        match best {
            Some((bp, _)) if bp >= prefix => {}
            _ => best = Some((prefix, *peer)),
        }
    }
    best.map(|(_, peer)| peer)
}

/// Разбирает строку `IP/префикс` в [`Net`].
fn parse_cidr(cidr: &str) -> Result<Net, Error> {
    // Пустая строка и любые пробелы (включая табуляцию/перевод строки) — нет.
    if cidr.is_empty() || cidr.chars().any(char::is_whitespace) {
        return Err(Error::BadRoute);
    }
    let mut parts = cidr.split('/');
    let addr_str = parts.next().unwrap_or("");
    let prefix_str = parts.next();
    // Ровно один слеш: маска должна присутствовать, лишних слешей нет.
    if parts.next().is_some() || prefix_str.is_none() {
        return Err(Error::BadRoute);
    }
    let ip: IpAddr = addr_str.parse().map_err(|_| Error::BadRoute)?;
    let prefix = parse_prefix(prefix_str.unwrap())?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(Error::BadRoute);
            }
            let bits = u32::from(v4);
            let masked = bits & mask32(prefix);
            if masked != bits {
                return Err(Error::BadRoute); // ненулевые биты хоста
            }
            Ok(Net::V4(masked, prefix as u8))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(Error::BadRoute);
            }
            let bits = u128::from(v6);
            let masked = bits & mask128(prefix);
            if masked != bits {
                return Err(Error::BadRoute);
            }
            Ok(Net::V6(masked, prefix as u8))
        }
    }
}

/// Разбирает префикс: непустые ASCII-цифры без знака, значение без переполнения.
fn parse_prefix(s: &str) -> Result<u32, Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::BadRoute);
    }
    s.parse::<u32>().map_err(|_| Error::BadRoute)
}

/// Маска IPv4 для префикса. Сдвиг на разрядность (32) не выполняется.
fn mask32(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Маска IPv6 для префикса. Сдвиг на разрядность (128) не выполняется.
fn mask128(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_empty() {
        let r = Routes::default();
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), None);
        assert_eq!(r.lookup("::1".parse().unwrap()), None);
    }

    #[test]
    fn insert_lookup_remove() {
        let mut r = Routes::default();
        r.insert("10.0.0.0/8", 3).unwrap();
        assert_eq!(r.lookup("10.1.2.3".parse().unwrap()), Some(3));
        assert_eq!(r.lookup("11.0.0.1".parse().unwrap()), None);
        assert_eq!(r.remove("10.0.0.0/8"), Ok(true));
        assert_eq!(r.lookup("10.1.2.3".parse().unwrap()), None);
        // Удаление отсутствующей корректной сети — Ok(false).
        assert_eq!(r.remove("10.0.0.0/8"), Ok(false));
    }

    #[test]
    fn longest_prefix_wins_regardless_of_order() {
        // Вставка в порядке возрастания длины — результат тот же.
        let mut r = Routes::default();
        r.insert("0.0.0.0/0", 0).unwrap();
        r.insert("10.0.0.0/8", 3).unwrap();
        r.insert("10.1.0.0/16", 5).unwrap();
        assert_eq!(r.lookup("10.1.2.3".parse().unwrap()), Some(5));
        assert_eq!(r.lookup("10.2.0.1".parse().unwrap()), Some(3));
        assert_eq!(r.lookup("192.168.0.1".parse().unwrap()), Some(0));

        // Тот же набор в обратном порядке — результат не меняется.
        let mut rev = Routes::default();
        rev.insert("10.1.0.0/16", 5).unwrap();
        rev.insert("10.0.0.0/8", 3).unwrap();
        rev.insert("0.0.0.0/0", 0).unwrap();
        assert_eq!(rev.lookup("10.1.2.3".parse().unwrap()), Some(5));
        assert_eq!(rev.lookup("10.2.0.1".parse().unwrap()), Some(3));
        assert_eq!(rev.lookup("192.168.0.1".parse().unwrap()), Some(0));
    }

    #[test]
    fn duplicate_without_replacement() {
        let mut r = Routes::default();
        r.insert("10.0.0.0/8", 3).unwrap();
        assert_eq!(r.insert("10.0.0.0/8", 9), Err(Error::Duplicate));
        // Пир не заменён.
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), Some(3));
    }

    #[test]
    fn peer_zero_allowed() {
        let mut r = Routes::default();
        r.insert("0.0.0.0/0", 0).unwrap();
        assert_eq!(r.lookup("8.8.8.8".parse().unwrap()), Some(0));
    }

    #[test]
    fn bad_route_cases() {
        let mut r = Routes::default();
        for bad in [
            "",                              // пусто
            "10.0.0.0",                      // маска пропущена
            "10.0.0.0/",                     // пустой префикс
            "10.0.0.0/8/24",                 // лишний слеш
            "/8",                            // пустой адрес
            " 10.0.0.0/8",                   // пробел в начале
            "10.0.0.0 /8",                   // пробел перед slash
            "10.0.0.0/ 8",                   // пробел после slash
            "10.0.0.0\t/8",                  // табуляция
            "999.0.0.1/8",                   // неизвестный адрес
            "10.0.0.1/33",                   // префикс вне IPv4-диапазона
            "10.0.0.1/8a",                   // нецифровой символ
            "10.0.0.1/-1",                   // знак минус
            "10.0.0.1/+1",                   // знак плюс
            "10.0.0.1/99999999999999999999", // переполнение u32
        ] {
            assert_eq!(r.insert(bad, 1), Err(Error::BadRoute), "строка {bad:?}");
        }
        // Таблица неизменна после всех ошибок.
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), None);
    }

    #[test]
    fn leading_zero_prefix_is_valid() {
        let mut r = Routes::default();
        // Численное значение "08" == 8, формально допустимо.
        r.insert("10.0.0.0/08", 4).unwrap();
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), Some(4));
    }

    #[test]
    fn host_bits_must_be_zero() {
        let mut r = Routes::default();
        // Биты хоста ненулевые — BadRoute.
        assert_eq!(r.insert("10.0.0.1/8", 1), Err(Error::BadRoute));
        assert_eq!(r.insert("10.0.0.0/8", 2), Ok(())); // корректно теперь
                                                       // IPv6: ::1/64 — биты хоста ненулевые.
        assert_eq!(r.insert("::1/64", 1), Err(Error::BadRoute));
        assert_eq!(r.insert("::/0", 7), Ok(()));
        // Границы диапазона: /32 и /128 допустимы, /33 и /129 — нет.
        assert_eq!(r.insert("10.0.0.0/32", 8), Ok(()));
        assert_eq!(r.insert("2001:db8::/128", 9), Ok(()));
        assert_eq!(r.insert("10.0.0.0/33", 10), Err(Error::BadRoute));
        assert_eq!(r.insert("2001:db8::/129", 11), Err(Error::BadRoute));
    }

    #[test]
    fn ipv6_value_comparison() {
        let mut r = Routes::default();
        r.insert("2001:db8::/32", 11).unwrap();
        assert_eq!(r.lookup("2001:db8::1".parse().unwrap()), Some(11));
        assert_eq!(r.lookup("2001:dc0::1".parse().unwrap()), None);
        // Другая семья не ищется в IPv6-таблице и наоборот.
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), None);
    }

    /// Независимый наивный алгоритм: членство проверяется побайтово для IPv4
    /// и побитово через accumulating-маску для IPv6, лучший префикс выбирается
    /// сортировкой, а не линейным проходом с сравнением.
    fn naive_lookup(routes: &[(String, u32)], ip: IpAddr) -> Option<u32> {
        let mut matches: Vec<(u8, u32)> = Vec::new();
        for (cidr, peer) in routes {
            let (addr, prefix) = cidr.split_once('/').unwrap();
            let prefix: u8 = prefix.parse().unwrap();
            match ip {
                IpAddr::V4(v4) => {
                    // Сети другой семьи пропускаем (парсер вернёт Err).
                    if let Ok(net) = addr.parse::<std::net::Ipv4Addr>() {
                        if v4_in(v4.octets(), net.octets(), prefix) {
                            matches.push((prefix, *peer));
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    if let Ok(net) = addr.parse::<std::net::Ipv6Addr>() {
                        if v6_in(u128::from(v6), u128::from(net), prefix) {
                            matches.push((prefix, *peer));
                        }
                    }
                }
            }
        }
        matches.sort_by_key(|a| std::cmp::Reverse(a.0)); // самый длинный первым
        matches.first().map(|(_, p)| *p)
    }

    fn v4_in(ip: [u8; 4], net: [u8; 4], prefix: u8) -> bool {
        let full = (prefix / 8) as usize;
        let rem = prefix % 8;
        for i in 0..full {
            if ip[i] != net[i] {
                return false;
            }
        }
        if full < 4 && rem > 0 {
            let mask = 0xFFu8 << (8 - rem);
            if (ip[full] & mask) != (net[full] & mask) {
                return false;
            }
        }
        true
    }

    fn v6_in(ip: u128, net: u128, prefix: u8) -> bool {
        let mut mask = 0u128;
        for i in 0..prefix {
            mask |= 1u128 << (127 - i);
        }
        (ip & mask) == (net & mask)
    }

    #[test]
    fn matches_independent_algorithm() {
        // Набор сетей и запросов, сравнение с наивным алгоритмом.
        let specs: &[(&str, u32)] = &[
            ("0.0.0.0/0", 0),
            ("10.0.0.0/8", 3),
            ("10.1.0.0/16", 5),
            ("10.1.1.0/24", 7),
            ("192.168.0.0/24", 9),
            ("192.168.0.128/25", 10),
            ("2001:db8::/32", 11),
            ("2001:db8:abcd::/48", 13),
            ("::/0", 1),
        ];
        let queries_v4: &[&str] = &[
            "10.0.0.1",
            "10.1.0.1",
            "10.1.1.5",
            "10.1.2.5",
            "10.2.0.0",
            "192.168.0.1",
            "192.168.0.127",
            "192.168.0.128",
            "192.168.0.200",
            "8.8.8.8",
            "172.16.0.1",
        ];
        let queries_v6: &[&str] = &[
            "::",
            "::1",
            "2001:db8::1",
            "2001:db8:abcd::1",
            "2001:db8:abce::1",
            "2001:dc0::1",
            "fe80::1",
        ];

        let mut r = Routes::default();
        let mut naive: Vec<(String, u32)> = Vec::new();
        for (cidr, peer) in specs {
            r.insert(cidr, *peer).unwrap();
            naive.push((cidr.to_string(), *peer));
        }

        for q in queries_v4 {
            let ip = q.parse().unwrap();
            assert_eq!(r.lookup(ip), naive_lookup(&naive, ip), "IPv4 {q}");
        }
        for q in queries_v6 {
            let ip = q.parse().unwrap();
            assert_eq!(r.lookup(ip), naive_lookup(&naive, ip), "IPv6 {q}");
        }
    }

    #[test]
    fn table_unchanged_on_error() {
        let mut r = Routes::default();
        r.insert("10.0.0.0/8", 3).unwrap();
        // Ошибка insert не меняет таблицу.
        let _ = r.insert("bad", 1);
        let _ = r.insert("10.0.0.0/8", 4); // Duplicate
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), Some(3));
        // Ошибка remove не меняет таблицу.
        let _ = r.remove("garbage");
        assert_eq!(r.lookup("10.0.0.1".parse().unwrap()), Some(3));
    }
}
