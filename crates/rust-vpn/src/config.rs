//! Контракт конфигурации одной конечной точки v2 (этап 1, feature `vpn`).
//!
//! [`parse_config`] строго разбирает JSON-конфигурацию конечной точки: документ
//! UTF-8 не длиннее [`MAX_DOC`] байт, ровно восемь полей схемы, все обязательны,
//! повторяющиеся и неизвестные имена запрещены. Каждое поле проверяется по
//! маске SPEC.md. Ошибки ([`ConfigError`]) не несут данных: в них никогда не
//! попадает исходный документ или значения полей, поэтому секреты не утекают
//! в stdout, stderr и отчёты.
//!
//! Строгость разбора: документ начинается с `{` без ведущих пробелов; между
//! токенами допускаются обычные пробелы JSON (пробел, табуляция, LF, CR), как
//! выдаёт `json.dumps`; после закрывающей `}` допустим не более одного
//! завершающего LF или CRLF (единственное исключение ради переноса строк в
//! файлах), больше пробельных символов или мусора нет. Числа — строгая
//! грамматика RFC 8259 (без ведущих нулей в целой части). Строки декодируют
//! escape-последовательности `\uXXXX`, включая суррогатные пары; одиночные
//! суррогаты и управляющие символы отклоняются.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Максимальный размер документа конфигурации в байтах (вместе с завершающим LF/CRLF).
pub const MAX_DOC: usize = 16_384;
/// Максимальная глубина вложенности JSON (защита от глубокой рекурсии разбора).
const MAX_DEPTH: usize = 64;
/// Минимальный номер порта для bind и endpoint.
const MIN_PORT: u32 = 1024;
/// Максимальный номер порта для bind и endpoint.
const MAX_PORT: u32 = 65_535;
/// Минимальный MTU (включительно).
const MIN_MTU: i64 = 1280;
/// Максимальный MTU (включительно).
const MAX_MTU: i64 = 1420;
/// Максимальная длина основы имени файла ключа (без суффикса `.key`).
const KEY_STEM_MAX: usize = 48;
/// Длина публичного ключа пира в hex-символах (32 байта).
const PUB_HEX_LEN: usize = 64;
/// Максимальная длина имени интерфейса (`[a-z][a-z0-9]{0,11}`).
const NAME_MAX: usize = 12;

/// Ошибка разбора или проверки конфигурации.
///
/// Варианты не несут значений: ошибка никогда не содержит исходный документ или
/// значения полей, включая ключи, поэтому секреты не утекают в логи и отчёты.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// Документ не является допустимым UTF-8.
    InvalidUtf8,
    /// Документ длиннее [`MAX_DOC`] байт.
    TooLarge,
    /// Нарушен синтаксис JSON или недопустимый хвост файла.
    Malformed,
    /// Отсутствует обязательное поле схемы.
    MissingField,
    /// Поле схемы встречается более одного раза.
    DuplicateField,
    /// Неизвестное имя поля (не из схемы).
    UnknownField,
    /// Значение поля имеет неверный тип.
    WrongType,
    /// Имя интерфейса не соответствует маске `[a-z][a-z0-9]{0,11}`.
    BadName,
    /// `local`/`peer` не образуют пару `.1`/`.2` одной сети /30 внутри 10.77.0.0/16.
    BadAddresses,
    /// `bind`/`endpoint`: нечисловой IPv4, порт вне 1024..65535, одинаковые пары или адрес вне разрешённых сетей.
    BadSocket,
    /// `mtu` не целое или вне диапазона 1280..=1420.
    BadMtu,
    /// Имя файла ключа не соответствует маске `[A-Za-z0-9_-]{1,48}.key`.
    BadKeyFile,
    /// `peer_public` не является 64 символами нижнего hex или нулевой.
    BadPeerPublic,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            ConfigError::InvalidUtf8 => "документ не является допустимым UTF-8",
            ConfigError::TooLarge => "документ длиннее 16384 байт",
            ConfigError::Malformed => "синтаксис JSON нарушен или недопустимый хвост файла",
            ConfigError::MissingField => "отсутствует обязательное поле",
            ConfigError::DuplicateField => "поле встречается более одного раза",
            ConfigError::UnknownField => "неизвестное имя поля",
            ConfigError::WrongType => "неверный тип значения поля",
            ConfigError::BadName => "имя интерфейса недопустимо",
            ConfigError::BadAddresses => "адреса local/peer недопустимы",
            ConfigError::BadSocket => "bind/endpoint недопустимы",
            ConfigError::BadMtu => "MTU вне диапазона 1280..=1420 или не целое",
            ConfigError::BadKeyFile => "имя файла ключа недопустимо",
            ConfigError::BadPeerPublic => "публичный ключ пира недопустим",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for ConfigError {}

/// Конфигурация одной конечной точки v2.
///
/// Поля уже проверены [`parse_config`]: адреса разобраны, порты в диапазоне,
/// MTU в границах, имена по маскам. [`Debug`] безопасен: [`Config`] хранит только
/// публичный ключ пира и имя файла ключа, без секретного материала.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Имя интерфейса (`[a-z][a-z0-9]{0,11}`).
    pub name: String,
    /// Локальный адрес туннеля (пара `.1`/`.2` одной сети /30 в 10.77.0.0/16).
    pub local: Ipv4Addr,
    /// Адрес пира (вторая половина пары `.1`/`.2`).
    pub peer: Ipv4Addr,
    /// Локальный bind-сокет (численные IPv4:порт, порт 1024..65535).
    pub bind: SocketAddr,
    /// Фиксированный endpoint пира (иная пара, чем bind).
    pub endpoint: SocketAddr,
    /// Имя файла приватного ключа рядом с JSON (`[A-Za-z0-9_-]{1,48}.key`, без пути).
    pub private_key: String,
    /// Публичный ключ пира: 64 символа нижнего hex, ненулевой.
    pub peer_public: String,
    /// MTU туннеля (целое 1280..=1420).
    pub mtu: u16,
}

/// Строго разбирает и проверяет документ конфигурации из байтов файла.
///
/// Порядок проверок: размер → UTF-8 → синтаксис JSON → форма объекта →
/// дубликаты → неизвестные имена → полнота полей → тип и маска каждого поля.
/// При любой ошибке возвращается [`ConfigError`] без данных исходного документа.
pub fn parse_config(bytes: &[u8]) -> Result<Config, ConfigError> {
    if bytes.len() > MAX_DOC {
        return Err(ConfigError::TooLarge);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| ConfigError::InvalidUtf8)?;
    let mut p = Parser { s, i: 0, depth: 0 };
    let value = p.parse_value()?;
    // Хвост: не более одного завершающего LF или CRLF, больше ничего.
    match &s[p.i..] {
        "" | "\n" | "\r\n" => {}
        _ => return Err(ConfigError::Malformed),
    }
    let Value::Obj(entries) = value else {
        return Err(ConfigError::Malformed);
    };
    // Дубликаты и неизвестные имена — за один проход по ключам.
    let mut seen = [false; SCHEMA_LEN];
    for (key, _) in &entries {
        let idx = schema_index(key).ok_or(ConfigError::UnknownField)?;
        if seen[idx] {
            return Err(ConfigError::DuplicateField);
        }
        seen[idx] = true;
    }
    if !seen.iter().all(|&present| present) {
        return Err(ConfigError::MissingField);
    }
    // Извлечение и проверка каждого поля в порядке схемы.
    let mut slots: [Option<&Value>; SCHEMA_LEN] = [None; SCHEMA_LEN];
    for (key, value) in &entries {
        let idx = schema_index(key).ok_or(ConfigError::UnknownField)?;
        slots[idx] = Some(value);
    }
    let name = validate_name(as_str(slot(&slots, 0)?)?)?;
    let local = parse_addr(as_str(slot(&slots, 1)?)?)?;
    let peer = parse_addr(as_str(slot(&slots, 2)?)?)?;
    validate_pair(local, peer)?;
    let bind = parse_socket(as_str(slot(&slots, 3)?)?)?;
    let endpoint = parse_socket(as_str(slot(&slots, 4)?)?)?;
    if (bind.ip(), bind.port()) == (endpoint.ip(), endpoint.port()) {
        return Err(ConfigError::BadSocket);
    }
    validate_allowed_addr(bind.ip())?;
    validate_allowed_addr(endpoint.ip())?;
    let private_key = validate_key_name(as_str(slot(&slots, 5)?)?)?.to_owned();
    let peer_public = validate_public(as_str(slot(&slots, 6)?)?)?.to_owned();
    let mtu = validate_mtu(as_num(slot(&slots, 7)?)?)?;
    Ok(Config {
        name,
        local,
        peer,
        bind,
        endpoint,
        private_key,
        peer_public,
        mtu,
    })
}

/// Число полей схемы конфигурации.
const SCHEMA_LEN: usize = 8;

/// Индекс поля схемы по имени, если имя известно.
fn schema_index(key: &str) -> Option<usize> {
    match key {
        "name" => Some(0),
        "local" => Some(1),
        "peer" => Some(2),
        "bind" => Some(3),
        "endpoint" => Some(4),
        "private_key" => Some(5),
        "peer_public" => Some(6),
        "mtu" => Some(7),
        _ => None,
    }
}

/// Значение слота схемы; ошибка, если слот пуст (недостижимо после проверки полноты).
fn slot<'a, 'b>(
    slots: &'b [Option<&Value<'a>>; SCHEMA_LEN],
    idx: usize,
) -> Result<&'b Value<'a>, ConfigError> {
    slots[idx].ok_or(ConfigError::MissingField)
}

/// Строковое значение поля; неверный тип — [`ConfigError::WrongType`].
fn as_str<'a>(value: &'a Value<'_>) -> Result<&'a str, ConfigError> {
    match value {
        Value::Str(s) => Ok(s),
        _ => Err(ConfigError::WrongType),
    }
}

/// Численное значение поля; неверный тип — [`ConfigError::WrongType`].
fn as_num<'a>(value: &'a Value<'_>) -> Result<&'a str, ConfigError> {
    match value {
        Value::Num(s) => Ok(*s),
        _ => Err(ConfigError::WrongType),
    }
}

/// Проверяет имя интерфейса по маске `[a-z][a-z0-9]{0,11}`.
fn validate_name(s: &str) -> Result<String, ConfigError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > NAME_MAX {
        return Err(ConfigError::BadName);
    }
    if !b[0].is_ascii_lowercase() {
        return Err(ConfigError::BadName);
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(ConfigError::BadName);
    }
    Ok(s.to_owned())
}

/// Разбирает строковый адрес в [`Ipv4Addr`] (строго, без ведущих нулей).
fn parse_addr(s: &str) -> Result<Ipv4Addr, ConfigError> {
    s.parse::<Ipv4Addr>().map_err(|_| ConfigError::BadAddresses)
}

/// Проверяет пару `local`/`peer`: разные адреса `.1` и `.2` одной сети /30
/// внутри 10.77.0.0/16 (совпадают первые три октета, последние — 1 и 2).
fn validate_pair(local: Ipv4Addr, peer: Ipv4Addr) -> Result<(), ConfigError> {
    let (a, b) = (local.octets(), peer.octets());
    if a[0] != 10 || a[1] != 77 || b[0] != 10 || b[1] != 77 {
        return Err(ConfigError::BadAddresses);
    }
    if a[..3] != b[..3] {
        return Err(ConfigError::BadAddresses);
    }
    let ok = (a[3] == 1 && b[3] == 2) || (a[3] == 2 && b[3] == 1);
    if !ok {
        return Err(ConfigError::BadAddresses);
    }
    Ok(())
}

/// Разбирает `IPv4:порт` в [`SocketAddr`]: ровно одна колонка, численный IPv4
/// без ведущих нулей, порт — цифры в диапазоне 1024..65535.
fn parse_socket(s: &str) -> Result<SocketAddr, ConfigError> {
    let (ip_str, port_str) = s.split_once(':').ok_or(ConfigError::BadSocket)?;
    if port_str.contains(':') {
        return Err(ConfigError::BadSocket);
    }
    let ip: Ipv4Addr = ip_str.parse().map_err(|_| ConfigError::BadSocket)?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::BadSocket);
    }
    let port: u32 = port_str.parse().map_err(|_| ConfigError::BadSocket)?;
    if !(MIN_PORT..=MAX_PORT).contains(&port) {
        return Err(ConfigError::BadSocket);
    }
    Ok(SocketAddr::from((ip, port as u16)))
}

/// Проверяет адрес bind/endpoint: либо 127.0.0.1, либо частный RFC1918 вне
/// 10.77.0.0/16. Wildcard, multicast и публичные адреса отклоняются.
/// IPv6-адреса недопустимы (конфигурация v2 — только IPv4).
fn validate_allowed_addr(ip: IpAddr) -> Result<(), ConfigError> {
    let o = match ip {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => return Err(ConfigError::BadSocket),
    };
    if o == Ipv4Addr::LOCALHOST.octets() {
        return Ok(());
    }
    let rfc1918 =
        o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168);
    if rfc1918 && !(o[0] == 10 && o[1] == 77) {
        return Ok(());
    }
    Err(ConfigError::BadSocket)
}

/// Проверяет имя файла ключа: основа `[A-Za-z0-9_-]{1,48}` и суффикс `.key`,
/// без пути и без разделителей. Возвращает полное имя файла (с суффиксом),
/// чтобы этап 2 открывал файл напрямую по имени из конфигурации.
fn validate_key_name(s: &str) -> Result<&str, ConfigError> {
    let stem = s.strip_suffix(".key").ok_or(ConfigError::BadKeyFile)?;
    let b = stem.as_bytes();
    if b.is_empty() || b.len() > KEY_STEM_MAX {
        return Err(ConfigError::BadKeyFile);
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
    {
        return Err(ConfigError::BadKeyFile);
    }
    Ok(s)
}

/// Проверяет публичный ключ пира: ровно 64 символа нижнего hex, ненулевой.
fn validate_public(s: &str) -> Result<&str, ConfigError> {
    if s.len() != PUB_HEX_LEN {
        return Err(ConfigError::BadPeerPublic);
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ConfigError::BadPeerPublic);
    }
    if s.bytes().all(|b| b == b'0') {
        return Err(ConfigError::BadPeerPublic);
    }
    Ok(s)
}

/// Проверяет MTU: целое (без дробной и экспоненциальной части) в 1280..=1420.
fn validate_mtu(s: &str) -> Result<u16, ConfigError> {
    if s.contains('.') || s.contains('e') || s.contains('E') {
        return Err(ConfigError::WrongType);
    }
    let v: i64 = s.parse().map_err(|_| ConfigError::BadMtu)?;
    if !(MIN_MTU..=MAX_MTU).contains(&v) {
        return Err(ConfigError::BadMtu);
    }
    Ok(v as u16)
}

// ---------------------------------------------------------------------------
// Строгий разбор JSON (RFC 8259) для документа конфигурации.
// ---------------------------------------------------------------------------

/// Значение строгого JSON (приватно модулю).
enum Value<'a> {
    Null,
    /// Логическое значение: полнота грамматики RFC 8259; семантически не
    /// читается (схема конфигурации не содержит логических значений).
    #[expect(dead_code)]
    Bool(bool),
    /// Число как исходный срез (грамматика RFC 8259 уже проверена).
    Num(&'a str),
    /// Строка с декодированными escape-последовательностями.
    Str(String),
    /// Массив: полнота грамматики RFC 8259; элементы проверяются синтаксически,
    /// а содержимое семантически не читается (схема конфигурации — только объект).
    #[expect(dead_code)]
    Arr(Vec<Value<'a>>),
    Obj(Vec<(String, Value<'a>)>),
}

/// Рекурсивный нисходящий разбор по байтовому индексу валидного UTF-8.
struct Parser<'a> {
    s: &'a str,
    i: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }

    fn eat(&mut self, expected: u8) -> Result<(), ConfigError> {
        if self.peek() == Some(expected) {
            self.i += 1;
            Ok(())
        } else {
            Err(ConfigError::Malformed)
        }
    }

    /// Пропускает обычные пробелы JSON между токенами (пробел, табуляция, LF, CR).
    fn ws(&mut self) {
        while matches!(
            self.peek(),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.i += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Value<'a>, ConfigError> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Value::Str),
            Some(b't') => self.literal("true").map(|()| Value::Bool(true)),
            Some(b'f') => self.literal("false").map(|()| Value::Bool(false)),
            Some(b'n') => self.literal("null").map(|()| Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number().map(Value::Num),
            _ => Err(ConfigError::Malformed),
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), ConfigError> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(ConfigError::Malformed)
        }
    }

    /// Строгая грамматика числа RFC 8259: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
    fn parse_number(&mut self) -> Result<&'a str, ConfigError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(ConfigError::Malformed),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ConfigError::Malformed);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ConfigError::Malformed);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        Ok(&self.s[start..self.i])
    }

    fn parse_string(&mut self) -> Result<String, ConfigError> {
        self.eat(b'"')?;
        let mut out = String::new();
        let mut raw_start = self.i;
        loop {
            let Some(b) = self.peek() else {
                return Err(ConfigError::Malformed);
            };
            match b {
                b'"' => {
                    push_raw(&mut out, self.s, raw_start, self.i);
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    push_raw(&mut out, self.s, raw_start, self.i);
                    self.i += 1;
                    self.parse_escape(&mut out)?;
                    raw_start = self.i;
                }
                c if c < 0x20 => return Err(ConfigError::Malformed),
                _ => self.i += 1,
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), ConfigError> {
        let Some(e) = self.peek() else {
            return Err(ConfigError::Malformed);
        };
        self.i += 1;
        match e {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{08}'),
            b'f' => out.push('\u{0c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => self.parse_unicode_escape(out)?,
            _ => return Err(ConfigError::Malformed),
        }
        Ok(())
    }

    fn parse_unicode_escape(&mut self, out: &mut String) -> Result<(), ConfigError> {
        let v = self.hex4()?;
        if (0xD800..0xDC00).contains(&v) {
            // Старший суррогат: непосредственно за ним должен идти `\u` с младшим.
            if !self.s[self.i..].starts_with("\\u") {
                return Err(ConfigError::Malformed);
            }
            self.i += 2;
            let low = self.hex4()?;
            if !(0xDC00..0xE000).contains(&low) {
                return Err(ConfigError::Malformed);
            }
            let combined = 0x1_0000 + ((v - 0xD800) << 10) + (low - 0xDC00);
            out.push(char::from_u32(combined).ok_or(ConfigError::Malformed)?);
            Ok(())
        } else if (0xDC00..0xE000).contains(&v) {
            // Одиночный младший суррогат.
            Err(ConfigError::Malformed)
        } else {
            out.push(char::from_u32(v).ok_or(ConfigError::Malformed)?);
            Ok(())
        }
    }

    fn hex4(&mut self) -> Result<u32, ConfigError> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let Some(b) = self.peek() else {
                return Err(ConfigError::Malformed);
            };
            let digit = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a') + 10,
                b'A'..=b'F' => u32::from(b - b'A') + 10,
                _ => return Err(ConfigError::Malformed),
            };
            v = v * 16 + digit;
            self.i += 1;
        }
        Ok(v)
    }

    fn parse_object(&mut self) -> Result<Value<'a>, ConfigError> {
        self.enter()?;
        self.eat(b'{')?;
        let mut entries: Vec<(String, Value<'a>)> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Obj(entries));
        }
        loop {
            self.ws();
            let key = self.parse_string()?;
            self.ws();
            self.eat(b':')?;
            self.ws();
            let value = self.parse_value()?;
            entries.push((key, value));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Obj(entries));
                }
                _ => return Err(ConfigError::Malformed),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Value<'a>, ConfigError> {
        self.enter()?;
        self.eat(b'[')?;
        let mut items: Vec<Value<'a>> = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Arr(items));
        }
        loop {
            self.ws();
            items.push(self.parse_value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Arr(items));
                }
                _ => return Err(ConfigError::Malformed),
            }
        }
    }

    fn enter(&mut self) -> Result<(), ConfigError> {
        if self.depth >= MAX_DEPTH {
            return Err(ConfigError::Malformed);
        }
        self.depth += 1;
        Ok(())
    }
}

/// Добавляет в `out` сырой UTF-8-участок строки `s[raw_start..end]`.
fn push_raw(out: &mut String, s: &str, raw_start: usize, end: usize) {
    if raw_start < end {
        // Документ уже проверен как UTF-8, участок корректен.
        out.push_str(&s[raw_start..end]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Базовая пара полей схемы (имя, сырое JSON-значение).
    fn base() -> Vec<(&'static str, String)> {
        vec![
            ("name", "\"rvpn0\"".into()),
            ("local", "\"10.77.0.1\"".into()),
            ("peer", "\"10.77.0.2\"".into()),
            ("bind", "\"127.0.0.1:41401\"".into()),
            ("endpoint", "\"127.0.0.1:41402\"".into()),
            ("private_key", "\"a.key\"".into()),
            ("peer_public", format!("\"{PUB}\"")),
            ("mtu", "1280".into()),
        ]
    }

    /// Собирает JSON-документ из пар (имя, сырое значение) в заданном порядке.
    fn doc(pairs: &[(&str, String)]) -> Vec<u8> {
        let body: Vec<String> = pairs.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        format!("{{{}}}", body.join(",")).into_bytes()
    }

    /// Документ с заменой одного поля (сырое значение).
    fn with(field: &str, value: &str) -> Vec<u8> {
        let mut pairs = base();
        for (k, v) in pairs.iter_mut() {
            if *k == field {
                *v = value.to_owned();
            }
        }
        doc(&pairs)
    }

    /// Документ без одного поля.
    fn without(field: &str) -> Vec<u8> {
        let pairs: Vec<(&str, String)> = base().into_iter().filter(|(k, _)| *k != field).collect();
        doc(&pairs)
    }

    fn parse(bytes: &[u8]) -> Result<Config, ConfigError> {
        parse_config(bytes)
    }

    #[test]
    fn valid_document_parses() {
        let cfg = parse(&doc(&base())).expect("базовый документ должен разбираться");
        assert_eq!(cfg.name, "rvpn0");
        assert_eq!(cfg.local.to_string(), "10.77.0.1");
        assert_eq!(cfg.peer.to_string(), "10.77.0.2");
        assert_eq!(cfg.bind.to_string(), "127.0.0.1:41401");
        assert_eq!(cfg.endpoint.to_string(), "127.0.0.1:41402");
        assert_eq!(cfg.private_key, "a.key");
        assert_eq!(cfg.peer_public, PUB);
        assert_eq!(cfg.mtu, 1280);
    }

    #[test]
    fn trailing_lf_and_crlf_allowed() {
        // Один завершающий LF или CRLF допустим.
        let mut d = doc(&base());
        d.push(b'\n');
        assert!(parse(&d).is_ok());
        let mut d = doc(&base());
        d.extend_from_slice(b"\r\n");
        assert!(parse(&d).is_ok());
        // Больше одного завершающего переноса — мусор.
        let mut d = doc(&base());
        d.extend_from_slice(b"\n\n");
        assert_eq!(parse(&d), Err(ConfigError::Malformed));
        let mut d = doc(&base());
        d.extend_from_slice(b" x");
        assert_eq!(parse(&d), Err(ConfigError::Malformed));
    }

    #[test]
    fn duplicate_field_rejected() {
        // Повтор имени и повтор MTU.
        let mut pairs = base();
        pairs.push(("name", "\"rvpn1\"".into()));
        assert_eq!(parse(&doc(&pairs)), Err(ConfigError::DuplicateField));
        let mut pairs = base();
        pairs.push(("mtu", "1300".into()));
        assert_eq!(parse(&doc(&pairs)), Err(ConfigError::DuplicateField));
    }

    #[test]
    fn unknown_field_rejected() {
        let mut pairs = base();
        pairs.push(("gateway", "\"10.0.0.1\"".into()));
        assert_eq!(parse(&doc(&pairs)), Err(ConfigError::UnknownField));
    }

    #[test]
    fn missing_field_rejected() {
        // Отсутствует каждое из восьми полей — MissingField.
        for (field, _) in base() {
            assert_eq!(
                parse(&without(field)),
                Err(ConfigError::MissingField),
                "поле {field}"
            );
        }
    }

    #[test]
    fn wrong_type_rejected() {
        // Числовой тип для строковых полей и строковый для MTU.
        assert_eq!(parse(&with("name", "5")), Err(ConfigError::WrongType));
        assert_eq!(parse(&with("mtu", "\"1280\"")), Err(ConfigError::WrongType));
        assert_eq!(parse(&with("mtu", "null")), Err(ConfigError::WrongType));
        assert_eq!(parse(&with("local", "[10]")), Err(ConfigError::WrongType));
    }

    #[test]
    fn name_mask_enforced() {
        // Валидные границы: 1 символ и 12 символов.
        assert!(parse(&with("name", "\"a\"")).is_ok());
        assert!(parse(&with("name", "\"rvpn01234567\"")).is_ok()); // 12 символов
                                                                   // Невалидные: регистр, ведущая цифра, дефис, длина 13, пустое.
        assert_eq!(parse(&with("name", "\"Rvpn0\"")), Err(ConfigError::BadName));
        assert_eq!(parse(&with("name", "\"0rvpn\"")), Err(ConfigError::BadName));
        assert_eq!(parse(&with("name", "\"rv-pn\"")), Err(ConfigError::BadName));
        assert_eq!(
            parse(&with("name", "\"rvpn012345678\"")),
            Err(ConfigError::BadName)
        ); // 13
        assert_eq!(parse(&with("name", "\"\"")), Err(ConfigError::BadName));
    }

    #[test]
    fn address_pair_rules() {
        // Обратный порядок (.2/.1) допустим.
        let mut pairs = base();
        pairs[1].1 = "\"10.77.0.2\"".into();
        pairs[2].1 = "\"10.77.0.1\"".into();
        assert!(parse(&doc(&pairs)).is_ok());
        // Разные /24, вне 10.77/16, одинаковые, не-.1/.2 — отклоняются.
        assert_eq!(
            parse(&with("peer", "\"10.77.1.2\"")),
            Err(ConfigError::BadAddresses)
        );
        assert_eq!(
            parse(&with("local", "\"192.168.0.1\"")),
            Err(ConfigError::BadAddresses)
        );
        assert_eq!(
            parse(&with("peer", "\"10.77.0.1\"")),
            Err(ConfigError::BadAddresses)
        );
        assert_eq!(
            parse(&with("peer", "\"10.77.0.3\"")),
            Err(ConfigError::BadAddresses)
        );
        assert_eq!(
            parse(&with("local", "\"10.77.0.5\"")),
            Err(ConfigError::BadAddresses)
        );
        // Нечисловой адрес.
        assert_eq!(
            parse(&with("local", "\"localhost\"")),
            Err(ConfigError::BadAddresses)
        );
    }

    #[test]
    fn socket_rules() {
        // Address syntax here. The CLI also checks that both sockets are in the same mode.
        assert!(parse(&with("bind", "\"192.168.1.1:41401\"")).is_ok());
        assert!(parse(&with("bind", "\"172.16.0.1:41401\"")).is_ok());
        assert!(parse(&with("bind", "\"10.0.0.1:41401\"")).is_ok());
        assert_eq!(
            parse(&with("bind", "\"10.77.0.1:41401\"")),
            Err(ConfigError::BadSocket)
        );
        assert_eq!(
            parse(&with("bind", "\"0.0.0.0:41401\"")),
            Err(ConfigError::BadSocket)
        );
        assert_eq!(
            parse(&with("bind", "\"224.0.0.1:41401\"")),
            Err(ConfigError::BadSocket)
        );
        // Порт вне диапазона.
        assert_eq!(
            parse(&with("bind", "\"127.0.0.1:1023\"")),
            Err(ConfigError::BadSocket)
        );
        assert_eq!(
            parse(&with("bind", "\"127.0.0.1:65536\"")),
            Err(ConfigError::BadSocket)
        );
        assert_eq!(
            parse(&with("bind", "\"127.0.0.1:0\"")),
            Err(ConfigError::BadSocket)
        );
        // Одинаковые пары bind и endpoint.
        assert_eq!(
            parse(&with("endpoint", "\"127.0.0.1:41401\"")),
            Err(ConfigError::BadSocket)
        );
        // Нечисловой IPv4 и DNS.
        assert_eq!(
            parse(&with("bind", "\"localhost:41401\"")),
            Err(ConfigError::BadSocket)
        );
        assert_eq!(
            parse(&with("bind", "\"127.0.0.1\"")),
            Err(ConfigError::BadSocket)
        );
        // Границы порта допустимы.
        assert!(parse(&with("bind", "\"127.0.0.1:1024\"")).is_ok());
        assert!(parse(&with("bind", "\"127.0.0.1:65535\"")).is_ok());
    }

    #[test]
    fn mtu_rules() {
        // Границы 1280 и 1420 допустимы.
        assert_eq!(parse(&with("mtu", "1280")).unwrap().mtu, 1280);
        assert_eq!(parse(&with("mtu", "1420")).unwrap().mtu, 1420);
        // Вне диапазона.
        assert_eq!(parse(&with("mtu", "1279")), Err(ConfigError::BadMtu));
        assert_eq!(parse(&with("mtu", "1421")), Err(ConfigError::BadMtu));
        assert_eq!(parse(&with("mtu", "0")), Err(ConfigError::BadMtu));
        // Не целое (дробное/экспонента) — WrongType.
        assert_eq!(parse(&with("mtu", "1280.5")), Err(ConfigError::WrongType));
        assert_eq!(parse(&with("mtu", "1e3")), Err(ConfigError::WrongType));
    }

    #[test]
    fn key_file_name_rules() {
        // Валидные имена.
        assert!(parse(&with("private_key", "\"a.key\"")).is_ok());
        assert!(parse(&with("private_key", "\"my_key-1.key\"")).is_ok());
        // Путь, без суффикса, пустая основа, верхний регистр в маске допустим,
        // но точка/слэш в основе — нет.
        assert_eq!(
            parse(&with("private_key", "\"dir/a.key\"")),
            Err(ConfigError::BadKeyFile)
        );
        assert_eq!(
            parse(&with("private_key", "\"a\"")),
            Err(ConfigError::BadKeyFile)
        );
        assert_eq!(
            parse(&with("private_key", "\".key\"")),
            Err(ConfigError::BadKeyFile)
        );
        assert_eq!(
            parse(&with("private_key", "\"a..key\"")),
            Err(ConfigError::BadKeyFile)
        );
        // Основа длиннее 48.
        let long = format!("\"{}key\"", "a".repeat(49));
        assert_eq!(
            parse(&with("private_key", &long)),
            Err(ConfigError::BadKeyFile)
        );
    }

    #[test]
    fn peer_public_rules() {
        // Верхний регистр, короткая строка, нулевой ключ — отклоняются.
        assert_eq!(
            parse(&with("peer_public", &format!("\"{}\"", PUB.to_uppercase()))),
            Err(ConfigError::BadPeerPublic)
        );
        assert_eq!(
            parse(&with("peer_public", "\"0123\"")),
            Err(ConfigError::BadPeerPublic)
        );
        assert_eq!(
            parse(&with("peer_public", &format!("\"{}\"", "0".repeat(64)))),
            Err(ConfigError::BadPeerPublic)
        );
        // Валидный нижний hex (не нулевой).
        assert!(parse(&with("peer_public", &format!("\"{PUB}\""))).is_ok());
    }

    #[test]
    fn size_and_utf8_limits() {
        // Ровно MAX_DOC байт допустим (добиваем пробелами внутри объекта).
        let base_doc = doc(&base());
        let pad = MAX_DOC - base_doc.len();
        assert!(pad > 0);
        let mut padded = String::from("{");
        padded.push_str(std::str::from_utf8(&base_doc[1..base_doc.len() - 1]).unwrap());
        // Вставляем пробелы перед закрывающей скобкой.
        padded.push_str(&" ".repeat(pad));
        padded.push('}');
        assert!(
            parse(padded.as_bytes()).is_ok(),
            "документ ровно MAX_DOC должен разбираться"
        );
        // На один байт больше — TooLarge.
        let mut too_big = padded.as_bytes().to_vec();
        too_big.push(b' ');
        assert_eq!(parse(&too_big), Err(ConfigError::TooLarge));
        // Не-UTF-8 байт внутри строки.
        let mut bad = doc(&base());
        bad[1] = 0xFF;
        assert_eq!(parse(&bad), Err(ConfigError::InvalidUtf8));
    }

    #[test]
    fn malformed_syntax_rejected() {
        // Пустой документ, не-объект, обрыв, ведущие пробелы.
        assert_eq!(parse(b""), Err(ConfigError::Malformed));
        assert_eq!(parse(b"[1,2]"), Err(ConfigError::Malformed));
        assert_eq!(parse(b"123"), Err(ConfigError::Malformed));
        assert_eq!(parse(b"\"str\""), Err(ConfigError::Malformed));
        assert_eq!(parse(b" {\"name\":\"rvpn0\"}"), Err(ConfigError::Malformed));
        assert_eq!(parse(b"{\"name\":}"), Err(ConfigError::Malformed));
        assert_eq!(parse(b"{\"name\":\"x\",}"), Err(ConfigError::Malformed));
        // Leading zeros in number.
        assert_eq!(parse(b"{\"mtu\":01280}"), Err(ConfigError::Malformed));
    }

    #[test]
    fn json_dumps_style_whitespace_parses() {
        // Конфигурация в стиле Python json.dumps: пробелы после ':' и ','.
        let d = format!(
            "{{\"name\": \"rvpn0\", \"local\": \"10.77.0.1\", \"peer\": \"10.77.0.2\", \
             \"bind\": \"127.0.0.1:41401\", \"endpoint\": \"127.0.0.1:41402\", \
             \"private_key\": \"node.key\", \"peer_public\": \"{PUB}\", \"mtu\": 1280}}"
        );
        let cfg = parse(d.as_bytes()).expect("json.dumps-стиль должен разбираться");
        assert_eq!(cfg.mtu, 1280);
        assert_eq!(cfg.private_key, "node.key");
        assert_eq!(cfg.local.to_string(), "10.77.0.1");
    }

    #[test]
    fn unicode_escapes_decode_and_surrogates_rejected() {
        // Валидный escape декодируется: \u0041 → 'A' в имени файла ключа.
        assert!(parse(&with("private_key", "\"a\\u0041.key\"")).is_ok());
        // Одиночный суррогат отклоняется как синтаксический мусор.
        assert_eq!(
            parse(&with("name", "\"\\ud800\"")),
            Err(ConfigError::Malformed)
        );
        // Пара суррогатов декодируется в символ вне маски имени → BadName,
        // но не Malformed: строка разобранана корректно.
        assert_eq!(
            parse(&with("name", "\"\\ud83d\\ude00\"")),
            Err(ConfigError::BadName)
        );
        // Невалидный escape (\\q) — синтаксический мусор.
        assert_eq!(
            parse(&with("name", "\"a\\qb\"")),
            Err(ConfigError::Malformed)
        );
    }

    #[test]
    fn max_doc_boundary_includes_trailing_newline() {
        // Ровно MAX_DOC байт с завершающим LF допустим (перенос входит в лимит).
        let body = doc(&base());
        let pad = MAX_DOC - body.len() - 1; // -1 под завершающий LF
        assert!(pad > 0);
        let mut padded = String::from("{");
        padded.push_str(std::str::from_utf8(&body[1..body.len() - 1]).unwrap());
        padded.push_str(&" ".repeat(pad));
        padded.push_str("}\n");
        assert_eq!(padded.len(), MAX_DOC);
        assert!(
            parse(padded.as_bytes()).is_ok(),
            "MAX_DOC с LF должен разбираться"
        );
        // Тот же документ с двумя завершающими переносами — мусор.
        let mut doubled = padded.clone();
        doubled.push('\n');
        assert_eq!(parse(doubled.as_bytes()), Err(ConfigError::TooLarge));
    }

    #[test]
    fn error_does_not_leak_secrets() {
        // ConfigError не несёт данных: Display и Debug не содержат значений полей.
        let bad = with("peer_public", "\"0000\"");
        let e = parse(&bad).unwrap_err();
        for s in [format!("{e}"), format!("{e:?}")] {
            assert!(!s.contains("0000"), "ошибка не раскрывает значение: {s}");
        }
        // Невалидный синтаксис: сообщение не содержит сам документ.
        let e2 = parse(b"{broken").unwrap_err();
        assert!(!format!("{e2}").contains("broken"));
        // Значения других полей не протекают в Debug ошибки одного поля.
        let e3 = parse(&with("name", "\"X\"")).unwrap_err();
        assert!(!format!("{e3:?}").contains("rvpn0"));
    }
}
