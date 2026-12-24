//! Разбор сертификатов и проверка подписей. Подписи проверяются на
//! `num-bigint`: сюда попадают RSA-512, MD5, P-521 и DSA, которых нет в ring.

use num_bigint::BigUint;
use sha2::Digest;

use crate::data;
use crate::tls::crypto;

/// Значение DER.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    /// Тег одним байтом.
    pub tag: u8,
    /// Содержимое.
    pub body: &'a [u8],
    /// Значение вместе с тегом и длиной.
    pub raw: &'a [u8],
}

/// Последовательное чтение значений DER.
#[derive(Clone, Copy, Debug)]
pub struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// Чтение с начала среза.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Тег следующего значения.
    #[must_use]
    pub fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// Следующее значение с этим тегом.
    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        (self.peek()? == tag)
            .then(|| self.next())
            .flatten()
            .map(|v| v.body)
    }

    /// Следующее значение, если тег совпал; иначе позиция не меняется.
    pub fn optional(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.expect(tag)
    }
}

impl<'a> Iterator for Der<'a> {
    type Item = Tlv<'a>;

    fn next(&mut self) -> Option<Tlv<'a>> {
        let (&[tag, first], rest) = self.0.split_first_chunk::<2>()?;
        let (len, head) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let len = rest
                .get(..count)?
                .iter()
                .fold(0, |acc, b| acc << 8 | usize::from(*b));
            (len, 2 + count)
        };
        let raw = self.0.get(..head + len)?;
        self.0 = self.0.get(head + len..)?;
        Some(Tlv {
            tag,
            body: raw.get(head..)?,
            raw,
        })
    }
}

/// OID в записи через точки.
#[must_use]
pub fn dotted(body: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut acc = 0u64;
    for byte in body {
        acc = acc << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (acc / 40).min(2);
                arcs.extend([first, acc - first * 40]);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Строка ASN.1 в UTF-8.
#[must_use]
pub fn text(tag: u8, body: &[u8]) -> String {
    match tag {
        20 => body.iter().copied().map(char::from).collect(),
        28 => body
            .chunks(4)
            .map(|c| c.iter().fold(0, |acc, b| acc << 8 | u32::from(*b)))
            .map(|c| char::from_u32(c).unwrap_or('\u{fffd}'))
            .collect(),
        30 => {
            let units: Vec<u16> = body
                .chunks(2)
                .map(|c| c.iter().fold(0, |acc, b| acc << 8 | u16::from(*b)))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(body).into_owned(),
    }
}

/// Число секунд с начала эпохи по дате григорианского календаря.
pub(crate) fn epoch(year: i64, month: i64, day: i64, seconds: i64) -> i64 {
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + day - 1;
    (era * 146_097 + doe - 719_468) * 86_400 + seconds
}

/// Дата и время UTC по секундам: год, месяц, день, часы, минуты, секунды.
#[must_use]
pub fn civil(at: i64) -> [i64; 6] {
    let days = at.div_euclid(86_400) + 719_468;
    let rest = at.rem_euclid(86_400);
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    [
        yoe + era * 400 + i64::from(month <= 2),
        month,
        doy - (153 * mp + 2) / 5 + 1,
        rest / 3600,
        rest / 60 % 60,
        rest % 60,
    ]
}

/// Время UTC в виде `2026-12-24 20:05`.
#[must_use]
pub fn stamp(at: i64) -> String {
    let [y, m, d, h, min, _] = civil(at);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}")
}

/// UTCTime или GeneralizedTime в секундах.
#[must_use]
pub fn time(value: Tlv<'_>) -> Option<i64> {
    let digits: Vec<i64> = value
        .body
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .map(|b| i64::from(b - b'0'))
        .collect();
    let number = |from: usize, len: usize| {
        digits
            .get(from..from + len)
            .map(|part| part.iter().fold(0, |acc, d| acc * 10 + d))
    };
    let (year, at) = if value.tag == 23 {
        let short = number(0, 2)?;
        (if short < 50 { 2000 } else { 1900 } + short, 2)
    } else {
        (number(0, 4)?, 4)
    };
    let seconds = number(at + 4, 2)? * 3600
        + number(at + 6, 2).unwrap_or(0) * 60
        + number(at + 8, 2).unwrap_or(0);
    Some(epoch(year, number(at, 2)?, number(at + 2, 2)?, seconds))
}

/// Имя X.500.
#[derive(Clone, Debug, Default)]
pub struct Name {
    /// DER целиком.
    pub der: Vec<u8>,
    /// Атрибуты по порядку: OID, значение и признак того же RDN, что и у
    /// предыдущего атрибута.
    pub parts: Vec<(String, String, bool)>,
}

const ATTRIBUTES: [(&str, &str); 27] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.4", "SN"),
    ("2.5.4.5", "serialNumber"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.9", "street"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.12", "title"),
    ("2.5.4.13", "description"),
    ("2.5.4.15", "businessCategory"),
    ("2.5.4.17", "postalCode"),
    ("2.5.4.20", "telephoneNumber"),
    ("2.5.4.41", "name"),
    ("2.5.4.42", "GN"),
    ("2.5.4.43", "initials"),
    ("2.5.4.44", "generationQualifier"),
    ("2.5.4.45", "x500UniqueIdentifier"),
    ("2.5.4.46", "dnQualifier"),
    ("2.5.4.65", "pseudonym"),
    ("2.5.4.97", "organizationIdentifier"),
    ("0.9.2342.19200300.100.1.1", "UID"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("1.2.840.113549.1.9.1", "emailAddress"),
    ("1.3.6.1.4.1.311.60.2.1.2", "jurisdictionST"),
    ("1.3.6.1.4.1.311.60.2.1.3", "jurisdictionC"),
];

/// Краткое имя атрибута, как у OpenSSL, или сам OID.
fn attribute(oid: &str) -> &str {
    ATTRIBUTES
        .iter()
        .find(|(known, _)| *known == oid)
        .map_or(oid, |(_, name)| name)
}

impl Name {
    /// Разбирает SEQUENCE с именем.
    #[must_use]
    pub fn parse(der: &[u8]) -> Self {
        let mut parts = Vec::new();
        let body = Der::new(der).expect(0x30).unwrap_or_default();
        for set in Der::new(body) {
            for (index, pair) in Der::new(set.body).enumerate() {
                let mut pair = Der::new(pair.body);
                let (Some(oid), Some(value)) = (pair.expect(6), pair.next()) else {
                    continue;
                };
                parts.push((dotted(oid), text(value.tag, value.body), index > 0));
            }
        }
        Self {
            der: der.to_vec(),
            parts,
        }
    }

    /// Значения атрибута по краткому имени. Управляющие символы
    /// экранируются, как в `-nameopt multiline`.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = String> + 'a {
        self.parts
            .iter()
            .filter(move |(oid, ..)| attribute(oid) == name)
            .map(|(_, value, _)| printable(value))
    }

    /// Строка `awk -F= '/CN=/ { print $2 }'` для многострочной записи имени:
    /// значения через пробел, каждое обрезано по знаку равенства.
    #[must_use]
    pub fn awk(&self, name: &str) -> Vec<String> {
        let mark = format!("{name}=");
        self.parts
            .iter()
            .map(|(oid, value, _)| format!("{}={}", attribute(oid), printable(value)))
            .filter(|line| line.contains(&mark))
            .filter_map(|line| line.split('=').nth(1).map(str::to_owned))
            .collect()
    }

    /// Строка `awk -F= '/CN/ { print $NF }'` по первым `limit` атрибутам
    /// многострочной записи имени.
    #[must_use]
    pub fn last_cn(&self, limit: usize) -> String {
        let lines: Vec<String> = self
            .parts
            .iter()
            .take(limit)
            .map(|(oid, value, _)| format!("{}={}", attribute(oid), printable(value)))
            .filter(|line| line.contains("CN"))
            .filter_map(|line| line.rsplit('=').next().map(str::to_owned))
            .collect();
        lines.join("\n")
    }

    /// Запись `X509_NAME_oneline`: `/C=XX/O=Lab/CN=Lab Root CA`.
    #[must_use]
    pub fn oneline(&self) -> String {
        self.parts
            .iter()
            .map(|(oid, value, _)| format!("/{}={}", attribute(oid), printable(value)))
            .collect()
    }

    /// Запись RFC 2253: `CN=Lab Root CA,O=Lab,C=XX`.
    #[must_use]
    pub fn rfc2253(&self) -> String {
        let mut rdns: Vec<Vec<String>> = Vec::new();
        for (oid, value, same) in &self.parts {
            let mut escaped = String::new();
            for (index, c) in value.chars().enumerate() {
                let edge = index == 0 && matches!(c, ' ' | '#');
                let last = index + 1 == value.chars().count() && c == ' ';
                if edge || last || ",+\"\\<>;".contains(c) {
                    escaped.push('\\');
                }
                escaped.push(c);
            }
            let item = format!("{}={}", attribute(oid), printable(&escaped));
            match rdns.last_mut() {
                Some(rdn) if *same => rdn.insert(0, item),
                _ => rdns.push(vec![item]),
            }
        }
        rdns.iter()
            .rev()
            .map(|rdn| rdn.join("+"))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Каноническая запись: без учёта регистра, вида строки и лишних
    /// пробелов.
    #[must_use]
    pub fn key(&self) -> String {
        let mut out = String::new();
        for (oid, value, same) in &self.parts {
            let value = value.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
            out.push(if *same { '+' } else { '\n' });
            out.push_str(oid);
            out.push('=');
            out.push_str(&value.to_ascii_lowercase());
        }
        out
    }

    /// Одинаковы ли имена (`X509_NAME_cmp`).
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        self.der == other.der || self.key() == other.key()
    }
}

fn printable(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_ascii_control() {
            out.push_str(&format!("\\{:02X}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Открытый ключ.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Key {
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
    /// OID кривой и точка.
    Ec {
        curve: String,
        point: Vec<u8>,
    },
    Dsa {
        p: Vec<u8>,
        q: Vec<u8>,
        g: Vec<u8>,
        y: Vec<u8>,
    },
    Dh {
        p: Vec<u8>,
        y: Vec<u8>,
    },
    /// Прочие: содержимое BIT STRING.
    Other(Vec<u8>),
}

/// Кривая: OID, имя OpenSSL, имя NIST, длина порядка в битах, код группы TLS.
const CURVES: [(&str, &str, &str, u32, u16); 28] = [
    ("1.3.132.0.1", "sect163k1", "K-163", 163, 1),
    ("1.3.132.0.2", "sect163r1", "", 162, 2),
    ("1.3.132.0.15", "sect163r2", "B-163", 163, 3),
    ("1.3.132.0.24", "sect193r1", "", 193, 4),
    ("1.3.132.0.25", "sect193r2", "", 193, 5),
    ("1.3.132.0.26", "sect233k1", "K-233", 232, 6),
    ("1.3.132.0.27", "sect233r1", "B-233", 233, 7),
    ("1.3.132.0.3", "sect239k1", "", 238, 8),
    ("1.3.132.0.16", "sect283k1", "K-283", 281, 9),
    ("1.3.132.0.17", "sect283r1", "B-283", 282, 10),
    ("1.3.132.0.36", "sect409k1", "K-409", 407, 11),
    ("1.3.132.0.37", "sect409r1", "B-409", 409, 12),
    ("1.3.132.0.38", "sect571k1", "K-571", 570, 13),
    ("1.3.132.0.39", "sect571r1", "B-571", 570, 14),
    ("1.3.132.0.9", "secp160k1", "", 161, 15),
    ("1.3.132.0.8", "secp160r1", "", 161, 16),
    ("1.3.132.0.30", "secp160r2", "", 161, 17),
    ("1.3.132.0.31", "secp192k1", "", 192, 18),
    ("1.2.840.10045.3.1.1", "prime192v1", "P-192", 192, 19),
    ("1.3.132.0.32", "secp224k1", "", 225, 20),
    ("1.3.132.0.33", "secp224r1", "P-224", 224, 21),
    ("1.3.132.0.10", "secp256k1", "", 256, 22),
    ("1.2.840.10045.3.1.7", "prime256v1", "P-256", 256, 23),
    ("1.3.132.0.34", "secp384r1", "P-384", 384, 24),
    ("1.3.132.0.35", "secp521r1", "P-521", 521, 25),
    ("1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1", "", 256, 26),
    ("1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1", "", 384, 27),
    ("1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1", "", 512, 28),
];

fn trim(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().copied().skip_while(|b| *b == 0).collect()
}

fn bits(number: &[u8]) -> u32 {
    u32::try_from(BigUint::from_bytes_be(number).bits()).unwrap_or(0)
}

/// Содержимое BIT STRING без счётчика лишних битов.
fn bit_string(body: &[u8]) -> &[u8] {
    body.get(1..).unwrap_or_default()
}

/// OID и сырые параметры из AlgorithmIdentifier.
fn algorithm(body: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut input = Der::new(body);
    let oid = dotted(input.expect(6)?);
    Some((oid, input.next().map_or_else(Vec::new, |v| v.raw.to_vec())))
}

impl Key {
    fn parse(spki: &[u8]) -> Option<(String, Self)> {
        let mut input = Der::new(Der::new(spki).expect(0x30)?);
        let (oid, params) = algorithm(input.expect(0x30)?)?;
        let body = bit_string(input.expect(3)?);
        let number = |body: &[u8]| Der::new(body).expect(2).map(trim);
        let key = match oid.as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                let mut pair = Der::new(Der::new(body).expect(0x30)?);
                Self::Rsa {
                    modulus: trim(pair.expect(2)?),
                    exponent: trim(pair.expect(2)?),
                }
            }
            "1.2.840.10045.2.1" => Self::Ec {
                curve: Der::new(&params).expect(6).map_or_else(String::new, dotted),
                point: body.to_vec(),
            },
            "1.2.840.10040.4.1" => {
                let mut group = Der::new(Der::new(&params).expect(0x30).unwrap_or_default());
                let mut part = || group.expect(2).map(trim).unwrap_or_default();
                Self::Dsa {
                    p: part(),
                    q: part(),
                    g: part(),
                    y: number(body)?,
                }
            }
            "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => Self::Dh {
                p: Der::new(Der::new(&params).expect(0x30)?)
                    .expect(2)
                    .map(trim)?,
                y: number(body)?,
            },
            _ => Self::Other(body.to_vec()),
        };
        Some((oid, key))
    }

    /// Длина ключа в битах, как её считает `get_pub_key_size`: у DSA и DH это
    /// длина открытого ключа, округлённая до байта.
    #[must_use]
    pub fn size(&self) -> Option<u32> {
        match self {
            Self::Rsa { modulus, .. } => Some(bits(modulus)),
            Self::Ec { curve, point } => CURVES
                .iter()
                .find(|(oid, ..)| oid == curve)
                .map(|(_, _, _, bits, _)| *bits)
                .or_else(|| u32::try_from(point.len().saturating_sub(1) * 4).ok()),
            Self::Dsa { y, .. } | Self::Dh { y, .. } => u32::try_from(int_len(y) * 8).ok(),
            Self::Other(body) => {
                let len = Der::new(body).next().map_or(body.len(), |v| v.body.len());
                u32::try_from(len * 8).ok().filter(|len| *len > 0)
            }
        }
    }

    /// Имя кривой: по NIST, а если его нет, то по OpenSSL.
    #[must_use]
    pub fn curve(&self) -> &'static str {
        let Self::Ec { curve, .. } = self else {
            return "";
        };
        CURVES
            .iter()
            .find(|(oid, ..)| oid == curve)
            .map_or(
                "",
                |(_, name, nist, ..)| {
                    if nist.is_empty() { name } else { nist }
                },
            )
    }

    /// Проверяет подпись. `None` означает неизвестный алгоритм.
    #[must_use]
    pub fn verify(&self, method: &Method, message: &[u8], signature: &[u8]) -> Option<bool> {
        match self {
            Self::Rsa { modulus, exponent } => {
                let (n, e) = (
                    BigUint::from_bytes_be(modulus),
                    BigUint::from_bytes_be(exponent),
                );
                if n == BigUint::ZERO {
                    return None;
                }
                let block = BigUint::from_bytes_be(signature).modpow(&e, &n);
                let block = [
                    vec![
                        0;
                        modulus
                            .len()
                            .saturating_sub(block.to_bytes_be().len().max(1))
                    ],
                    block.to_bytes_be(),
                ]
                .concat();
                if method.oid == PSS {
                    return method.pss(&block, message, bits(modulus));
                }
                let prefix = method.digest_info()?;
                let digest = method.hash?.digest(message);
                let tail = [&[0][..], prefix, &digest].concat();
                let head = block.len().checked_sub(tail.len())?;
                let (pad, rest) = block.split_at_checked(head)?;
                Some(
                    rest == tail
                        && pad.first() == Some(&0)
                        && pad.get(1) == Some(&1)
                        && pad.iter().skip(2).all(|b| *b == 0xff),
                )
            }
            Self::Ec { curve, point } => {
                let digest = method.hash?.digest(message);
                let (r, s) = pair(signature)?;
                let group = CURVES.iter().find(|(oid, ..)| oid == curve)?.4;
                crypto::ecdsa(group, point, &digest, &r, &s)
            }
            Self::Dsa { p, q, g, y } => {
                let digest = method.hash?.digest(message);
                let (r, s) = pair(signature)?;
                let [p, q, g, y] = [p, q, g, y].map(|v| BigUint::from_bytes_be(v));
                let (r, s) = (BigUint::from_bytes_be(&r), BigUint::from_bytes_be(&s));
                if r == BigUint::ZERO || r >= q || p == BigUint::ZERO {
                    return Some(false);
                }
                let len = q.to_bytes_be().len().min(digest.len());
                let z = BigUint::from_bytes_be(digest.get(..len)?);
                let w = s.modinv(&q)?;
                let left = g.modpow(&(z * &w % &q), &p);
                let right = y.modpow(&(&r * w % &q), &p);
                Some(left * right % p % q == r)
            }
            Self::Other(key) if method.oid == "1.3.101.112" => {
                let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key);
                Some(key.verify(message, signature).is_ok())
            }
            _ => None,
        }
    }
}

/// Длина INTEGER в DER вместе с нулём перед старшим битом.
fn int_len(number: &[u8]) -> usize {
    number.len() + usize::from(number.first().is_some_and(|b| *b >= 0x80))
}

/// Пара чисел из подписи ECDSA или DSA.
fn pair(signature: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut input = Der::new(Der::new(signature).expect(0x30)?);
    Some((trim(input.expect(2)?), trim(input.expect(2)?)))
}

/// Хеш подписи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Hash {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => crypto::md5(bytes),
            Self::Sha1 => crypto::sha1(bytes),
            Self::Sha224 => sha2::Sha224::digest(bytes).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(bytes).to_vec(),
        }
    }

    fn from_oid(oid: &str) -> Option<Self> {
        Some(match oid {
            "1.2.840.113549.2.5" => Self::Md5,
            "1.3.14.3.2.26" => Self::Sha1,
            "2.16.840.1.101.3.4.2.4" => Self::Sha224,
            "2.16.840.1.101.3.4.2.1" => Self::Sha256,
            "2.16.840.1.101.3.4.2.2" => Self::Sha384,
            "2.16.840.1.101.3.4.2.3" => Self::Sha512,
            _ => return None,
        })
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

const PSS: &str = "1.2.840.113549.1.1.10";

/// Имена алгоритмов подписи в `openssl x509 -text` и хеш каждого.
const METHODS: [(&str, &str, Option<Hash>); 21] = [
    ("1.2.840.113549.1.1.2", "md2WithRSAEncryption", None),
    ("1.2.840.113549.1.1.3", "md4WithRSAEncryption", None),
    (
        "1.2.840.113549.1.1.4",
        "md5WithRSAEncryption",
        Some(Hash::Md5),
    ),
    (
        "1.2.840.113549.1.1.5",
        "sha1WithRSAEncryption",
        Some(Hash::Sha1),
    ),
    ("1.3.14.3.2.29", "sha1WithRSA", Some(Hash::Sha1)),
    (
        "1.2.840.113549.1.1.14",
        "sha224WithRSAEncryption",
        Some(Hash::Sha224),
    ),
    (
        "1.2.840.113549.1.1.11",
        "sha256WithRSAEncryption",
        Some(Hash::Sha256),
    ),
    (
        "1.2.840.113549.1.1.12",
        "sha384WithRSAEncryption",
        Some(Hash::Sha384),
    ),
    (
        "1.2.840.113549.1.1.13",
        "sha512WithRSAEncryption",
        Some(Hash::Sha512),
    ),
    (PSS, "rsassaPss", None),
    ("1.2.840.10045.4.1", "ecdsa-with-SHA1", Some(Hash::Sha1)),
    (
        "1.2.840.10045.4.3.1",
        "ecdsa-with-SHA224",
        Some(Hash::Sha224),
    ),
    (
        "1.2.840.10045.4.3.2",
        "ecdsa-with-SHA256",
        Some(Hash::Sha256),
    ),
    (
        "1.2.840.10045.4.3.3",
        "ecdsa-with-SHA384",
        Some(Hash::Sha384),
    ),
    (
        "1.2.840.10045.4.3.4",
        "ecdsa-with-SHA512",
        Some(Hash::Sha512),
    ),
    ("1.2.840.10040.4.3", "dsaWithSHA1", Some(Hash::Sha1)),
    ("1.3.14.3.2.27", "dsaWithSHA1-old", Some(Hash::Sha1)),
    (
        "2.16.840.1.101.3.4.3.1",
        "dsa_with_SHA224",
        Some(Hash::Sha224),
    ),
    (
        "2.16.840.1.101.3.4.3.2",
        "dsa_with_SHA256",
        Some(Hash::Sha256),
    ),
    ("1.3.101.112", "Ed25519", None),
    ("1.3.101.113", "Ed448", None),
];

/// Алгоритм подписи.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Method {
    /// OID.
    pub oid: String,
    /// Хеш; у PSS из параметров.
    pub hash: Option<Hash>,
    mask: Option<Hash>,
    salt: usize,
}

impl Method {
    /// Разбирает AlgorithmIdentifier.
    #[must_use]
    pub fn parse(body: &[u8]) -> Option<Self> {
        let (oid, params) = algorithm(body)?;
        let mut hash = METHODS
            .iter()
            .find(|(known, ..)| *known == oid)
            .and_then(|(_, _, hash)| *hash);
        let (mut mask, mut salt) = (None, 20);
        if oid == PSS {
            hash = Some(Hash::Sha1);
            mask = Some(Hash::Sha1);
            for field in Der::new(Der::new(&params).expect(0x30).unwrap_or_default()) {
                let inner = Der::new(field.body).next()?;
                match field.tag {
                    0xa0 => hash = Hash::from_oid(&algorithm(inner.body)?.0),
                    0xa1 => {
                        let (_, inner) = algorithm(inner.body)?;
                        let inner = Der::new(&inner).expect(0x30)?;
                        mask = Hash::from_oid(&algorithm(inner)?.0);
                    }
                    0xa2 => {
                        salt = inner
                            .body
                            .iter()
                            .fold(0, |acc, b| acc << 8 | usize::from(*b));
                    }
                    _ => {}
                }
            }
        }
        Some(Self {
            oid,
            hash,
            mask,
            salt,
        })
    }

    /// Имя алгоритма, как его печатает OpenSSL и правит testssl.sh.
    #[must_use]
    pub fn name(&self) -> String {
        if let Some((_, name, _)) = METHODS.iter().find(|(oid, ..)| *oid == self.oid) {
            return (*name).to_owned();
        }
        post_quantum(&self.oid).map_or_else(|| self.oid.clone(), str::to_owned)
    }

    /// Имя хеша PSS.
    #[must_use]
    pub fn hash_name(&self) -> &'static str {
        self.hash.map_or("unknown", Hash::name)
    }

    /// Начало DigestInfo для PKCS#1 v1.5.
    const fn digest_info(&self) -> Option<&'static [u8]> {
        Some(match self.hash {
            Some(Hash::Md5) => {
                b"\x30\x20\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05\x05\x00\x04\x10"
            }
            Some(Hash::Sha1) => b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14",
            Some(Hash::Sha224) => {
                b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c"
            }
            Some(Hash::Sha256) => {
                b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
            }
            Some(Hash::Sha384) => {
                b"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"
            }
            Some(Hash::Sha512) => {
                b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"
            }
            None => return None,
        })
    }

    /// EMSA-PSS-VERIFY из RFC 8017.
    fn pss(&self, block: &[u8], message: &[u8], modulus_bits: u32) -> Option<bool> {
        let (hash, mask) = (self.hash?, self.mask?);
        let digest = hash.digest(message);
        let em_bits = usize::try_from(modulus_bits.checked_sub(1)?).ok()?;
        let len = em_bits.div_ceil(8);
        let em = block.get(block.len().checked_sub(len)?..)?;
        let (body, last) = em.split_at_checked(len.checked_sub(1)?)?;
        let (db, h) = body.split_at_checked(body.len().checked_sub(digest.len())?)?;
        if last != [0xbc] {
            return Some(false);
        }
        let mut stream = Vec::new();
        for counter in 0u32.. {
            if stream.len() >= db.len() {
                break;
            }
            stream.extend(mask.digest(&[h, &counter.to_be_bytes()].concat()));
        }
        let mut db: Vec<u8> = db.iter().zip(&stream).map(|(a, b)| a ^ b).collect();
        if let Some(first) = db.first_mut() {
            *first &= 0xff >> (8 * len - em_bits);
        }
        let (pad, salt) = db.split_at_checked(db.len().checked_sub(self.salt)?)?;
        let (one, zeros) = pad.split_last()?;
        let want = hash.digest(&[&[0; 8][..], &digest, salt].concat());
        Some(*one == 1 && zeros.iter().all(|b| *b == 0) && want == h)
    }
}

/// Имя постквантового алгоритма подписи. У OID `…3.25` testssl.sh печатает
/// SHAKE вместо SHA2, здесь имя по стандарту.
fn post_quantum(oid: &str) -> Option<&'static str> {
    Some(match oid.strip_prefix("2.16.840.1.101.3.4.3.")? {
        "17" => "ML-DSA-44",
        "18" => "ML-DSA-65",
        "19" => "ML-DSA-87",
        "20" => "SLH-DSA-SHA2-128s",
        "21" => "SLH-DSA-SHA2-128f",
        "22" => "SLH-DSA-SHA2-192s",
        "23" => "SLH-DSA-SHA2-192f",
        "24" => "SLH-DSA-SHA2-256s",
        "25" => "SLH-DSA-SHA2-256f",
        "26" => "SLH-DSA-SHAKE-128s",
        "27" => "SLH-DSA-SHAKE-128f",
        "28" => "SLH-DSA-SHAKE-192s",
        "29" => "SLH-DSA-SHAKE-192f",
        "30" => "SLH-DSA-SHAKE-256s",
        "31" => "SLH-DSA-SHAKE-256f",
        _ => return None,
    })
}

/// Имя в SubjectAltName.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub enum General {
    Other(String, Vec<u8>),
    Email(String),
    Dns(String),
    Dir(Name),
    Uri(String),
    Ip(Vec<u8>),
    Rid(String),
    Unknown,
}

/// Разбирает GeneralNames.
#[must_use]
pub fn general_names(body: &[u8]) -> Vec<General> {
    let plain = |body: &[u8]| String::from_utf8_lossy(body).into_owned();
    Der::new(body)
        .map(|v| match v.tag {
            0xa0 => {
                let mut input = Der::new(v.body);
                let oid = input.expect(6).map_or_else(String::new, dotted);
                General::Other(oid, input.expect(0xa0).unwrap_or_default().to_vec())
            }
            0x81 => General::Email(plain(v.body)),
            0x82 => General::Dns(plain(v.body)),
            0xa4 => General::Dir(Name::parse(v.body)),
            0x86 => General::Uri(plain(v.body)),
            0x87 => General::Ip(v.body.to_vec()),
            0x88 => General::Rid(dotted(v.body)),
            _ => General::Unknown,
        })
        .collect()
}

/// Адрес, как его печатает OpenSSL: `10.0.0.1`, `0:0:0:0:0:0:0:1`.
#[must_use]
pub fn ip_text(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join("."),
        16 => bytes
            .chunks(2)
            .map(|c| c.iter().fold(0, |acc, b| acc << 8 | u16::from(*b)))
            .map(|unit| format!("{unit:X}"))
            .collect::<Vec<_>>()
            .join(":"),
        _ => "<invalid>".to_owned(),
    }
}

/// Расширение: OID, критичность, содержимое.
pub type Extension = (String, bool, Vec<u8>);

/// Разбирает SEQUENCE OF Extension.
#[must_use]
pub fn extensions(body: &[u8]) -> Vec<Extension> {
    Der::new(body)
        .filter_map(|v| {
            let mut input = Der::new(v.body);
            let oid = dotted(input.expect(6)?);
            let critical = input.optional(1).is_some_and(|b| b != [0]);
            Some((oid, critical, input.expect(4)?.to_vec()))
        })
        .collect()
}

/// Номера расширений.
pub mod oid {
    #![allow(missing_docs)]
    pub const SKI: &str = "2.5.29.14";
    pub const KEY_USAGE: &str = "2.5.29.15";
    pub const SAN: &str = "2.5.29.17";
    pub const BASIC: &str = "2.5.29.19";
    pub const REASON: &str = "2.5.29.21";
    pub const NAME_CONSTRAINTS: &str = "2.5.29.30";
    pub const CRL_POINTS: &str = "2.5.29.31";
    pub const POLICIES: &str = "2.5.29.32";
    pub const AKI: &str = "2.5.29.35";
    pub const EKU: &str = "2.5.29.37";
    pub const AIA: &str = "1.3.6.1.5.5.7.1.1";
    pub const FEATURE: &str = "1.3.6.1.5.5.7.1.24";
    pub const SCT: &str = "1.3.6.1.4.1.11129.2.4.2";
    pub const OCSP_SCT: &str = "1.3.6.1.4.1.11129.2.4.5";
    pub const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
}

const USAGES: [&str; 9] = [
    "Digital Signature",
    "Non Repudiation",
    "Key Encipherment",
    "Data Encipherment",
    "Key Agreement",
    "Certificate Sign",
    "CRL Sign",
    "Encipher Only",
    "Decipher Only",
];

const PURPOSES: [(&str, &str); 20] = [
    ("1.3.6.1.5.5.7.3.1", "TLS Web Server Authentication"),
    ("1.3.6.1.5.5.7.3.2", "TLS Web Client Authentication"),
    ("1.3.6.1.5.5.7.3.3", "Code Signing"),
    ("1.3.6.1.5.5.7.3.4", "E-mail Protection"),
    ("1.3.6.1.5.5.7.3.5", "IPSec End System"),
    ("1.3.6.1.5.5.7.3.6", "IPSec Tunnel"),
    ("1.3.6.1.5.5.7.3.7", "IPSec User"),
    ("1.3.6.1.5.5.7.3.8", "Time Stamping"),
    ("1.3.6.1.5.5.7.3.9", "OCSP Signing"),
    ("1.3.6.1.5.5.7.3.10", "dvcs"),
    ("1.3.6.1.5.5.7.3.17", "ipsec Internet Key Exchange"),
    ("1.3.6.1.5.2.3.5", "Signing KDC Response"),
    (
        "1.3.6.1.4.1.311.2.1.21",
        "Microsoft Individual Code Signing",
    ),
    (
        "1.3.6.1.4.1.311.2.1.22",
        "Microsoft Commercial Code Signing",
    ),
    ("1.3.6.1.4.1.311.10.3.1", "Microsoft Trust List Signing"),
    ("1.3.6.1.4.1.311.10.3.3", "Microsoft Server Gated Crypto"),
    ("1.3.6.1.4.1.311.10.3.4", "Microsoft Encrypted File System"),
    ("1.3.6.1.4.1.311.20.2.2", "Microsoft Smartcardlogin"),
    ("2.16.840.1.113730.4.1", "Netscape Server Gated Crypto"),
    ("2.5.29.37.0", "Any Extended Key Usage"),
];

/// Сертификат.
#[derive(Clone, Debug)]
pub struct Cert {
    /// DER целиком.
    pub der: Vec<u8>,
    /// Версия: 1 или 3.
    pub version: u8,
    /// Серийный номер без ведущего нуля.
    pub serial: Vec<u8>,
    /// Алгоритм подписи.
    pub method: Method,
    /// Издатель.
    pub issuer: Name,
    /// Владелец.
    pub subject: Name,
    /// Начало срока в секундах UTC.
    pub not_before: i64,
    /// Конец срока в секундах UTC.
    pub not_after: i64,
    /// SubjectPublicKeyInfo целиком.
    pub spki: Vec<u8>,
    /// OID алгоритма ключа.
    pub key_oid: String,
    /// Ключ.
    pub key: Key,
    /// Расширения.
    pub extensions: Vec<Extension>,
    tbs: Vec<u8>,
    signature: Vec<u8>,
}

impl Cert {
    /// Разбирает DER.
    #[must_use]
    pub fn parse(der: &[u8]) -> Option<Self> {
        let whole = Der::new(der).next().filter(|v| v.tag == 0x30)?;
        let mut outer = Der::new(whole.body);
        let tbs = outer.next().filter(|v| v.tag == 0x30)?;
        let method = Method::parse(outer.expect(0x30)?)?;
        let signature = bit_string(outer.expect(3)?).to_vec();
        let mut input = Der::new(tbs.body);
        let version = input
            .optional(0xa0)
            .and_then(|v| Der::new(v).expect(2)?.first().copied())
            .map_or(1, |v| v.saturating_add(1));
        let serial = input.expect(2)?;
        input.expect(0x30)?;
        let issuer = Name::parse(input.next()?.raw);
        let mut dates = Der::new(input.expect(0x30)?);
        let (not_before, not_after) = (time(dates.next()?)?, time(dates.next()?)?);
        let subject = Name::parse(input.next()?.raw);
        let spki = input.next().filter(|v| v.tag == 0x30)?.raw.to_vec();
        let (key_oid, key) = Key::parse(&spki)?;
        let list = input.find(|v| v.tag == 0xa3);
        let extensions = list
            .and_then(|v| Der::new(v.body).expect(0x30))
            .map(extensions)
            .unwrap_or_default();
        Some(Self {
            der: whole.raw.to_vec(),
            version,
            serial: match serial.split_first() {
                Some((0, rest)) if !rest.is_empty() => rest.to_vec(),
                _ => serial.to_vec(),
            },
            method,
            issuer,
            subject,
            not_before,
            not_after,
            spki,
            key_oid,
            key,
            extensions,
            tbs: tbs.raw.to_vec(),
            signature,
        })
    }

    /// Содержимое расширения.
    #[must_use]
    pub fn extension(&self, oid: &str) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(known, ..)| known == oid)
            .map(|(.., body)| body.as_slice())
    }

    /// Содержимое внешнего SEQUENCE расширения.
    fn sequence(&self, oid: &str) -> Der<'_> {
        Der::new(
            self.extension(oid)
                .and_then(|body| Der::new(body).expect(0x30))
                .unwrap_or_default(),
        )
    }

    /// Подписан ли сертификат этим ключом.
    #[must_use]
    pub fn signed_by(&self, issuer: &Self) -> Option<bool> {
        issuer.key.verify(&self.method, &self.tbs, &self.signature)
    }

    /// Имена из SubjectAltName.
    #[must_use]
    pub fn alt_names(&self) -> Vec<General> {
        self.extension(oid::SAN)
            .and_then(|body| Der::new(body).expect(0x30))
            .map(general_names)
            .unwrap_or_default()
    }

    /// Имя алгоритма ключа без пробелов, как в testssl.sh.
    #[must_use]
    pub fn key_name(&self) -> String {
        match self.key_oid.as_str() {
            "1.2.840.113549.1.1.1" => "rsaEncryption",
            "1.2.840.113549.1.1.10" => "rsassaPss",
            "1.2.840.10045.2.1" => "id-ecPublicKey",
            "1.2.840.10040.4.1" => "dsaEncryption",
            "1.2.840.113549.1.3.1" => "dhKeyAgreement",
            "1.2.840.10046.2.1" => "X9.42DH",
            "1.3.101.112" => "Ed25519",
            "1.3.101.113" => "Ed448",
            "1.2.643.2.2.19" => "GOSTR34.10-2001",
            "1.2.643.2.2.20" => "GOSTR34.10-94",
            "1.2.643.7.1.1.1.1" => "GOSTR34.10-2012with256bitmodulus",
            "1.2.643.7.1.1.1.2" => "GOSTR34.10-2012with512bitmodulus",
            other => post_quantum(other).unwrap_or(other),
        }
        .to_owned()
    }

    /// Длина ключа, как её печатает testssl.sh.
    #[must_use]
    pub fn key_size(&self) -> Option<u32> {
        match self.key_oid.as_str() {
            "1.3.101.112" => Some(253),
            "1.3.101.113" => Some(456),
            "2.16.840.1.101.3.4.3.17" => Some(2560),
            "2.16.840.1.101.3.4.3.18" => Some(4032),
            "2.16.840.1.101.3.4.3.19" => Some(4896),
            _ => self.key.size(),
        }
    }

    /// Биты KeyUsage; `None`, если расширения нет.
    #[must_use]
    pub fn key_usage(&self) -> Option<u16> {
        let body = Der::new(self.extension(oid::KEY_USAGE)?).expect(3)?;
        let mut bits = bit_string(body).iter();
        let high = bits.next().copied().unwrap_or(0);
        let low = bits.next().copied().unwrap_or(0);
        Some(u16::from_be_bytes([high, low]))
    }

    /// KeyUsage словами; пусто, если расширения нет.
    #[must_use]
    pub fn key_usage_text(&self) -> String {
        let bits = self.key_usage().unwrap_or(0);
        USAGES
            .iter()
            .enumerate()
            .filter(|(index, _)| bits & (0x8000 >> index) != 0)
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// OID из ExtendedKeyUsage; `None`, если расширения нет.
    #[must_use]
    pub fn purposes(&self) -> Option<Vec<String>> {
        self.extension(oid::EKU)?;
        Some(
            self.sequence(oid::EKU)
                .filter(|v| v.tag == 6)
                .map(|v| dotted(v.body))
                .collect(),
        )
    }

    /// ExtendedKeyUsage словами; пусто, если расширения нет.
    #[must_use]
    pub fn purposes_text(&self) -> String {
        self.purposes()
            .unwrap_or_default()
            .iter()
            .map(|oid| {
                PURPOSES
                    .iter()
                    .find(|(known, _)| known == oid)
                    .map_or(oid.as_str(), |(_, name)| name)
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// BasicConstraints: признак УЦ и предел длины цепочки.
    #[must_use]
    pub fn basic(&self) -> Option<(bool, Option<usize>)> {
        let mut input = Der::new(Der::new(self.extension(oid::BASIC)?).expect(0x30)?);
        let ca = input.optional(1).is_some_and(|b| b != [0]);
        let depth = input
            .optional(2)
            .map(|b| b.iter().fold(0, |acc, b| acc << 8 | usize::from(*b)));
        Some((ca, depth))
    }

    /// Идентификатор ключа владельца.
    #[must_use]
    pub fn key_id(&self) -> Option<&[u8]> {
        Der::new(self.extension(oid::SKI)?).expect(4)
    }

    /// Подходит ли издатель по AuthorityKeyIdentifier (`X509_check_akid`).
    #[must_use]
    pub fn accepts_issuer(&self, issuer: &Self) -> bool {
        let mut matches = true;
        for field in self.sequence(oid::AKI) {
            matches &= match field.tag {
                0x80 => issuer.key_id().is_none_or(|id| id == field.body),
                0x82 => trim(field.body) == trim(&issuer.serial),
                0xa1 => general_names(field.body)
                    .iter()
                    .find_map(|name| match name {
                        General::Dir(name) => Some(name.same(&issuer.issuer)),
                        _ => None,
                    })
                    .unwrap_or(true),
                _ => true,
            };
        }
        matches
    }

    /// Адреса ответчиков OCSP.
    #[must_use]
    pub fn ocsp_uris(&self) -> Vec<String> {
        self.sequence(oid::AIA)
            .filter_map(|v| {
                let mut input = Der::new(v.body);
                (dotted(input.expect(6)?) == "1.3.6.1.5.5.7.48.1").then_some(())?;
                Some(String::from_utf8_lossy(input.expect(0x86)?).into_owned())
            })
            .collect()
    }

    /// Адреса списков отзыва.
    #[must_use]
    pub fn crl_uris(&self) -> Vec<String> {
        self.sequence(oid::CRL_POINTS)
            .filter_map(|v| Der::new(Der::new(v.body).expect(0xa0)?).expect(0xa0))
            .flat_map(general_names)
            .filter_map(|name| match name {
                General::Uri(uri) => Some(uri),
                _ => None,
            })
            .collect()
    }

    /// OID политик сертификата.
    #[must_use]
    pub fn policies(&self) -> Vec<String> {
        self.sequence(oid::POLICIES)
            .filter_map(|v| Der::new(v.body).expect(6).map(dotted))
            .collect()
    }

    /// Требует ли сертификат OCSP stapling (RFC 7633).
    #[must_use]
    pub fn must_staple(&self) -> bool {
        self.sequence(oid::FEATURE)
            .any(|v| v.tag == 2 && v.body == [5])
    }

    /// Самоподписанный по правилам OpenSSL: владелец и издатель совпадают,
    /// идентификаторы ключа не противоречат, подпись сертификатов разрешена.
    #[must_use]
    pub fn self_signed(&self) -> bool {
        self.subject.same(&self.issuer)
            && self.accepts_issuer(self)
            && self.key_usage().is_none_or(|bits| bits & 0x0400 != 0)
    }

    /// PEM с переводами строк.
    #[must_use]
    pub fn pem(&self) -> String {
        let body = data::base64(&self.der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for (index, c) in body.chars().enumerate() {
            if index > 0 && index % 64 == 0 {
                out.push('\n');
            }
            out.push(c);
        }
        out.push_str("\n-----END CERTIFICATE-----");
        out
    }
}

/// Модуль и показатель ключа RSA из сертификата.
#[must_use]
pub fn rsa_public(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    match Cert::parse(der)?.key {
        Key::Rsa { modulus, exponent } => Some((modulus, exponent)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        for (body, want) in [
            (&b"261224200521Z"[..], "2026-12-24 20:05"),
            (b"000229235959Z", "2000-02-29 23:59"),
            (b"500101000000Z", "1950-01-01 00:00"),
        ] {
            let value = Tlv {
                tag: 23,
                body,
                raw: body,
            };
            assert_eq!(stamp(time(value).unwrap()), want);
        }
        let long = Tlv {
            tag: 24,
            body: b"20510228120000Z",
            raw: b"",
        };
        assert_eq!(stamp(time(long).unwrap()), "2051-02-28 12:00");
        assert_eq!(epoch(1970, 1, 1, 0), 0);
    }

    #[test]
    fn object_identifiers() {
        assert_eq!(dotted(&[0x55, 4, 3]), "2.5.4.3");
        assert_eq!(
            dotted(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]),
            "1.2.840.113549.1.1.11"
        );
    }

    #[test]
    fn stores_parse_and_verify_themselves() {
        let mut checked = 0;
        for root in data::roots() {
            let cert = Cert::parse(&root.der).unwrap();
            assert!(!cert.subject.parts.is_empty());
            // Подпись этого корня не сходится и у OpenSSL.
            if cert.subject.key().contains("cca india 2015 spl") {
                assert_eq!(cert.signed_by(&cert), Some(false));
            } else if cert.self_signed() && cert.method.hash.is_some() {
                assert_ne!(cert.signed_by(&cert), Some(false), "{:?}", cert.subject);
                checked += 1;
            }
        }
        assert!(checked > 300, "{checked}");
    }
}
