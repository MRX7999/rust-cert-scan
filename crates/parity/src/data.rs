//! Таблицы из каталога `etc/` testssl.sh 3.2.5. Файлы в `data/` собирает
//! `scripts/testssl-data.py`, здесь они только разбираются.

use std::collections::HashMap;
use std::sync::LazyLock;

use crate::report::Sev;

/// Протокол, которым открывается набор шифров.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Since {
    Ssl2,
    Ssl3,
    Tls10,
    Tls12,
    Tls13,
}

/// Строка `cipher-mapping.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cipher {
    /// Код: два байта у SSLv3 и новее, три у SSLv2.
    pub code: u32,
    /// Код строкой без разделителей: `c030`, `0700c0`.
    pub hex: &'static str,
    /// Имя OpenSSL или `-`.
    pub openssl: &'static str,
    /// Имя IANA/RFC.
    pub rfc: &'static str,
    /// Первая версия протокола с этим набором.
    pub since: Since,
    /// Обмен ключами: `ECDH`, `RSA(512)`, `any`.
    pub kx: &'static str,
    /// Аутентификация.
    pub au: &'static str,
    /// Шифр с длиной ключа: `AESGCM(256)`, `None`.
    pub enc: &'static str,
    /// MAC.
    pub mac: &'static str,
    /// Экспортный набор.
    pub export: bool,
}

impl Cipher {
    /// Набор SSLv2.
    #[must_use]
    pub fn is_ssl2(&self) -> bool {
        self.since == Since::Ssl2
    }

    /// Шифр ChaCha20.
    #[must_use]
    pub fn is_chacha(&self) -> bool {
        self.rfc.contains("CHACHA20") || self.openssl.contains("CHACHA20")
    }

    /// Двухбайтовый код набора SSLv3 и новее.
    #[must_use]
    pub fn short(&self) -> u16 {
        u16::try_from(self.code).unwrap_or(0)
    }

    /// Можно ли предлагать набор в этой версии протокола: так testssl.sh
    /// отбирает наборы для перебора по протоколам.
    #[must_use]
    pub fn fits(&self, version: u16) -> bool {
        match version {
            0x0304 => self.since == Since::Tls13,
            0x0303 => !matches!(self.since, Since::Ssl2 | Since::Tls13),
            _ => {
                !matches!(self.since, Since::Ssl2 | Since::Tls13)
                    && !self.rfc.contains("SHA256")
                    && !self.rfc.contains("SHA384")
                    && !self.rfc.ends_with("_CCM")
                    && !self.rfc.ends_with("_CCM_8")
            }
        }
    }

    /// Имя для отчёта: OpenSSL или RFC, смотря что просили; если нужного
    /// нет, другое.
    #[must_use]
    pub fn name(&self, rfc: bool) -> &'static str {
        match (rfc, self.openssl, self.rfc) {
            (true, name, "-") | (false, "-", name) | (true, _, name) | (false, name, _) => name,
        }
    }

    /// Качество набора от 1 (критично) до 7 (лучший): `get_cipher_quality`.
    #[must_use]
    pub fn quality(&self) -> u8 {
        let name = if self.rfc == "-" {
            self.openssl
        } else {
            self.rfc
        };
        let has = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
        if has(&["NULL", "EXP", "_DES40_", "anon"]) || name.starts_with("TLS_SHA") {
            1
        } else if has(&["RC4", "RC2"]) || name.ends_with("MD5") || name.ends_with("MD5_1") {
            2
        } else if name.contains("_DES_") {
            if name.contains("EDE3") { 3 } else { 2 }
        } else if has(&["CBC3", "3DES", "IDEA"]) {
            3
        } else if has(&["CBC", "GOST"]) {
            4
        } else if ["TLS_RSA_", "TLS_DH_", "TLS_ECDH_", "TLS_PSK_WITH_"]
            .iter()
            .any(|start| name.starts_with(start))
        {
            6
        } else if has(&["GCM", "CCM", "CHACHA20"]) {
            7
        } else {
            5
        }
    }

    /// Уровень находки о наборе (`get_cipher_quality_severity`). Наборы без
    /// имени OpenSSL testssl.sh оценивает как LOW: ищет их по прочерку и
    /// попадает на первый такой набор, ARIA-CBC.
    #[must_use]
    pub fn severity(&self) -> Sev {
        match if self.openssl == "-" {
            4
        } else {
            self.quality()
        } {
            1 => Sev::Critical,
            2 => Sev::High,
            3 => Sev::Medium,
            4 => Sev::Low,
            5 => Sev::Info,
            _ => Sev::Ok,
        }
    }

    /// Код, как его печатает testssl.sh: `xc030`, `x9f`, `x0700c0`.
    #[must_use]
    pub fn label(&self) -> String {
        if self.is_ssl2() {
            format!("x{}", self.hex)
        } else {
            label(self.code)
        }
    }

    /// Название шифра без длины: `AESGCM`.
    #[must_use]
    pub fn enc_name(&self) -> &'static str {
        self.enc.split('(').next().unwrap_or(self.enc)
    }

    /// Длина ключа из скобок: `256`; `None`, если шифрования нет.
    #[must_use]
    pub fn bits(&self) -> Option<u32> {
        self.enc
            .split_once('(')?
            .1
            .trim_end_matches(')')
            .parse()
            .ok()
    }
}

/// Короткая запись двухбайтового кода: `x9f`, `xc030`.
#[must_use]
pub fn label(code: u32) -> String {
    if code < 0x100 {
        format!("x{code:02x}")
    } else {
        format!("x{code:04x}")
    }
}

static CIPHERS: LazyLock<Vec<Cipher>> = LazyLock::new(|| {
    include_str!("../data/ciphers.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut cell = line.split('\t');
            let hex = cell.next()?;
            let openssl = cell.next()?;
            let rfc = cell.next()?;
            let since = match cell.next()? {
                "SSLv2" => Since::Ssl2,
                "SSLv3" => Since::Ssl3,
                "TLSv1" => Since::Tls10,
                "TLSv1.2" => Since::Tls12,
                _ => Since::Tls13,
            };
            Some(Cipher {
                code: u32::from_str_radix(hex, 16).ok()?,
                hex,
                openssl,
                rfc,
                since,
                kx: cell.next()?,
                au: cell.next()?,
                enc: cell.next()?,
                mac: cell.next()?,
                export: cell.next() == Some("export"),
            })
        })
        .collect()
});

static BY_CODE: LazyLock<HashMap<u32, &'static Cipher>> = LazyLock::new(|| {
    CIPHERS
        .iter()
        .filter(|c| !c.is_ssl2())
        .map(|c| (c.code, c))
        .collect()
});

/// Все наборы в порядке убывания стойкости, как в `cipher-mapping.txt`.
#[must_use]
pub fn ciphers() -> &'static [Cipher] {
    &CIPHERS
}

/// Набор SSLv3 и новее по коду.
#[must_use]
pub fn cipher(code: u16) -> Option<&'static Cipher> {
    BY_CODE.get(&u32::from(code)).copied()
}

/// Набор SSLv2 по трёхбайтовому коду.
#[must_use]
pub fn ssl2_cipher(code: u32) -> Option<&'static Cipher> {
    CIPHERS.iter().find(|c| c.is_ssl2() && c.code == code)
}

/// Набор SSLv3 и новее по имени OpenSSL.
#[must_use]
pub fn by_openssl(name: &str) -> Option<&'static Cipher> {
    CIPHERS.iter().find(|c| !c.is_ssl2() && c.openssl == name)
}

/// Коды из записи testssl.sh: `"c0,30, 00,9f"`.
#[must_use]
pub fn codes(text: &str) -> Vec<u16> {
    let digits: Vec<u16> = text
        .chars()
        .filter_map(|c| c.to_digit(16))
        .filter_map(|d| d.try_into().ok())
        .collect();
    let (codes, _) = digits.as_chunks::<4>();
    codes
        .iter()
        .map(|d| d.iter().fold(0, |acc, d| acc << 4 | d))
        .collect()
}

/// Имя набора для отчёта: OpenSSL, а если его нет, то RFC, иначе код.
#[must_use]
pub fn cipher_name(code: u16) -> String {
    match cipher(code) {
        Some(c) if c.openssl != "-" => c.openssl.to_owned(),
        Some(c) => c.rfc.to_owned(),
        None => label(u32::from(code)),
    }
}

static LISTS: LazyLock<HashMap<&'static str, Vec<u16>>> = LazyLock::new(|| {
    include_str!("../data/cipher-lists.txt")
        .lines()
        .filter_map(|line| {
            let (name, codes) = line.split_once(' ')?;
            Some((
                name,
                codes
                    .split(' ')
                    .filter_map(|c| u16::from_str_radix(c, 16).ok())
                    .collect(),
            ))
        })
        .collect()
});

/// Список шифров `tls_data.txt` по имени: `TLS12_CIPHER`, `TLS_CIPHER` и т. д.
#[must_use]
pub fn list(name: &str) -> &'static [u16] {
    LISTS.get(name).map_or(&[], Vec::as_slice)
}

static KEY_SHARES: LazyLock<HashMap<u16, Vec<u8>>> = LazyLock::new(|| {
    include_str!("../data/key-shares.txt")
        .lines()
        .filter_map(|line| {
            let (group, key) = line.split_once(' ')?;
            Some((u16::from_str_radix(group, 16).ok()?, unhex(key)?))
        })
        .collect()
});

/// Готовый открытый ключ группы для расширения key_share. Нужен там, где
/// сервер проверяется только на ответ, без завершения рукопожатия.
#[must_use]
pub fn key_share(group: u16) -> Option<&'static [u8]> {
    KEY_SHARES.get(&group).map(Vec::as_slice)
}

/// Разбирает строку из шестнадцатеричных пар.
#[must_use]
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect();
    Some(
        digits?
            .chunks(2)
            .map(|pair| pair.iter().fold(0, |acc, d| acc << 4 | d))
            .collect(),
    )
}

/// Байты в верхнем регистре без разделителей.
#[must_use]
pub fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Профиль клиента из `client-simulation.txt`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Client {
    pub name: &'static str,
    pub short: &'static str,
    pub sends_sni: bool,
    pub hello: Vec<u8>,
    pub protos: &'static str,
    pub tlsvers: &'static str,
    pub lowest: u16,
    pub highest: u16,
    pub services: &'static str,
    pub min_dh: i32,
    pub max_dh: i32,
    pub min_rsa: i32,
    pub max_rsa: i32,
    pub min_ecdsa: i32,
    pub curves: &'static str,
    pub requires_sha2: bool,
    pub current: bool,
}

static CLIENTS: LazyLock<Vec<Client>> = LazyLock::new(|| {
    let hex16 = |text: &str| u16::from_str_radix(text.trim_start_matches("0x"), 16).unwrap_or(0);
    let number = |text: &str| text.parse().unwrap_or(-1);
    include_str!("../data/clients.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut cell = line.split('\t');
            Some(Client {
                name: cell.next()?,
                short: cell.next()?,
                sends_sni: cell.next()? == "SNI",
                hello: unhex(cell.next()?)?,
                protos: cell.next()?,
                tlsvers: cell.next()?,
                lowest: hex16(cell.next()?),
                highest: hex16(cell.next()?),
                services: cell.next()?,
                min_dh: number(cell.next()?),
                max_dh: number(cell.next()?),
                min_rsa: number(cell.next()?),
                max_rsa: number(cell.next()?),
                min_ecdsa: number(cell.next()?),
                curves: cell.next()?,
                requires_sha2: cell.next()? == "true",
                current: cell.next()? == "true",
            })
        })
        .collect()
});

/// Профили клиентов в порядке файла.
#[must_use]
pub fn clients() -> &'static [Client] {
    &CLIENTS
}

/// Название известного простого числа DH (`common-primes.txt`).
#[must_use]
pub fn common_prime(p: &[u8]) -> Option<&'static str> {
    let trimmed: Vec<u8> = p.iter().copied().skip_while(|b| *b == 0).collect();
    let hex = hex_upper(&trimmed);
    include_str!("../data/common-primes.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(prime, _)| prime.trim_start_matches('0') == hex.trim_start_matches('0'))
        .map(|(_, name)| name.trim_matches('"'))
}

/// Имена группы: OpenSSL и RFC.
#[must_use]
pub fn group(code: u16) -> Option<(&'static str, &'static str)> {
    include_str!("../data/curves.tsv").lines().find_map(|line| {
        let mut cell = line.split('\t');
        (u16::from_str_radix(cell.next()?, 16).ok()? == code).then_some(())?;
        Some((cell.next()?, cell.next()?))
    })
}

/// Хранилища корневых сертификатов в порядке testssl.sh.
pub const STORES: [&str; 5] = ["Apple", "Java", "Linux", "Microsoft", "Mozilla"];

/// Корневой сертификат: битовая маска хранилищ и DER.
#[derive(Clone, Debug)]
pub struct Root {
    /// Бит `i` означает присутствие в `STORES[i]`.
    pub mask: u8,
    /// Сертификат.
    pub der: Vec<u8>,
}

static ROOTS: LazyLock<Vec<Root>> = LazyLock::new(|| {
    include_str!("../data/ca-stores.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (mask, body) = line.split_once(' ')?;
            Some(Root {
                mask: u8::from_str_radix(mask, 16).ok()?,
                der: unbase64(body)?,
            })
        })
        .collect()
});

/// Корневые сертификаты всех пяти хранилищ без повторов.
#[must_use]
pub fn roots() -> &'static [Root] {
    &ROOTS
}

/// Имя корня по base64(SHA-256(SPKI)), таблица `ca_hashes.txt` для HPKP.
#[must_use]
pub fn ca_by_pin(pin: &str) -> Option<&'static str> {
    include_str!("../data/ca-hashes.txt")
        .lines()
        .find_map(|line| line.strip_prefix(pin).map(str::trim))
}

/// Декодирует стандартный base64, пропуская переводы строк.
#[must_use]
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return None,
        };
        acc = (acc << 6 | u32::from(value)) & 0x00ff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits & 0xff).unwrap_or(0));
        }
    }
    Some(out)
}

/// Кодирует в стандартный base64 с выравниванием.
#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let acc =
            chunk.iter().fold(0u32, |acc, b| acc << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for index in 0..4 {
            if index > chunk.len() {
                out.push('=');
            } else {
                let digit = usize::try_from(acc >> (18 - 6 * index) & 0x3f).unwrap_or(0);
                out.push(char::from(ALPHABET.get(digit).copied().unwrap_or(b'A')));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_complete() {
        assert_eq!(ciphers().len(), 372);
        assert_eq!(clients().len(), 173);
        assert_eq!(clients().iter().filter(|c| c.current).count(), 35);
        assert_eq!(list("TLS12_CIPHER").len(), 118);
        assert!(roots().len() > 500);
        for (index, store) in STORES.iter().enumerate() {
            assert!(
                roots().iter().filter(|r| r.mask >> index & 1 == 1).count() > 100,
                "{store}"
            );
        }
    }

    #[test]
    fn cipher_lookup() {
        let c = cipher(0xc030).unwrap();
        assert_eq!(
            (c.openssl, c.enc_name(), c.bits()),
            ("ECDHE-RSA-AES256-GCM-SHA384", "AESGCM", Some(256))
        );
        assert_eq!(c.label(), "xc030");
        assert_eq!(cipher(0x009f).unwrap().label(), "x9f");
        assert_eq!(ssl2_cipher(0x0007_00c0).unwrap().label(), "x0700c0");
        assert_eq!(group(0x11ec).unwrap().0, "X25519MLKEM768");
    }

    #[test]
    fn base64_round_trip() {
        for text in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            assert_eq!(unbase64(&base64(text.as_bytes())).unwrap(), text.as_bytes());
        }
        assert_eq!(base64(b"foob"), "Zm9vYg==");
    }
}
