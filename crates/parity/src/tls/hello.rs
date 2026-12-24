//! ClientHello, байт в байт как у `prepare_tls_clienthello` из testssl.sh:
//! тот же порядок расширений, те же группы, алгоритмы подписи и заполнение.

use crate::data;

/// Случайное значение ClientHello testssl.sh.
pub const RANDOM: [u8; 32] = [
    0x54, 0x51, 0x1e, 0x7a, 0xde, 0xad, 0xbe, 0xef, 0x31, 0x33, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xcf, 0xbd, 0x39, 0x04, 0xcc, 0x16, 0x0b, 0x85, 0x03, 0x90, 0x9f, 0x77, 0x04, 0x33, 0xd4, 0xde,
];

/// Идентификатор сессии, который TLS 1.3 отправляет ради совместимости.
const SESSION_ID: [u8; 32] = [
    0x44, 0xb8, 0x92, 0x56, 0xaf, 0x74, 0x52, 0x9e, 0xd8, 0xcf, 0x52, 0x14, 0xc8, 0xaf, 0xd8, 0x34,
    0x0b, 0xe7, 0x7f, 0xeb, 0x86, 0x01, 0x84, 0x50, 0x5d, 0xe4, 0xa1, 0x6a, 0x09, 0x3b, 0xbf, 0x6e,
];

/// Номера расширений, к которым обращаются проверки.
pub mod ext {
    #![allow(missing_docs)]
    pub const SNI: u16 = 0x0000;
    pub const STATUS: u16 = 0x0005;
    pub const GROUPS: u16 = 0x000a;
    pub const POINTS: u16 = 0x000b;
    pub const SIGALGS: u16 = 0x000d;
    pub const HEARTBEAT: u16 = 0x000f;
    pub const ALPN: u16 = 0x0010;
    pub const SCT: u16 = 0x0012;
    pub const PADDING: u16 = 0x0015;
    pub const EMS: u16 = 0x0017;
    pub const COMPRESS_CERT: u16 = 0x001b;
    pub const TICKET: u16 = 0x0023;
    pub const OLD_KEY_SHARE: u16 = 0x0028;
    pub const PSK: u16 = 0x0029;
    pub const EARLY_DATA: u16 = 0x002a;
    pub const VERSIONS: u16 = 0x002b;
    pub const COOKIE: u16 = 0x002c;
    pub const PSK_MODES: u16 = 0x002d;
    pub const KEY_SHARE: u16 = 0x0033;
    pub const NPN: u16 = 0x3374;
    pub const RENEGOTIATION: u16 = 0xff01;
}

const GROUPS_12: [u16; 32] = [
    0x0e, 0x0d, 0x19, 0x1c, 0x1e, 0x0b, 0x0c, 0x1b, 0x18, 0x09, 0x0a, 0x1a, 0x16, 0x17, 0x1d, 0x08,
    0x06, 0x07, 0x14, 0x15, 0x04, 0x05, 0x12, 0x13, 0x01, 0x02, 0x03, 0x0f, 0x10, 0x11, 0x0100,
    0x0101,
];

const GROUPS_13: [u16; 17] = [
    0x1d, 0x17, 0x1e, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x0100, 0x0101, 0x0200, 0x0201, 0x0202, 0x11eb,
    0x11ec, 0x11ed, 0x6399,
];

const SIGALGS_12: [u16; 23] = [
    0x0601, 0x0602, 0x0603, 0x0501, 0x0502, 0x0503, 0x0401, 0x0402, 0x0403, 0x0301, 0x0302, 0x0303,
    0x0201, 0x0202, 0x0203, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b,
];

const SIGALGS_13: [u16; 19] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0809, 0x080a, 0x080b,
    0x0807, 0x0808, 0x0201, 0x0203, 0x0904, 0x0905, 0x0906,
];

/// Список кодов как последовательность байтов.
#[must_use]
pub fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// Байты с двухбайтовой длиной впереди.
#[must_use]
pub fn vec16(body: &[u8]) -> Vec<u8> {
    [
        &u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes()[..],
        body,
    ]
    .concat()
}

/// Байты с однобайтовой длиной впереди.
#[must_use]
pub fn vec8(body: &[u8]) -> Vec<u8> {
    [&[u8::try_from(body.len()).unwrap_or(u8::MAX)][..], body].concat()
}

/// Сообщение рукопожатия с типом и трёхбайтовой длиной.
#[must_use]
pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
    [&[kind, len[1], len[2], len[3]][..], body].concat()
}

/// Запись протокола TLS.
#[must_use]
pub fn record(kind: u8, version: u16, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &version.to_be_bytes(), &vec16(body)].concat()
}

/// Параметры ClientHello.
#[derive(Clone, Debug)]
pub struct Hello {
    /// Старшая предлагаемая версия, `0x0300`–`0x0304`.
    pub version: u16,
    /// Наборы шифров.
    pub ciphers: Vec<u16>,
    /// Имя для SNI.
    pub sni: Option<String>,
    /// Дополнительные расширения; заменяют стандартные того же типа.
    pub extras: Vec<(u16, Vec<u8>)>,
    /// Расширения, которые не надо отправлять.
    pub omit: Vec<u16>,
    /// Предлагать сжатие DEFLATE и LZS.
    pub compression: bool,
    /// Случайное значение.
    pub random: Vec<u8>,
    /// Идентификатор сессии; `None` означает значение по умолчанию.
    pub session_id: Option<Vec<u8>>,
    /// Сжатие сертификата TLS 1.3: `true` предлагает все три алгоритма,
    /// `false` только zlib, который клиент умеет распаковать.
    pub any_cert_compression: bool,
    /// Открытые ключи TLS 1.3.
    pub shares: Vec<(u16, Vec<u8>)>,
    /// Номер key_share из черновиков до 22-го.
    pub old_key_share: bool,
}

impl Hello {
    /// ClientHello со стандартными расширениями testssl.sh.
    #[must_use]
    pub fn new(version: u16, ciphers: &[u16], sni: Option<&str>) -> Self {
        Self {
            version,
            ciphers: ciphers.to_vec(),
            sni: sni.map(str::to_owned),
            extras: Vec::new(),
            omit: Vec::new(),
            compression: false,
            random: RANDOM.to_vec(),
            session_id: None,
            any_cert_compression: true,
            shares: Vec::new(),
            old_key_share: false,
        }
    }

    /// Заменяет список supported_versions.
    #[must_use]
    pub fn versions(mut self, list: &[u16]) -> Self {
        self.extras.push((ext::VERSIONS, vec8(&u16s(list))));
        self
    }

    /// Добавляет расширение.
    #[must_use]
    pub fn with(mut self, extension: (u16, Vec<u8>)) -> Self {
        self.extras.push(extension);
        self
    }

    /// Группы, которые будут предложены: из дополнительного расширения или
    /// стандартные.
    #[must_use]
    pub fn groups(&self) -> Vec<u16> {
        if let Some((_, body)) = self.extras.iter().find(|(kind, _)| *kind == ext::GROUPS) {
            return pairs(body.get(2..).unwrap_or_default());
        }
        if self.version >= 0x0304 {
            GROUPS_13.to_vec()
        } else if self.ciphers.iter().any(|code| is_ecc(*code)) {
            GROUPS_12.to_vec()
        } else {
            Vec::new()
        }
    }

    /// Группы, для которых testssl.sh сразу кладёт ключ: не больше двух, а
    /// группы старше 0x0100 только если стоят первыми.
    #[must_use]
    pub fn share_groups(&self) -> Vec<u16> {
        if self.version < 0x0304 {
            return Vec::new();
        }
        self.groups()
            .into_iter()
            .enumerate()
            .filter(|(index, group)| *index == 0 || *group <= 0x0100)
            .filter(|(_, group)| data::key_share(*group).is_some())
            .map(|(_, group)| group)
            .take(2)
            .collect()
    }

    fn has(&self, kind: u16) -> bool {
        self.omit.contains(&kind) || self.extras.iter().any(|(extra, _)| *extra == kind)
    }

    fn extensions(&self) -> Vec<(u16, Vec<u8>)> {
        let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
        let tls13 = self.version >= 0x0304;
        let mut push = |kind: u16, body: Vec<u8>| {
            if !self.has(kind) {
                out.push((kind, body));
            }
        };
        if let Some(name) = &self.sni {
            let entry = [&[0][..], &vec16(name.as_bytes())].concat();
            push(ext::SNI, vec16(&entry));
        }
        if tls13 {
            let mut versions = vec![0x0304, 0x7f1c, 0x7f1b, 0x7f1a, 0x7f19, 0x7f18, 0x7f17];
            versions.extend([0x0303, 0x0302, 0x0301, 0x0300]);
            push(ext::VERSIONS, vec8(&u16s(&versions)));
            push(ext::PSK_MODES, vec![1, 1]);
        }
        push(ext::TICKET, Vec::new());
        if !self.has(ext::ALPN) {
            push(ext::NPN, Vec::new());
        }
        if self.version >= 0x0303 {
            let algorithms = if tls13 {
                u16s(&SIGALGS_13)
            } else {
                u16s(&SIGALGS_12)
            };
            push(ext::SIGALGS, vec16(&algorithms));
        }
        let groups = self.groups();
        if !groups.is_empty() {
            push(ext::GROUPS, vec16(&u16s(&groups)));
        }
        if tls13 {
            let shares: Vec<u8> = self
                .shares
                .iter()
                .flat_map(|(group, key)| [group.to_be_bytes().to_vec(), vec16(key)].concat())
                .collect();
            let kind = if self.old_key_share {
                ext::OLD_KEY_SHARE
            } else {
                ext::KEY_SHARE
            };
            push(kind, vec16(&shares));
        }
        if tls13 || self.ciphers.iter().any(|code| is_ecc(*code)) {
            push(ext::POINTS, vec![1, 0]);
        }
        if tls13 {
            let methods: &[u16] = if self.any_cert_compression {
                &[1, 2, 3]
            } else {
                &[1]
            };
            push(ext::COMPRESS_CERT, vec8(&u16s(methods)));
        }
        out.extend(self.extras.iter().cloned());
        if !self.has(ext::HEARTBEAT) {
            out.push((ext::HEARTBEAT, vec![1]));
        }
        // pre_shared_key обязан быть последним (RFC 8446, 4.2.11).
        out.sort_by_key(|(kind, _)| *kind == ext::PSK);
        out
    }

    /// Сообщение ClientHello вместе с заголовком рукопожатия.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let tls13 = self.version >= 0x0304;
        let mut body = self.version.min(0x0303).to_be_bytes().to_vec();
        body.extend(&self.random);
        let session = self.session_id.clone().unwrap_or_else(|| {
            if tls13 {
                SESSION_ID.to_vec()
            } else {
                Vec::new()
            }
        });
        body.extend(vec8(&session));
        body.extend(vec16(&u16s(&self.ciphers)));
        body.extend(if self.compression && !tls13 {
            vec![3, 1, 0x40, 0]
        } else {
            vec![1, 0]
        });
        // В SSLv3 расширений нет. Исключение — подтверждение прежнего
        // рукопожатия при пересогласовании (RFC 5746, 3.5).
        if self.version > 0x0300 || !self.extras.is_empty() {
            let list = if self.version > 0x0300 {
                self.extensions()
            } else {
                self.extras.clone()
            };
            let mut extensions = Vec::new();
            for (kind, value) in list {
                extensions.extend(kind.to_be_bytes());
                extensions.extend(vec16(&value));
            }
            // Длина ClientHello вместе с заголовком: от 256 до 511 байт
            // ломает часть старых балансировщиков F5.
            let total = body.len() + 4 + extensions.len() + 2;
            if !self.has(ext::PADDING) && !self.has(ext::PSK) {
                let padding = match total {
                    256..=507 => 508 - total,
                    508..=511 => 1,
                    _ if matches!(total % 256, 10 | 14) => 1,
                    _ => 0,
                };
                if padding > 0 {
                    extensions.extend(ext::PADDING.to_be_bytes());
                    extensions.extend(vec16(&vec![0; padding]));
                }
            }
            body.extend(vec16(&extensions));
        }
        message(1, &body)
    }

    /// Версия в заголовке записи первого ClientHello.
    #[must_use]
    pub const fn record_version(&self) -> u16 {
        if self.version == 0x0300 {
            0x0300
        } else {
            0x0301
        }
    }
}

/// Двухбайтовые значения из среза.
#[must_use]
pub fn pairs(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().copied().map(u16::from_be_bytes).collect()
}

/// Набор на эллиптических кривых: диапазоны из `prepare_tls_clienthello`.
#[must_use]
pub const fn is_ecc(code: u16) -> bool {
    matches!(
        code,
        0xc001..=0xc019
            | 0xc023..=0xc03b
            | 0xc048..=0xc04f
            | 0xc05c..=0xc063
            | 0xc070..=0xc079
            | 0xc086..=0xc08d
            | 0xc09a..=0xc09b
            | 0xc0ac..=0xc0af
            | 0xcca8
            | 0xcca9
            | 0xccac
            | 0xcc13
            | 0xcc14
    )
}

/// Расширение ALPN с одним или несколькими протоколами.
#[must_use]
pub fn alpn(protocols: &[&str]) -> (u16, Vec<u8>) {
    let list: Vec<u8> = protocols.iter().flat_map(|p| vec8(p.as_bytes())).collect();
    (ext::ALPN, vec16(&list))
}

/// Расширение supported_groups.
#[must_use]
pub fn groups(list: &[u16]) -> (u16, Vec<u8>) {
    (ext::GROUPS, vec16(&u16s(list)))
}

/// Расширение signature_algorithms.
#[must_use]
pub fn sigalgs(list: &[u16]) -> (u16, Vec<u8>) {
    (ext::SIGALGS, vec16(&u16s(list)))
}

/// ClientHello из профиля клиента с подставленным именем сервера
/// (`modify_clienthello`). Вход и выход включают заголовок записи.
#[must_use]
pub fn with_sni(raw: &[u8], sni: Option<&str>) -> Option<Vec<u8>> {
    rewrite(
        raw,
        |kind, body| {
            if kind != ext::SNI {
                return Some(body.to_vec());
            }
            let entry = [&[0][..], &vec16(sni?.as_bytes())].concat();
            Some(vec16(&entry))
        },
        &[],
    )
}

/// Сообщение ClientHello, равносильное записанному в формате SSLv2.
#[must_use]
pub fn from_ssl2(raw: &[u8]) -> Option<Vec<u8>> {
    let mut input = Reader::new(raw);
    input.take(3)?;
    let version = input.take(2)?.to_vec();
    let sizes = [input.u16()?, input.u16()?, input.u16()?].map(usize::from);
    let ciphers: Vec<u8> = input
        .take(sizes[0])?
        .as_chunks::<3>()
        .0
        .iter()
        .filter_map(|spec| spec.strip_prefix(&[0]))
        .flatten()
        .copied()
        .collect();
    input.take(sizes[1])?;
    let challenge = input.take(sizes[2])?;
    let mut random = vec![0; 32_usize.checked_sub(challenge.len())?];
    random.extend(challenge);
    Some(message(
        1,
        &[version, random, vec![0], vec16(&ciphers), vec![1, 0]].concat(),
    ))
}

/// ClientHello после HelloRetryRequest: новый ключ и cookie в конце.
#[must_use]
pub fn retried(raw: &[u8], share: Option<&[u8]>, cookie: Option<&[u8]>) -> Option<Vec<u8>> {
    let tail: Vec<(u16, Vec<u8>)> = cookie
        .map(|body| (ext::COOKIE, body.to_vec()))
        .into_iter()
        .collect();
    rewrite(
        raw,
        |kind, body| match share {
            Some(share) if matches!(kind, ext::KEY_SHARE | ext::OLD_KEY_SHARE) => {
                Some(vec16(share))
            }
            // Ранние данные во втором ClientHello запрещены.
            _ if kind == ext::EARLY_DATA => None,
            _ => Some(body.to_vec()),
        },
        &tail,
    )
}

fn rewrite(
    raw: &[u8],
    edit: impl Fn(u16, &[u8]) -> Option<Vec<u8>>,
    tail: &[(u16, Vec<u8>)],
) -> Option<Vec<u8>> {
    let mut input = Reader::new(raw);
    let header = input.take(3)?.to_vec();
    input.u16()?;
    input.take(4)?;
    let start = input.position();
    input.take(34)?;
    input.vec8()?;
    input.vec16()?;
    input.vec8()?;
    let fixed = raw.get(start..input.position())?.to_vec();
    if input.is_empty() {
        return Some(raw.to_vec());
    }
    let mut list = Reader::new(input.vec16()?);
    let mut extensions = Vec::new();
    let mut add = |kind: u16, body: &[u8]| {
        extensions.extend(kind.to_be_bytes());
        extensions.extend(vec16(body));
    };
    let mut last = None;
    while !list.is_empty() {
        let kind = list.u16()?;
        match edit(kind, list.vec16()?) {
            // pre_shared_key остаётся последним.
            Some(body) if kind == ext::PSK => last = Some((kind, body)),
            Some(body) => add(kind, &body),
            None => {}
        }
    }
    for (kind, body) in tail.iter().chain(&last) {
        add(*kind, body);
    }
    let hello = message(1, &[fixed, vec16(&extensions)].concat());
    Some([header, vec16(&hello)].concat())
}

/// Последовательное чтение полей с проверкой границ.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Чтение с начала среза.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Сколько байтов уже прочитано.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.at
    }

    /// Всё ли прочитано.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// Остаток без продвижения.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    /// Следующие `len` байтов.
    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let out = self.bytes.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(out)
    }

    /// Число из `len` байтов.
    pub fn int(&mut self, len: usize) -> Option<usize> {
        Some(
            self.take(len)?
                .iter()
                .fold(0, |acc, b| acc << 8 | usize::from(*b)),
        )
    }

    /// Байт.
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    /// Двухбайтовое число.
    pub fn u16(&mut self) -> Option<u16> {
        u16::try_from(self.int(2)?).ok()
    }

    /// Поле с однобайтовой длиной.
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let len = self.int(1)?;
        self.take(len)
    }

    /// Поле с двухбайтовой длиной.
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = self.int(2)?;
        self.take(len)
    }

    /// Поле с трёхбайтовой длиной.
    pub fn vec24(&mut self) -> Option<&'a [u8]> {
        let len = self.int(3)?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(raw: &[u8]) -> Vec<u16> {
        let mut input = Reader::new(raw);
        input.take(9 + 34).unwrap();
        input.vec8().unwrap();
        input.vec16().unwrap();
        input.vec8().unwrap();
        let mut list = Reader::new(input.vec16().unwrap());
        assert!(input.is_empty());
        let mut kinds = Vec::new();
        while !list.is_empty() {
            kinds.push(list.u16().unwrap());
            list.vec16().unwrap();
        }
        kinds
    }

    #[test]
    fn ssl2_hello_is_translated() {
        let raw = [
            &[0x80, 0x1f, 1, 3, 0, 0, 6, 0, 0, 0, 16][..],
            &[0, 0, 4, 1, 0, 0x80],
            &[7; 16],
        ]
        .concat();
        let hello = from_ssl2(&raw).unwrap();
        assert_eq!(hello[..6], [1, 0, 0, 41, 3, 0]);
        assert_eq!(hello[6..38], [[0; 16], [7; 16]].concat());
        assert_eq!(hello[38..], [0, 0, 2, 0, 4, 1, 0]);
        assert_eq!(from_ssl2(&raw[..20]), None);
    }

    #[test]
    fn tls12_extension_order() {
        let hello = Hello::new(0x0303, data::list("TLS12_CIPHER"), Some("example.org"));
        let raw = record(0x16, hello.record_version(), &hello.encode());
        let mut kinds = parsed(&raw);
        kinds.retain(|kind| *kind != ext::PADDING);
        let want = [
            ext::SNI,
            ext::TICKET,
            ext::NPN,
            ext::SIGALGS,
            ext::GROUPS,
            ext::POINTS,
        ];
        assert_eq!(kinds, [&want[..], &[ext::HEARTBEAT]].concat());
    }

    #[test]
    fn tls13_extension_order_and_shares() {
        let mut hello = Hello::new(0x0304, data::list("TLS13_CIPHER"), Some("example.org"));
        assert_eq!(hello.share_groups(), [0x1d, 0x17]);
        hello.extras.push(alpn(&["h2"]));
        let raw = record(0x16, hello.record_version(), &hello.encode());
        let want = [
            0, 0x2b, 0x2d, 0x23, 0x0d, 0x0a, 0x33, 0x0b, 0x1b, 0x10, 0x0f,
        ];
        let kinds: Vec<u16> = parsed(&raw)
            .into_iter()
            .filter(|k| *k != ext::PADDING)
            .collect();
        assert_eq!(kinds, want);
    }

    #[test]
    fn padding_avoids_the_f5_range() {
        for count in 1..200u16 {
            let ciphers: Vec<u16> = (0..count).map(|i| 0x0100 + i).collect();
            let len = Hello::new(0x0303, &ciphers, Some("example.org"))
                .encode()
                .len();
            assert!(
                !(256..512).contains(&len),
                "{count} наборов дают {len} байт"
            );
        }
    }

    #[test]
    fn every_client_profile_can_be_rewritten() {
        for client in data::clients()
            .iter()
            .filter(|c| c.hello.first() == Some(&0x16))
        {
            let hello = with_sni(&client.hello, Some("example.org")).unwrap();
            let kinds = if parsed_has_extensions(&hello) {
                parsed(&hello)
            } else {
                Vec::new()
            };
            assert_eq!(
                kinds.contains(&ext::SNI),
                client.sends_sni,
                "{}",
                client.short
            );
        }
    }

    fn parsed_has_extensions(raw: &[u8]) -> bool {
        let mut input = Reader::new(raw);
        input.take(9 + 34).unwrap();
        input.vec8().unwrap();
        input.vec16().unwrap();
        input.vec8().unwrap();
        !input.is_empty()
    }
}
