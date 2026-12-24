//! Цепочки доверия, списки отзыва и ответы OCSP. Порядок проверок и коды
//! ошибок взяты у `X509_verify_cert` из OpenSSL 1.0.2: testssl.sh показывает
//! первую ошибку, поэтому важен именно порядок.

use std::collections::HashMap;
use std::sync::LazyLock;

use num_bigint::BigUint;

use crate::data::{self, STORES};
use crate::tls::crypto;
use crate::x509::{
    Cert, Der, Extension, General, Method, Name, dotted, extensions, general_names, oid, time,
};

/// Критичные расширения, которые OpenSSL умеет обрабатывать.
const HANDLED: [&str; 13] = [
    "2.16.840.1.113730.1.1",
    oid::KEY_USAGE,
    oid::SAN,
    oid::BASIC,
    oid::POLICIES,
    oid::EKU,
    "1.3.6.1.5.5.7.1.7",
    "1.3.6.1.5.5.7.1.8",
    "2.5.29.36",
    "1.3.6.1.5.5.7.1.14",
    oid::NAME_CONSTRAINTS,
    "2.5.29.33",
    "2.5.29.54",
];

/// Корни с разобранными сертификатами и указателем по имени владельца.
struct Roots {
    list: Vec<(u8, Cert)>,
    index: HashMap<String, Vec<usize>>,
}

static ROOTS: LazyLock<Roots> = LazyLock::new(|| {
    let list: Vec<(u8, Cert)> = data::roots()
        .iter()
        .filter_map(|root| Some((root.mask, Cert::parse(&root.der)?)))
        .collect();
    let mut index: HashMap<String, Vec<usize>> = HashMap::new();
    for (position, (_, cert)) in list.iter().enumerate() {
        index.entry(cert.subject.key()).or_default().push(position);
    }
    Roots { list, index }
});

/// Чем проверяется цепочка: одно хранилище и корни из `--add-ca`.
#[derive(Clone, Copy)]
pub struct Store<'a> {
    /// Номер в `STORES`.
    pub index: usize,
    /// Дополнительные корни.
    pub extra: &'a [Cert],
}

impl<'a> Store<'a> {
    /// Имя хранилища.
    #[must_use]
    pub fn name(&self) -> &'static str {
        STORES.get(self.index).copied().unwrap_or("")
    }

    /// Издатель сертификата в хранилище. Если подходят несколько, берётся
    /// действующий с верной подписью.
    fn issuer(&self, cert: &Cert, now: i64) -> Option<&'a Cert> {
        let known = ROOTS
            .index
            .get(&cert.issuer.key())
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|position| ROOTS.list.get(*position))
            .filter(|(mask, _)| mask >> self.index & 1 == 1)
            .map(|(_, root)| root);
        let mut found: Vec<&'a Cert> = self
            .extra
            .iter()
            .chain(known)
            .filter(|root| issued(root, cert))
            .collect();
        if found.len() > 1 {
            found.sort_by_key(|root| {
                (
                    cert.signed_by(root) != Some(true),
                    root.not_after < now || root.not_before > now,
                )
            });
        }
        found.first().copied()
    }
}

/// Мог ли издатель выпустить сертификат (`X509_check_issued`).
fn issued(issuer: &Cert, cert: &Cert) -> bool {
    issuer.subject.same(&cert.issuer)
        && cert.accepts_issuer(issuer)
        && issuer.key_usage().is_none_or(|bits| bits & 0x0400 != 0)
}

/// Является ли сертификат УЦ (`X509_check_ca`).
fn is_ca(cert: &Cert) -> bool {
    if cert.key_usage().is_some_and(|bits| bits & 0x0400 == 0) {
        return false;
    }
    match cert.basic() {
        Some((ca, _)) => ca,
        None => cert.key_usage().is_some() || (cert.version == 1 && cert.self_signed()),
    }
}

/// Зачем проверяется цепочка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Сервер TLS (`-purpose sslserver`).
    Server,
    /// Без проверки назначения.
    Any,
}

/// Подходит ли сертификат серверу TLS (`check_purpose_ssl_server`).
fn serves(cert: &Cert, ca: bool) -> bool {
    let fits = cert.purposes().is_none_or(|list| {
        list.iter().any(|oid| {
            matches!(
                oid.as_str(),
                oid::SERVER_AUTH | "1.3.6.1.4.1.311.10.3.3" | "2.16.840.1.113730.4.1"
            )
        })
    });
    fits && if ca {
        is_ca(cert)
    } else {
        cert.key_usage().is_none_or(|bits| bits & 0xa800 != 0)
    }
}

/// Строит и проверяет цепочку. Возвращает её от сервера к корню.
///
/// # Errors
///
/// Код ошибки `openssl verify`.
pub fn verify<'a>(
    leaf: &'a Cert,
    pool: &'a [Cert],
    store: Store<'a>,
    purpose: Purpose,
    now: i64,
) -> Result<Vec<&'a Cert>, u8> {
    let mut chain = vec![leaf];
    let mut left: Vec<&Cert> = pool.iter().collect();
    let mut last = leaf;
    while !last.self_signed() && store.issuer(last, now).is_none() && chain.len() < 100 {
        let Some(position) = left.iter().position(|cert| issued(cert, last)) else {
            break;
        };
        last = left.swap_remove(position);
        chain.push(last);
    }
    let mut untrusted = chain.len();
    let mut spare = None;
    if last.self_signed() {
        if chain.len() == 1 {
            // Самоподписанный сертификат годится, только если он сам лежит в
            // хранилище.
            match store.issuer(last, now) {
                Some(root) if root.der == last.der => {
                    last = root;
                    chain = vec![root];
                    untrusted = 0;
                }
                _ => return Err(18),
            }
        } else {
            spare = chain.pop();
            untrusted -= 1;
            last = chain.last().copied().ok_or(18)?;
        }
    }
    while !last.self_signed() && chain.len() < 100 {
        let Some(root) = store.issuer(last, now) else {
            break;
        };
        last = root;
        chain.push(root);
    }
    if !chain
        .get(untrusted..)
        .is_some_and(|roots| roots.iter().any(|c| c.self_signed()))
    {
        return Err(match spare {
            Some(root) if issued(root, last) => 19,
            _ if untrusted >= chain.len() => 20,
            _ => 2,
        });
    }
    check_extensions(chain.get(..untrusted).unwrap_or_default(), purpose)?;
    check_names(&chain)?;
    check_signatures(&chain, now)?;
    Ok(chain)
}

fn check_extensions(chain: &[&Cert], purpose: Purpose) -> Result<(), u8> {
    let mut depth = 0;
    for (index, cert) in chain.iter().enumerate() {
        if cert
            .extensions
            .iter()
            .any(|(oid, critical, _)| *critical && !HANDLED.contains(&oid.as_str()))
        {
            return Err(34);
        }
        if index > 0 && !is_ca(cert) {
            return Err(24);
        }
        if purpose == Purpose::Server && !serves(cert, index > 0) {
            return Err(26);
        }
        let own = cert.subject.same(&cert.issuer);
        if index > 1
            && !own
            && let Some((_, Some(limit))) = cert.basic()
            && depth > limit + 1
        {
            return Err(25);
        }
        depth += usize::from(!own);
    }
    Ok(())
}

/// Срок и подписи от корня к серверу (`internal_verify`).
fn check_signatures(chain: &[&Cert], now: i64) -> Result<(), u8> {
    let mut issuer: Option<&Cert> = None;
    for cert in chain.iter().rev() {
        if let Some(issuer) = issuer {
            match cert.signed_by(issuer) {
                Some(true) => {}
                _ => return Err(7),
            }
        }
        if cert.not_before > now {
            return Err(9);
        }
        if cert.not_after < now {
            return Err(10);
        }
        issuer = Some(cert);
    }
    Ok(())
}

/// Ограничения имён от каждого вышестоящего сертификата.
fn check_names(chain: &[&Cert]) -> Result<(), u8> {
    for (index, cert) in chain.iter().enumerate().rev() {
        if index > 0 && cert.subject.same(&cert.issuer) {
            continue;
        }
        for upper in chain.iter().skip(index + 1).rev() {
            if let Some(body) = upper.extension(oid::NAME_CONSTRAINTS) {
                constrained(cert, body)?;
            }
        }
    }
    Ok(())
}

fn constrained(cert: &Cert, body: &[u8]) -> Result<(), u8> {
    let mut names = cert.alt_names();
    if !cert.subject.parts.is_empty() {
        names.push(General::Dir(cert.subject.clone()));
        for (oid, value, _) in &cert.subject.parts {
            if oid == "1.2.840.113549.1.9.1" {
                names.push(General::Email(value.clone()));
            }
        }
    }
    let mut input = Der::new(Der::new(body).expect(0x30).ok_or(52)?);
    let trees = |list: Option<&[u8]>| -> Vec<General> {
        Der::new(list.unwrap_or_default())
            .filter_map(|v| general_names(v.body).into_iter().next())
            .collect()
    };
    let (permitted, excluded) = (trees(input.optional(0xa0)), trees(input.optional(0xa1)));
    for name in &names {
        let same: Vec<bool> = permitted
            .iter()
            .filter_map(|base| within(name, base))
            .collect();
        if !same.is_empty() && !same.contains(&true) {
            return Err(47);
        }
        if excluded.iter().any(|base| within(name, base) == Some(true)) {
            return Err(48);
        }
    }
    Ok(())
}

/// Входит ли имя в поддерево; `None`, если виды имён разные.
fn within(name: &General, base: &General) -> Option<bool> {
    let suffix = |host: &str, base: &str| {
        let (host, base) = (host.to_ascii_lowercase(), base.to_ascii_lowercase());
        base.is_empty()
            || host == base
            || (base.starts_with('.') && host.ends_with(&base))
            || host
                .strip_suffix(&base)
                .is_some_and(|head| head.ends_with('.'))
    };
    Some(match (name, base) {
        (General::Dns(name), General::Dns(base)) => suffix(name, base),
        (General::Email(name), General::Email(base)) => {
            if base.contains('@') {
                name.eq_ignore_ascii_case(base)
            } else {
                let host = name.rsplit('@').next().unwrap_or("");
                host.eq_ignore_ascii_case(base) || (base.starts_with('.') && suffix(host, base))
            }
        }
        (General::Uri(name), General::Uri(base)) => {
            let host = name.split("://").nth(1).unwrap_or("");
            let host = host.split(['/', ':']).next().unwrap_or("");
            host.eq_ignore_ascii_case(base) || (base.starts_with('.') && suffix(host, base))
        }
        (General::Dir(name), General::Dir(base)) => {
            let plain = |name: &Name| -> Vec<String> {
                name.parts
                    .iter()
                    .map(|(oid, value, _)| format!("{oid}={}", value.to_lowercase()))
                    .collect()
            };
            plain(name).starts_with(&plain(base))
        }
        (General::Ip(name), General::Ip(base)) => {
            let (net, mask) = base.split_at_checked(name.len())?;
            mask.len() == name.len()
                && name
                    .iter()
                    .zip(net)
                    .zip(mask)
                    .all(|((a, b), m)| a & m == b & m)
        }
        _ => return None,
    })
}

/// Пояснение к коду ошибки (`verify_retcode_helper`).
#[must_use]
pub fn reason(code: u8) -> String {
    match code {
        44 => "(different CRL scope)",
        26 => "(unsupported certificate purpose)",
        24 => "(certificate unreadable)",
        23 => "(certificate revoked)",
        21 => "(chain incomplete, only 1 cert provided)",
        20 => "(chain incomplete)",
        19 => "(self signed CA in chain)",
        18 => "(self signed)",
        10 => "(expired)",
        9 => "(not yet valid)",
        2 => "(issuer cert missing)",
        _ => return format!(" (unknown, pls report) {code}"),
    }
    .to_owned()
}

/// Проверяет сертификат по списку отзыва из DER или PEM. `Ok(true)` означает
/// отозванный сертификат.
///
/// # Errors
///
/// Код ошибки `openssl verify -crl_check`.
pub fn revoked_by_crl(chain: &[&Cert], crl: &[u8], now: i64) -> Result<bool, u8> {
    let (Some(leaf), Some(issuer)) = (chain.first(), chain.get(1)) else {
        return Err(3);
    };
    let list = Crl::parse(crl).ok_or(3)?;
    if !list.issuer.same(&leaf.issuer) {
        return Err(3);
    }
    if !list.covers(leaf) {
        return Err(44);
    }
    if list.this_update > now {
        return Err(11);
    }
    if list.next_update.is_some_and(|at| at < now) {
        return Err(12);
    }
    if issuer
        .key
        .verify(&list.method, &list.signed, &list.signature)
        != Some(true)
    {
        return Err(8);
    }
    Ok(list.serials.contains(&leaf.serial))
}

/// Список отзыва.
#[derive(Clone, Debug)]
pub struct Crl {
    issuer: Name,
    this_update: i64,
    next_update: Option<i64>,
    serials: Vec<Vec<u8>>,
    extensions: Vec<Extension>,
    method: Method,
    signed: Vec<u8>,
    signature: Vec<u8>,
}

/// Число из INTEGER без ведущего нуля.
fn number(body: &[u8]) -> Vec<u8> {
    match body.split_first() {
        Some((0, rest)) if !rest.is_empty() => rest.to_vec(),
        _ => body.to_vec(),
    }
}

impl Crl {
    /// Разбирает DER.
    #[must_use]
    pub fn parse(der: &[u8]) -> Option<Self> {
        let mut outer = Der::new(Der::new(der).expect(0x30)?);
        let tbs = outer.next().filter(|v| v.tag == 0x30)?;
        let method = Method::parse(outer.expect(0x30)?)?;
        let signature = outer.expect(3)?.get(1..)?.to_vec();
        let mut input = Der::new(tbs.body);
        input.optional(2);
        input.expect(0x30)?;
        let issuer = Name::parse(input.next()?.raw);
        let this_update = time(input.next()?)?;
        let next_update = matches!(input.peek(), Some(23 | 24))
            .then(|| input.next().and_then(time))
            .flatten();
        let serials = input
            .optional(0x30)
            .map(|list| {
                Der::new(list)
                    .filter_map(|v| Der::new(v.body).expect(2).map(number))
                    .collect()
            })
            .unwrap_or_default();
        let extensions = input
            .optional(0xa0)
            .and_then(|v| Der::new(v).expect(0x30))
            .map(extensions)
            .unwrap_or_default();
        Some(Self {
            issuer,
            this_update,
            next_update,
            serials,
            extensions,
            method,
            signed: tbs.raw.to_vec(),
            signature,
        })
    }

    /// Относится ли список к сертификату по IssuingDistributionPoint.
    fn covers(&self, leaf: &Cert) -> bool {
        let Some((.., body)) = self.extensions.iter().find(|(oid, ..)| oid == "2.5.29.28") else {
            return true;
        };
        let ca = leaf.basic().is_some_and(|(ca, _)| ca);
        for field in Der::new(Der::new(body).expect(0x30).unwrap_or_default()) {
            let on = field.body != [0];
            let fits = match field.tag {
                0xa0 => {
                    let known = leaf.crl_uris();
                    let mut uris = Der::new(field.body)
                        .expect(0xa0)
                        .map(general_names)
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|name| match name {
                            General::Uri(uri) => Some(uri),
                            _ => None,
                        })
                        .peekable();
                    uris.peek().is_none() || uris.any(|uri| known.contains(&uri))
                }
                0x81 => !(on && ca),
                0x82 => !on || ca,
                0x85 => !on,
                _ => true,
            };
            if !fits {
                return false;
            }
        }
        true
    }
}

/// Что сказал ответчик OCSP о сертификате.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
    /// В ответе нет этого сертификата.
    Missing,
    /// Срок ответа не начался или уже прошёл.
    Stale,
}

/// Ответ OCSP.
#[derive(Clone, Debug)]
pub struct Ocsp {
    method: Method,
    signed: Vec<u8>,
    signature: Vec<u8>,
    /// Имя или хеш ключа ответчика.
    responder: Result<Name, Vec<u8>>,
    certs: Vec<Cert>,
    singles: Vec<Single>,
    /// Когда подписан ответ.
    pub produced: i64,
}

/// Статус одного сертификата.
#[derive(Clone, Debug)]
struct Single {
    hash: String,
    name: Vec<u8>,
    key: Vec<u8>,
    serial: Vec<u8>,
    status: Status,
    this_update: i64,
    next_update: Option<i64>,
    extensions: Vec<Extension>,
}

/// Название статуса ответа: `trylater` и подобные.
const fn response_status(code: u8) -> &'static str {
    match code {
        1 => "malformedrequest",
        2 => "internalerror",
        3 => "trylater",
        5 => "sigrequired",
        6 => "unauthorized",
        _ => "(UNKNOWN)",
    }
}

impl Ocsp {
    /// Разбирает ответ.
    ///
    /// # Errors
    ///
    /// Название статуса ответчика или пусто, если ответ не разобран.
    pub fn parse(der: &[u8]) -> Result<Self, &'static str> {
        let mut input = Der::new(Der::new(der).expect(0x30).ok_or("")?);
        match input.expect(10).and_then(<[u8]>::first) {
            Some(0) => Self::basic(input.expect(0xa0).ok_or("")?).ok_or(""),
            Some(code) => Err(response_status(*code)),
            None => Err(""),
        }
    }

    fn basic(body: &[u8]) -> Option<Self> {
        let mut input = Der::new(Der::new(body).expect(0x30)?);
        input.expect(6)?;
        let mut outer = Der::new(Der::new(input.expect(4)?).expect(0x30)?);
        let tbs = outer.next().filter(|v| v.tag == 0x30)?;
        let method = Method::parse(outer.expect(0x30)?)?;
        let signature = outer.expect(3)?.get(1..)?.to_vec();
        let certs = outer
            .optional(0xa0)
            .and_then(|v| Der::new(v).expect(0x30))
            .map(|list| Der::new(list).filter_map(|v| Cert::parse(v.raw)).collect())
            .unwrap_or_default();
        let mut data = Der::new(tbs.body);
        data.optional(0xa0);
        let responder = data.next()?;
        let responder = if responder.tag == 0xa1 {
            Ok(Name::parse(responder.body))
        } else {
            Err(Der::new(responder.body).expect(4)?.to_vec())
        };
        let produced = time(data.next()?)?;
        let singles = Der::new(data.expect(0x30)?)
            .filter_map(|v| Single::parse(v.body))
            .collect();
        Some(Self {
            method,
            signed: tbs.raw.to_vec(),
            signature,
            responder,
            certs,
            singles,
            produced,
        })
    }

    fn single(&self, cert: &Cert, issuer: &Cert) -> Option<&Single> {
        let key = Der::new(Der::new(&issuer.spki).expect(0x30)?)
            .find(|v| v.tag == 3)?
            .body
            .get(1..)?;
        self.singles.iter().find(|single| {
            let hash = |bytes: &[u8]| match single.hash.as_str() {
                "1.3.14.3.2.26" => crypto::sha1(bytes),
                "2.16.840.1.101.3.4.2.1" => crypto::sha256(bytes),
                _ => Vec::new(),
            };
            single.serial == cert.serial
                && single.name == hash(&cert.issuer.der)
                && single.key == hash(key)
        })
    }

    /// Статус сертификата. Срок ответа проверяется с допуском пять минут,
    /// как в `openssl ocsp`.
    #[must_use]
    pub fn status(&self, cert: &Cert, issuer: &Cert, now: i64) -> Status {
        match self.single(cert, issuer) {
            None => Status::Missing,
            Some(single)
                if single.this_update > now + 300
                    || single
                        .next_update
                        .is_some_and(|at| at < now - 300 || at < single.this_update) =>
            {
                Status::Stale
            }
            Some(single) => single.status,
        }
    }

    /// Есть ли в ответе метки Certificate Transparency.
    #[must_use]
    pub fn has_sct(&self) -> bool {
        self.singles.iter().any(|single| {
            single
                .extensions
                .iter()
                .any(|(oid, ..)| oid == oid::OCSP_SCT)
        })
    }

    /// Верна ли подпись и имеет ли ответчик право отвечать за этого издателя
    /// (`OCSP_basic_verify`).
    #[must_use]
    pub fn trusted(&self, issuer: &Cert, pool: &[Cert], store: Store<'_>, now: i64) -> bool {
        let named = |cert: &&Cert| match &self.responder {
            Ok(name) => cert.subject.same(name),
            Err(hash) => Der::new(&cert.spki)
                .expect(0x30)
                .and_then(|body| Der::new(body).find(|v| v.tag == 3))
                .and_then(|key| key.body.get(1..))
                .is_some_and(|key| crypto::sha1(key) == *hash),
        };
        let Some(signer) = pool.iter().chain(&self.certs).find(named) else {
            return false;
        };
        if signer
            .key
            .verify(&self.method, &self.signed, &self.signature)
            != Some(true)
        {
            return false;
        }
        let all: Vec<Cert> = pool.iter().chain(&self.certs).cloned().collect();
        if verify(signer, &all, store, Purpose::Any, now).is_err() {
            return false;
        }
        let delegate = signer
            .purposes()
            .is_some_and(|list| list.iter().any(|oid| oid == "1.3.6.1.5.5.7.3.9"));
        signer.der == issuer.der
            || (signer.subject.same(&issuer.subject) && signer.spki == issuer.spki)
            || (delegate && issued(issuer, signer) && signer.signed_by(issuer) == Some(true))
    }
}

impl Single {
    fn parse(body: &[u8]) -> Option<Self> {
        let mut input = Der::new(body);
        let mut id = Der::new(input.expect(0x30)?);
        let hash = dotted(Der::new(id.expect(0x30)?).expect(6)?);
        let (name, key) = (id.expect(4)?.to_vec(), id.expect(4)?.to_vec());
        let serial = number(id.expect(2)?);
        let status = match input.next()?.tag {
            0x80 => Status::Good,
            0xa1 => Status::Revoked,
            _ => Status::Unknown,
        };
        let this_update = time(input.next()?)?;
        let mut next_update = None;
        let mut list = Vec::new();
        for field in input {
            if field.tag == 0xa0 {
                next_update = Der::new(field.body).next().and_then(time);
            } else if field.tag == 0xa1 {
                list = Der::new(field.body)
                    .expect(0x30)
                    .map(extensions)
                    .unwrap_or_default();
            }
        }
        Some(Self {
            hash,
            name,
            key,
            serial,
            status,
            this_update,
            next_update,
            extensions: list,
        })
    }
}

/// Значение DER с тегом.
fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = vec![tag];
    if let (Ok(short), true) = (u8::try_from(len), len < 0x80) {
        out.push(short);
    } else {
        let digits = BigUint::from(len).to_bytes_be();
        out.push(0x80 | u8::try_from(digits.len()).unwrap_or(0));
        out.extend(digits);
    }
    out.extend(body);
    out
}

/// Запрос OCSP о сертификате с идентификатором на SHA-1.
#[must_use]
pub fn ocsp_request(cert: &Cert, issuer: &Cert) -> Option<Vec<u8>> {
    let key = Der::new(Der::new(&issuer.spki).expect(0x30)?)
        .find(|v| v.tag == 3)?
        .body
        .get(1..)?;
    let mut serial = cert.serial.clone();
    if serial.first().is_some_and(|b| *b >= 0x80) {
        serial.insert(0, 0);
    }
    let id = [
        wrap(0x30, b"\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00"),
        wrap(4, &crypto::sha1(&cert.issuer.der)),
        wrap(4, &crypto::sha1(key)),
        wrap(2, &serial),
    ]
    .concat();
    let mut out = wrap(0x30, &id);
    for _ in 0..4 {
        out = wrap(0x30, &out);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_nested_sequences() {
        let root = ROOTS.list.iter().find(|(_, c)| c.self_signed()).unwrap();
        let request = ocsp_request(&root.1, &root.1).unwrap();
        // OCSPRequest → TBSRequest → requestList → Request → CertID.
        let mut body = request.as_slice();
        for _ in 0..5 {
            body = Der::new(body).expect(0x30).unwrap();
        }
        let mut id = Der::new(body);
        id.expect(0x30).unwrap();
        assert_eq!(id.expect(4).unwrap().len(), 20);
    }

    #[test]
    fn roots_trust_only_their_store() {
        let (mask, root) = ROOTS
            .list
            .iter()
            .find(|(mask, cert)| {
                *mask == 1 << 3 && cert.self_signed() && cert.not_after > 1_800_000_000
            })
            .unwrap();
        for index in 0..STORES.len() {
            let store = Store { index, extra: &[] };
            let got = verify(root, &[], store, Purpose::Any, 1_798_000_000);
            assert_eq!(got.is_ok(), mask >> index & 1 == 1);
        }
    }

    #[test]
    fn name_constraints() {
        let dns = |name: &str| General::Dns(name.to_owned());
        assert_eq!(within(&dns("a.lab.test"), &dns("lab.test")), Some(true));
        assert_eq!(within(&dns("xlab.test"), &dns("lab.test")), Some(false));
        let net = General::Ip(vec![10, 0, 0, 0, 255, 0, 0, 0]);
        assert_eq!(within(&General::Ip(vec![10, 1, 2, 3]), &net), Some(true));
        assert_eq!(within(&dns("lab.test"), &net), None);
    }
}
