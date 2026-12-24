//! Расширения, сессии и сертификаты сервера (`run_server_defaults` и
//! `certificate_info`).

use std::fmt::Write as _;
use std::time::Duration;

use net::dns::DnsCache;
use net::dnssec::{RecordData, RrType, query};
use tokio::time::timeout;

use super::protocols::ALPN;
use crate::ctx::{ClientAuth, Ctx, Proto, join_all, now};
use crate::data;
use crate::opts::Dns;
use crate::phone;
use crate::report::{Report, Sev, Style};
use crate::tls::client::{Attempt, Depth, Reply, Ticket, attempt, resume};
use crate::tls::crypto;
use crate::tls::hello::{Hello, alpn, ext, groups, sigalgs, u16s, vec8};
use crate::trust::{self, Ocsp, Purpose, Status, Store};
use crate::x509::{Cert, General, Key, ip_text, oid, stamp};

const INDENT: &str = "                              ";
const DAY: i64 = 86_400;

/// Каким ключом сервер подтверждает себя.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    RsaSign,
    RsaKey,
    Dsa,
    Dh,
    Ecdh,
    Ecdsa,
    Gost,
    EdDsa,
    MlDsa,
}

impl Kind {
    /// Шифры, которым нужен такой ключ.
    fn ciphers(self) -> &'static [u16] {
        data::list(match self {
            Self::RsaSign => "CERT_RSA_SIGN",
            Self::RsaKey => "CERT_RSA_KEY",
            Self::Dsa => "CERT_DSS",
            Self::Dh => "CERT_DH",
            Self::Ecdh => "CERT_ECDH",
            Self::Ecdsa => "CERT_ECDSA",
            Self::Gost => "CERT_GOST",
            Self::EdDsa | Self::MlDsa => "",
        })
    }

    /// Алгоритмы подписи TLS 1.3.
    const fn signatures(self) -> &'static [u16] {
        match self {
            Self::RsaSign => &[
                0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0809, 0x080a, 0x080b,
            ],
            Self::Ecdsa => &[0x0403, 0x0503, 0x0603, 0x0203],
            Self::EdDsa => &[0x0807, 0x0808],
            Self::MlDsa => &[0x0904, 0x0905, 0x0906],
            _ => &[],
        }
    }

    /// Тип по имени выбранного шифра.
    fn of(cipher: u16) -> Option<Self> {
        let name = data::cipher(cipher)?.rfc;
        let starts = |list: &[&str]| list.iter().any(|start| name.starts_with(start));
        Some(
            if starts(&["TLS_DHE_RSA_", "TLS_ECDHE_RSA_", "TLS_CECPQ1_RSA_"]) {
                Self::RsaSign
            } else if starts(&["TLS_RSA_", "SSL_"])
                || (name.starts_with("TLS_GOST") && name.contains("_RSA_"))
            {
                Self::RsaKey
            } else if name.starts_with("TLS_DHE_DSS_") {
                Self::Dsa
            } else if name.starts_with("TLS_DH_") {
                Self::Dh
            } else if name.starts_with("TLS_ECDH_") {
                Self::Ecdh
            } else if starts(&["TLS_ECDHE_ECDSA_", "TLS_CECPQ1_ECDSA_"]) {
                Self::Ecdsa
            } else if name.starts_with("TLS_GOST") {
                Self::Gost
            } else {
                return None;
            },
        )
    }
}

/// Удачный запрос сертификата.
struct Hit {
    /// Что спрашивали, после уточнения по ответу.
    ask: Vec<Kind>,
    kind: Option<Kind>,
    tls13: bool,
    reply: Reply,
}

/// Сертификат сервера и всё, что с ним пришло.
pub(crate) struct Host {
    pub(crate) cert: Cert,
    pub(crate) chain: Vec<Cert>,
    /// Место издателя в `chain`.
    issuer: Option<usize>,
    disordered: bool,
    staple: Option<Vec<u8>>,
    kinds: Vec<Kind>,
    /// Получен по запросу с SNI.
    sni: bool,
    version: u16,
    ask: Vec<Kind>,
    tls13: bool,
}

/// Расширение status_request с пустым запросом.
fn status_request() -> (u16, Vec<u8>) {
    (ext::STATUS, vec![1, 0, 0, 0, 0])
}

/// Запрос сертификата с заданными типами ключа (`get_server_certificate`).
async fn request(ctx: &Ctx, ask: &[Kind], versions: &[Proto], sni: bool) -> Option<Reply> {
    let mut list: Vec<u16> = ask.iter().flat_map(|k| k.ciphers()).copied().collect();
    list.push(0x00ff);
    for proto in versions.iter().filter(|p| ctx.facts.offers(**p)) {
        let mut hello = ctx
            .hello(proto.version(), &list)
            .with((ext::SCT, Vec::new()))
            .with(status_request());
        if !sni {
            hello.sni = None;
        }
        let answer = attempt(&ctx.ep, &hello, Depth::Full).await;
        if let Some(reply) = answer.reply.filter(|_| matches!(answer.code, 0 | 2)) {
            return Some(reply);
        }
    }
    None
}

/// Перебирает типы по одному: найденный тип исключается, остальные уходят в
/// следующий запрос.
async fn drain(ctx: &Ctx, mut asks: Vec<Vec<Kind>>) -> Vec<Option<Hit>> {
    const ORDER: [Proto; 4] = [Proto::Tls12, Proto::Tls11, Proto::Tls10, Proto::Ssl3];
    let mut hits = Vec::new();
    for slot in 0..asks.len() {
        let mut ask = asks
            .get_mut(slot)
            .map(std::mem::take)
            .filter(|ask| !ask.is_empty())
            .unwrap_or_default();
        if ask.is_empty() {
            hits.push(None);
            continue;
        }
        let Some(reply) = request(ctx, &ask, &ORDER, true).await else {
            hits.push(None);
            continue;
        };
        let kind = Kind::of(reply.cipher);
        if let Some(kind) = kind {
            let rest: Vec<Kind> = ask.iter().copied().filter(|k| *k != kind).collect();
            if let Some(next) = asks.get_mut(slot + 1).filter(|next| next.is_empty()) {
                *next = rest;
            }
            ask = vec![kind];
        }
        hits.push(Some(Hit {
            ask,
            kind,
            tls13: false,
            reply,
        }));
    }
    hits
}

/// Группы TLS 1.3, которые предлагает testssl.sh со штатным OpenSSL. X25519 в
/// списке нет, поэтому сервер с другим предпочтением присылает свои группы.
const NIST: [u16; 8] = [0x17, 0x18, 0x19, 0x1f, 0x20, 0x21, 0x0100, 0x0101];

/// ClientHello TLS 1.3 для запроса сертификата. Серверы только с TLS 1.3
/// testssl.sh опрашивает новым OpenSSL с обычным набором групп; он же нужен,
/// если группы NIST серверу не подошли.
fn modern_hello(ctx: &Ctx, wide: bool) -> Hello {
    let hello = ctx.hello(0x0304, ctx.list(Proto::Tls13));
    if wide || ctx.facts.only(Proto::Tls13) {
        hello
    } else {
        hello.with(groups(&NIST))
    }
}

/// Сертификаты TLS 1.3 по каждому типу ключа.
async fn modern_all(ctx: &Ctx) -> Vec<Hit> {
    let kinds = [Kind::RsaSign, Kind::Ecdsa, Kind::EdDsa, Kind::MlDsa];
    let mut hits = Vec::new();
    for wide in [false, true] {
        hits = join_all(kinds.map(|kind| modern(ctx, kind, wide))).await;
        if hits.iter().any(Option::is_some) || ctx.facts.only(Proto::Tls13) {
            break;
        }
    }
    hits.into_iter().flatten().collect()
}

/// Запрос сертификата TLS 1.3 по алгоритмам подписи.
async fn modern(ctx: &Ctx, kind: Kind, wide: bool) -> Option<Hit> {
    if !ctx.facts.offers(Proto::Tls13) {
        return None;
    }
    let hello = modern_hello(ctx, wide)
        .with((ext::SCT, Vec::new()))
        .with(status_request())
        .with(sigalgs(kind.signatures()));
    let answer = attempt(&ctx.ep, &hello, Depth::Full).await;
    let reply = answer.reply.filter(|_| answer.code == 0)?;
    Some(Hit {
        ask: vec![kind],
        kind: Some(kind),
        tls13: true,
        reply,
    })
}

impl Host {
    /// Разбирает цепочку из ответа (`extract_certificates`).
    fn new(hit: &Hit, sni: bool) -> Option<Self> {
        let mut certs = hit.reply.certs.iter().filter_map(|der| Cert::parse(der));
        let cert = certs.next()?;
        let chain: Vec<Cert> = certs.collect();
        let mut issuer = None;
        let mut disordered = false;
        let mut previous = &cert.issuer;
        for (index, upper) in chain.iter().enumerate() {
            if issuer.is_none() && upper.subject.rfc2253() == cert.issuer.rfc2253() {
                issuer = Some(index);
            }
            disordered |= upper.subject.rfc2253() != previous.rfc2253();
            previous = &upper.issuer;
        }
        Some(Self {
            chain,
            issuer,
            disordered,
            staple: hit.reply.staple.clone(),
            kinds: hit.kind.into_iter().collect(),
            sni,
            version: hit.reply.version,
            ask: hit.ask.clone(),
            tls13: hit.tls13,
            cert,
        })
    }
}

/// Имена DNS из SAN.
fn dns_names(cert: &Cert) -> Vec<String> {
    cert.alt_names()
        .into_iter()
        .filter_map(|name| match name {
            General::Dns(name) => Some(name),
            _ => None,
        })
        .collect()
}

fn word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Имя со звёздочкой в первой метке (`is_wildcard`).
fn is_wildcard(name: &str) -> bool {
    let tail = name.trim_start_matches(word);
    !name.starts_with("xn--")
        && tail
            .strip_prefix('*')
            .is_some_and(|rest| rest.chars().all(|c| word(c) || c == '.'))
}

/// Подходит ли имя под шаблон (`wildcard_match`).
fn wildcard_match(host: &str, pattern: &str) -> bool {
    let (host, pattern) = (host.to_ascii_uppercase(), pattern.to_ascii_uppercase());
    let Some((head, tail)) = pattern.split_once('*') else {
        return false;
    };
    host.len() >= pattern.len()
        && host
            .strip_prefix(head)
            .and_then(|rest| rest.strip_suffix(tail))
            .is_some_and(|middle| middle.chars().all(word))
}

/// Имена XMPP из otherName: `SRVName` и `XmppAddr`.
fn xmpp_match(cert: &Cert, host: &str) -> Option<bool> {
    let mut seen = false;
    let mut found = false;
    for name in cert.alt_names() {
        let General::Other(kind, value) = name else {
            continue;
        };
        let wanted = match kind.as_str() {
            "1.3.6.1.5.5.7.8.7" => format!("_xmpp-server.{host}"),
            "1.3.6.1.5.5.7.8.5" => host.to_owned(),
            _ => continue,
        };
        seen = true;
        let text = crate::x509::Der::new(&value)
            .next()
            .map_or(&[][..], |v| v.body);
        found |= String::from_utf8_lossy(text).eq_ignore_ascii_case(&wanted);
    }
    seen.then_some(found)
}

/// Сверяет имя узла с сертификатом (`compare_server_name_to_cert`): 1 SAN,
/// 2 шаблон в SAN, 4 CN, 8 шаблон в CN, 128 сертификат с шаблоном. Второе
/// значение показывает, есть ли в SAN имена DNS.
#[must_use]
pub fn name_match(node: &str, xmpp: Option<&str>, cert: &Cert) -> (u8, bool) {
    let host = xmpp.unwrap_or(node);
    let names = dns_names(cert);
    let mut has_dns = !names.is_empty();
    let mut code = u8::from(names.iter().any(|name| name.eq_ignore_ascii_case(host)));
    if code == 0 {
        let same = |name: &General| matches!(name, General::Ip(ip) if ip_text(ip).eq_ignore_ascii_case(host));
        code = u8::from(cert.alt_names().iter().any(same));
    }
    if code == 0
        && xmpp.is_some()
        && let Some(found) = xmpp_match(cert, host)
    {
        has_dns = true;
        code = u8::from(found);
    }
    let mut wildcard = 0;
    if code == 0 {
        for name in names.iter().filter(|name| is_wildcard(name)) {
            wildcard = 128;
            if wildcard_match(host, name) {
                code = 2;
                break;
            }
        }
    }
    for cn in cert.subject.awk("CN") {
        if cn.chars().any(|c| !(word(c) || c == '.' || c == '*')) {
            continue;
        }
        if cn.eq_ignore_ascii_case(host) {
            code = code & 3 | 4;
            break;
        }
        if is_wildcard(&cn) {
            wildcard = 128;
            if wildcard_match(host, &cn) {
                code = code & 3 | 8;
            }
        }
    }
    (code | wildcard, has_dns)
}

/// Название расширения, как его печатает testssl.sh.
fn extension_name(kind: u16) -> &'static str {
    match kind {
        0 => "server name",
        1 => "max fragment length",
        2 => "client certificate URL",
        3 => "trusted CA keys",
        4 => "truncated HMAC",
        5 => "status request",
        6 => "user mapping",
        7 => "client authz",
        8 => "server authz",
        9 => "cert type",
        10 => "supported_groups",
        11 => "EC point formats",
        12 => "SRP",
        13 => "signature algorithms",
        14 => "use SRTP",
        15 => "heartbeat",
        16 => "application layer protocol negotiation",
        17 => "certificate status version 2",
        18 => "signed certificate timestamps",
        19 => "client certificate type",
        20 => "server certificate type",
        21 => "TLS padding",
        22 => "encrypt-then-mac",
        23 => "extended master secret",
        24 => "token binding",
        25 => "cached info",
        27 => "compress_certificate",
        35 => "session ticket",
        40 | 51 => "key share",
        41 => "pre-shared key",
        42 => "early data",
        43 => "supported versions",
        44 => "cookie",
        45 => "psk key exchange modes",
        46 => "ticket early data info",
        47 => "certificate authorities",
        48 => "oid filters",
        49 => "post handshake auth",
        50 => "signature algorithms cert",
        52 => "transparency info ",
        58 => "ticket request ",
        0x3374 => "next protocol",
        0xff01 => "renegotiation info",
        _ => "unrecognized extension",
    }
}

/// Сертификаты сервера, один сбор на все разделы.
#[derive(Default)]
pub(crate) struct Survey {
    pub(crate) hosts: Vec<Host>,
    /// Первый сертификат, полученный без SNI.
    bare: Option<Cert>,
    extensions: Vec<u16>,
    session_id: bool,
}

/// Дополняет упорядоченный список расширений.
fn merge(extensions: &mut Vec<u16>, reply: &Reply) {
    for (kind, _) in &reply.extensions {
        if !extensions.contains(kind) {
            extensions.push(*kind);
        }
    }
    extensions.sort_unstable();
}

impl Ctx {
    /// Сертификаты сервера по всем типам ключей.
    pub(crate) async fn survey(&self) -> &Survey {
        self.survey.get_or_init(|| survey(self)).await
    }
}

impl Survey {
    fn note(&mut self, reply: &Reply) {
        merge(&mut self.extensions, reply);
        self.session_id |= reply.version <= 0x0303 && !reply.session_id.is_empty();
    }

    /// Добавляет сертификат или отмечает ещё один тип у известного.
    fn add(&mut self, ctx: &Ctx, hit: &Hit, bare: bool) {
        let Some(host) = Host::new(hit, !bare && ctx.ep.server_name().is_some()) else {
            return;
        };
        if bare && self.bare.is_none() {
            self.bare = Some(host.cert.clone());
        }
        if let Some(known) = self.hosts.iter_mut().find(|h| h.cert.der == host.cert.der) {
            known.kinds.extend(hit.kind);
            return;
        }
        // Сертификат по умолчанию другого сайта на том же адресе не нужен.
        if bare && let Some(first) = self.hosts.first() {
            let (code, _) = name_match(&ctx.node, ctx.opts.xmpp_host.as_deref(), &host.cert);
            let upper = |list: Vec<String>| -> Vec<String> {
                list.iter().map(|name| name.to_uppercase()).collect()
            };
            let same_cn = upper(host.cert.subject.awk("CN")) == upper(first.cert.subject.awk("CN"));
            let (ours, theirs) = (upper(dns_names(&host.cert)), upper(dns_names(&first.cert)));
            let shared = ours == theirs || ours.iter().any(|name| theirs.contains(name));
            if code & 127 == 0 && !(same_cn && shared) {
                return;
            }
        }
        self.hosts.push(host);
    }
}

/// Опрашивает сервер по всем типам ключей.
async fn survey(ctx: &Ctx) -> Survey {
    let mut found = Survey::default();
    for reply in ctx.facts.attempts.iter().filter_map(|a| a.reply.as_ref()) {
        found.session_id |= reply.version <= 0x0303 && !reply.session_id.is_empty();
    }
    if ctx.facts.only(Proto::Ssl2) {
        if let crate::tls::sslv2::Ssl2::Offered { cert, .. } = &ctx.facts.ssl2 {
            let hit = Hit {
                ask: vec![Kind::RsaKey],
                kind: Some(Kind::RsaKey),
                tls13: false,
                reply: Reply {
                    version: 0x0200,
                    certs: vec![cert.clone()],
                    ..Reply::default()
                },
            };
            found.add(ctx, &hit, false);
        }
        return found;
    }
    let mut others = vec![
        vec![Kind::Dsa, Kind::Dh, Kind::Ecdh, Kind::Ecdsa, Kind::Gost],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ];
    if ctx.facts.size_limit_bug
        && let [first, _, _, fourth, _] = others.as_mut_slice()
    {
        *fourth = first.split_off(3);
    }
    let (rsa, rest, new) = tokio::join!(
        drain(ctx, vec![vec![Kind::RsaSign, Kind::RsaKey], Vec::new()]),
        drain(ctx, others),
        modern_all(ctx),
    );
    let old: Vec<Hit> = rsa.into_iter().chain(rest).flatten().collect();
    let hits: Vec<Hit> = old.into_iter().chain(new).collect();
    for hit in &hits {
        found.note(&hit.reply);
        found.add(ctx, hit, false);
    }
    // Те же запросы по TLS 1.1 без SNI показывают сертификат по умолчанию.
    let bare = join_all(hits.iter().filter(|hit| !hit.tls13).map(|hit| async move {
        let reply = request(ctx, &hit.ask, &[Proto::Tls11], false).await?;
        Some(Hit {
            kind: Kind::of(reply.cipher),
            ask: hit.ask.clone(),
            tls13: false,
            reply,
        })
    }))
    .await;
    for hit in bare.iter().flatten() {
        found.session_id |= !hit.reply.session_id.is_empty();
        found.add(ctx, hit, true);
    }
    if found.bare.is_none() && ctx.ep.server_name().is_some() && !found.hosts.is_empty() {
        found.bare = default_cert(ctx).await;
    }
    found
}

/// Сертификат, который сервер выдаёт без SNI по обычному запросу.
async fn default_cert(ctx: &Ctx) -> Option<Cert> {
    const MIXED: [u16; 31] = [
        0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028,
        0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d,
        0x009c, 0x1302, 0x1303, 0x1301, 0x1304, 0x1305, 0x003d, 0x003c, 0x0035,
    ];
    let mut hello = if ctx.facts.offers(Proto::Tls13) {
        ctx.hello(0x0304, &[&MIXED[..], &[0x002f, 0x00ff]].concat())
    } else {
        let best = ctx.facts.best()?;
        ctx.hello(best.version(), data::list("OPENSSL_DEFAULT"))
    };
    hello.sni = None;
    let answer = attempt(&ctx.ep, &hello, Depth::Full).await;
    Cert::parse(answer.reply?.certs.first()?)
}

/// Расширения ServerHello на запрос с редкими расширениями
/// (`determine_tls_extensions`).
async fn rare_extensions(ctx: &Ctx) -> Option<Reply> {
    let mut first = data::list("EXTENSIONS_CBC").to_vec();
    first.push(0x00ff);
    for list in [&first[..], ctx.facts.tls12_list] {
        let mut hello = ctx
            .hello(0x0303, list)
            .with((1, vec![2]))
            .with((2, Vec::new()))
            .with((4, Vec::new()))
            .with((ext::SCT, Vec::new()))
            .with((22, Vec::new()))
            .with((ext::EMS, Vec::new()));
        if ctx.opts.starttls.is_none() {
            hello = hello.with(alpn(&ALPN));
        }
        let Attempt { code, reply, .. } = attempt(&ctx.ep, &hello, Depth::Hello).await;
        if matches!(code, 0 | 2) {
            return reply;
        }
    }
    None
}

/// Методы сжатия сертификата TLS 1.3 (`determine_cert_compression`).
async fn cert_compression(ctx: &Ctx) -> (String, Option<Reply>) {
    let mut left: Vec<u16> = vec![1, 2, 3];
    let mut methods = Vec::new();
    let mut first = None;
    while !left.is_empty() {
        let hello = modern_hello(ctx, true).with((ext::COMPRESS_CERT, vec8(&u16s(&left))));
        let answer = attempt(&ctx.ep, &hello, Depth::Full).await;
        let Some(reply) = answer.reply.filter(|_| answer.code == 0) else {
            return (String::new(), None);
        };
        let Some(method) = reply.cert_compression.filter(|m| left.contains(m)) else {
            break;
        };
        left.retain(|m| *m != method);
        methods.push(match method {
            1 => "1/zlib",
            2 => "2/brotli",
            _ => "3/zstd",
        });
        first.get_or_insert(reply);
    }
    if methods.is_empty() {
        ("none".to_owned(), None)
    } else {
        (methods.join(" "), first)
    }
}

/// Чем закончилась попытка возобновить сессию.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resumption {
    Yes,
    No,
    /// Нужен сертификат клиента.
    ClientAuth,
    /// Соединение не открылось.
    Connect,
}

/// Сессия, которую сервер готов возобновить: билет или идентификатор.
async fn session(ctx: &Ctx, proto: Proto, by_id: bool) -> Result<Option<Ticket>, ()> {
    let hello = session_hello(ctx, proto, by_id);
    let mut client = crate::tls::client::connect(&ctx.ep, &hello, ctx.identity.as_ref())
        .await
        .map_err(|_| ())?;
    if proto == Proto::Tls13 && client.tickets.is_empty() {
        let _ = client.send(ctx.request("identity", "").as_bytes()).await;
        while client.tickets.is_empty() {
            match timeout(Duration::from_secs(2), client.recv()).await {
                Ok(Ok(_)) => {}
                _ => break,
            }
        }
    }
    let ticket = client.tickets.first().cloned();
    client.close().await;
    Ok(ticket)
}

fn session_hello(ctx: &Ctx, proto: Proto, by_id: bool) -> Hello {
    let mut hello = ctx.session_hello(proto);
    if by_id && proto != Proto::Tls13 {
        hello.omit.push(ext::TICKET);
    }
    hello
}

/// Проверяет возобновление (`sub_session_resumption`).
async fn resumption(ctx: &Ctx, proto: Proto, by_id: bool) -> Resumption {
    if ctx.facts.client_auth == ClientAuth::Required && ctx.identity.is_none() {
        return Resumption::ClientAuth;
    }
    let mut ticket = match session(ctx, proto, by_id).await {
        Ok(Some(ticket)) => ticket,
        Ok(None) => return Resumption::No,
        Err(()) => return Resumption::Connect,
    };
    if proto != Proto::Tls13 {
        if by_id {
            ticket.ticket.clear();
        }
        if ticket.ticket.is_empty() && ticket.session_id.is_empty() {
            return Resumption::No;
        }
    }
    let hello = session_hello(ctx, proto, by_id);
    match resume(&ctx.ep, &hello, &ticket, None).await {
        Ok(client) => {
            let resumed = client.resumed;
            client.close().await;
            if resumed {
                Resumption::Yes
            } else {
                Resumption::No
            }
        }
        Err(_) => Resumption::Connect,
    }
}

/// Насколько часы сервера расходятся с местными: по первым четырём байтам
/// случайного значения (`tls_time`).
async fn clock(ctx: &Ctx) -> Option<i64> {
    for proto in [Proto::Tls10, Proto::Tls12, Proto::Tls11, Proto::Ssl3] {
        if !ctx.facts.offers(proto) {
            continue;
        }
        let hello = ctx.hello(proto.version(), ctx.list(proto));
        let at = now();
        let answer = attempt(&ctx.ep, &hello, Depth::Hello).await;
        if let Some(reply) = answer.reply
            && let Some(bytes) = reply.random.first_chunk::<4>()
        {
            return Some(i64::from(u32::from_be_bytes(*bytes)) - at);
        }
    }
    // Стенды только с TLS 1.3 времени не выдают: значение всегда случайное.
    ctx.facts.offers(Proto::Tls13).then_some(i64::MAX)
}

/// Раздел «Testing server defaults».
pub async fn run(ctx: &Ctx) -> Report {
    let legacy = ctx.facts.offered().find(|proto| *proto != Proto::Tls13);
    let proto = legacy.or_else(|| ctx.facts.best());
    let tls13 = ctx.facts.offers(Proto::Tls13);
    let (found, rare, compression, hint, skew) = tokio::join!(
        ctx.survey(),
        rare_extensions(ctx),
        async {
            if tls13 {
                cert_compression(ctx).await
            } else {
                (String::new(), None)
            }
        },
        async {
            match proto {
                Some(proto) => session(ctx, proto, false).await.ok().flatten(),
                None => None,
            }
        },
        clock(ctx),
    );
    let mut extensions = found.extensions.clone();
    let mut session_id = found.session_id;
    for reply in rare.iter().chain(&compression.1) {
        merge(&mut extensions, reply);
        session_id |= reply.version <= 0x0303 && !reply.session_id.is_empty();
    }
    let lifetime = hint.as_ref().map(|t| t.lifetime).filter(|n| *n > 0);
    // OpenSSL показывает идентификатор и у сессии, полученной по билету.
    session_id |= hint
        .as_ref()
        .is_some_and(|t| !t.ticket.is_empty() || !t.session_id.is_empty());
    let (by_ticket, by_id) = tokio::join!(
        async {
            match proto {
                Some(proto) if lifetime.is_some() => resumption(ctx, proto, false).await,
                _ => Resumption::No,
            }
        },
        async {
            match proto {
                Some(proto) if session_id => resumption(ctx, proto, true).await,
                _ => Resumption::No,
            }
        },
    );
    let count = found.hosts.len();
    let mut sources = Vec::new();
    for host in &found.hosts {
        let (source, reply) = transparency(ctx, host, count, &extensions).await;
        sources.push(source);
        if let Some(reply) = reply {
            merge(&mut extensions, &reply);
        }
    }

    let mut r = Report::default();
    r.out("\n");
    r.headline(" Testing server defaults (Server Hello) ");
    r.out("\n\n");
    print_extensions(&mut r, &extensions);
    print_sessions(&mut r, lifetime, session_id, by_ticket, by_id);
    print_clock(&mut r, skew);
    if tls13 {
        r.bold(" Certificate Compression      ");
        r.outln(&compression.0);
        r.fileout("certificate_compression", Sev::Info, &compression.0);
    } else {
        r.fileout("cert_compression", Sev::Info, "N/A");
    }
    print_client_auth(&mut r, ctx);
    if count == 0 {
        r.out("\n");
        r.prln(
            Style::Magenta,
            "Client problem: No server certificate could be retrieved. Thus we can't continue with \"server defaults\".",
        );
        r.out("\n");
    }
    r.fileout("cert_numbers", Sev::Info, count.to_string());
    for (index, (host, transparency)) in found.hosts.iter().zip(sources).enumerate() {
        let mut card = Card {
            ctx,
            host,
            transparency,
            bare: found.bare.as_ref(),
            number: index + 1,
            total: count,
            r: Report::default(),
            store: None,
        };
        card.print().await;
        r.append(card.r);
    }
    r
}

/// Откуда берутся метки Certificate Transparency.
async fn transparency(
    ctx: &Ctx,
    host: &Host,
    count: usize,
    extensions: &[u16],
) -> (&'static str, Option<Reply>) {
    if host.cert.extension(oid::SCT).is_some() {
        return ("certificate extension", None);
    }
    let staple = host.staple.as_deref().and_then(|der| Ocsp::parse(der).ok());
    if staple.is_some_and(|ocsp| ocsp.has_sct()) {
        return ("OCSP extension", None);
    }
    if count == 1 && extensions.contains(&ext::SCT) {
        return ("TLS extension", None);
    }
    if count > 1 {
        let mut hello = if host.tls13 {
            let signatures = host.ask.first().map_or(&[][..], |kind| kind.signatures());
            modern_hello(ctx, true).with(sigalgs(signatures))
        } else {
            let mut list: Vec<u16> = host.ask.iter().flat_map(|k| k.ciphers()).copied().collect();
            list.push(0x00ff);
            ctx.hello(host.version, &list)
        }
        .with((ext::SCT, Vec::new()));
        if !host.sni {
            hello.sni = None;
        }
        let answer = attempt(&ctx.ep, &hello, Depth::Full).await;
        if let Some(reply) = answer.reply.filter(|_| matches!(answer.code, 0 | 2))
            && reply.extension(ext::SCT).is_some()
        {
            return ("TLS extension", Some(reply));
        }
    }
    if ctx.service != "HTTP" && ctx.facts.client_auth != ClientAuth::Required {
        ("N/A", None)
    } else {
        ("--", None)
    }
}

fn print_extensions(r: &mut Report, extensions: &[u16]) {
    r.bold(" TLS extensions (standard)    ");
    if extensions.is_empty() {
        r.outln("(none)");
        r.fileout("TLS_extensions", Sev::Info, "(none)");
        return;
    }
    let list: Vec<String> = extensions
        .iter()
        .map(|kind| format!("\"{}/#{kind}\"", extension_name(*kind)))
        .collect();
    r.fileout("TLS_extensions", Sev::Info, list.join(" "));
    // Пробелы внутри имени не место для переноса.
    let glued: Vec<String> = list.iter().map(|name| name.replace(' ', "{")).collect();
    let text = r.wrap(&glued.join(" "), INDENT).replace('{', " ");
    r.outln(text);
}

fn print_sessions(
    r: &mut Report,
    lifetime: Option<u32>,
    session_id: bool,
    by_ticket: Resumption,
    by_id: Resumption,
) {
    r.bold(" Session Ticket RFC 5077 hint ");
    let id = "TLS_session_ticket";
    match lifetime {
        None => {
            r.outln("no -- no lifetime advertised");
            r.fileout(id, Sev::Info, "no -- no lifetime advertised");
        }
        Some(seconds) => {
            r.out(format!("{seconds} seconds"));
            if seconds > 86_400 {
                r.prln(
                    Style::Low,
                    " but: FS requires session ticket keys to be rotated < daily !",
                );
                r.fileout(
                    id,
                    Sev::Low,
                    format!("valid for {seconds} seconds (>daily)"),
                );
            } else {
                r.outln(", session tickets keys seems to be rotated < daily");
                r.fileout(
                    id,
                    Sev::Info,
                    format!("valid for {seconds} seconds only (<daily)"),
                );
            }
        }
    }
    let answer = if session_id { "yes" } else { "no" };
    r.bold(" SSL Session ID support       ");
    r.outln(answer);
    r.fileout("SSL_sessionID_support", Sev::Info, answer);
    r.bold(" Session Resumption           ");
    let id = "sessionresumption_ticket";
    match by_ticket {
        Resumption::Yes => {
            r.out("Tickets: yes, ");
            r.fileout(id, Sev::Info, "supported");
        }
        Resumption::No => {
            r.out("Tickets no, ");
            r.fileout(id, Sev::Info, "not supported");
        }
        Resumption::ClientAuth => {
            r.pr(
                Style::Warning,
                "Client Auth: Ticket resumption test not supported / ",
            );
            r.fileout(
                id,
                Sev::Warn,
                "check couldn't be performed because of client authentication",
            );
        }
        Resumption::Connect => {
            r.pr(
                Style::Warning,
                "Connect problem: Ticket resumption test not possible / ",
            );
            r.fileout(id, Sev::Warn, "check failed because of connect problem");
        }
    }
    let id = "sessionresumption_ID";
    if !session_id {
        r.outln("ID: no");
        r.fileout(id, Sev::Info, "No Session ID, no resumption");
        return;
    }
    match by_id {
        Resumption::Yes => {
            r.outln("ID: yes");
            r.fileout(id, Sev::Info, "supported");
        }
        Resumption::No => {
            r.outln("ID: no");
            r.fileout(id, Sev::Info, "not supported");
        }
        Resumption::ClientAuth => {
            r.prln(
                Style::Warning,
                "Client Auth: ID resumption test not supported",
            );
            r.fileout(
                id,
                Sev::Warn,
                "check couldn't be performed because of client authentication",
            );
        }
        Resumption::Connect => {
            r.prln(Style::Warning, "ID resumption test failed");
            r.fileout(id, Sev::Warn, "check failed because of connect problem");
        }
    }
}

fn print_clock(r: &mut Report, skew: Option<i64>) {
    r.bold(" TLS clock skew");
    r.out("               ");
    let id = "TLS_timestamp";
    match skew {
        None => {
            r.outln("SSLv3 through TLS 1.2 didn't return a timestamp");
            r.fileout(id, Sev::Info, "None returned by SSLv3 through TLSv1.2");
        }
        Some(skew) if skew.to_string().len() > 5 => {
            r.outln("Random values, no fingerprinting possible ");
            r.fileout(id, Sev::Info, "random");
        }
        Some(skew) => {
            let text = if skew > 0 {
                format!("+{skew}")
            } else {
                skew.to_string()
            };
            r.outln(format!("{text} sec from localtime"));
            r.fileout(
                id,
                Sev::Info,
                format!("off by {text} seconds from your localtime"),
            );
        }
    }
}

fn print_client_auth(r: &mut Report, ctx: &Ctx) {
    let text = match ctx.facts.client_auth {
        ClientAuth::None => "none",
        ClientAuth::Optional => "optional",
        ClientAuth::Required => "required",
    };
    r.bold(" Client Authentication        ");
    r.outln(text);
    r.fileout("clientAuth", Sev::Info, text);
    if ctx.facts.client_auth == ClientAuth::None {
        return;
    }
    r.bold(" CA List for Client Auth      ");
    let id = "clientAuth_CA_list";
    let names: Vec<String> = ctx
        .facts
        .authorities
        .iter()
        .map(|der| crate::x509::Name::parse(der).rfc2253())
        .collect();
    match names.as_slice() {
        [] => {
            r.outln("empty");
            r.fileout(id, Sev::Info, "empty");
        }
        [name] => {
            r.outln(name);
            r.fileout(id, Sev::Info, name);
        }
        names => {
            r.outln(names.join(&format!("\n{INDENT}")));
            for (index, name) in names.iter().enumerate() {
                r.fileout(format!("{id} #{}", index + 1), Sev::Info, name);
            }
        }
    }
}

/// Печать одного сертификата (`certificate_info`).
struct Card<'a> {
    ctx: &'a Ctx,
    host: &'a Host,
    transparency: &'static str,
    bare: Option<&'a Cert>,
    number: usize,
    total: usize,
    r: Report,
    /// Первое хранилище, которое доверяет цепочке.
    store: Option<usize>,
}

impl Card<'_> {
    fn id(&self, id: &str) -> String {
        if self.total > 1 {
            format!("{id} <hostCert#{}>", self.number)
        } else {
            id.to_owned()
        }
    }

    fn file(&mut self, id: &str, severity: Sev, finding: impl AsRef<str>) {
        let id = self.id(id);
        self.r.fileout(id, severity, finding);
    }

    /// Заголовок строки с отступом.
    fn label(&mut self, text: &str) {
        if self.total > 1 {
            self.r.out("  ");
        }
        self.r.bold(text);
    }

    /// Отступ строк продолжения.
    fn spaces(&self) -> String {
        " ".repeat(if self.total > 1 { 32 } else { 30 })
    }

    fn is_http(&self) -> bool {
        self.ctx.service == "HTTP" || self.ctx.opts.assume_http
    }

    async fn print(&mut self) {
        if self.total > 1 {
            if self.number == 1 {
                self.r.out("\n");
            }
            self.r.out("  ");
            self.r
                .headline(format!("Server Certificate #{}", self.number));
            if !self.host.sni {
                self.r
                    .pr(Style::Underline, " (in response to request w/o SNI)");
            }
            self.r.out("\n");
        }
        self.signature();
        self.key();
        self.usage();
        self.identity();
        self.names();
        self.chain();
        self.policy();
        let expired = self.validity();
        self.visibility();
        if self.ctx.opts.phone_out {
            self.pwned().await;
        }
        self.revocation(expired).await;
        self.caa().await;
        self.provided();
        self.issuer();
        self.intermediates();
    }

    fn signature(&mut self) {
        self.label(" Signature Algorithm          ");
        let id = "cert_signatureAlgorithm";
        let method = &self.host.cert.method;
        let name = method.name();
        let hash = method.hash_name();
        let family = if name == "rsassaPss" {
            "RSASSA-PSS"
        } else if name.contains("RSA") && !name.starts_with("md") {
            "RSA"
        } else if name.starts_with("ecdsa") {
            "ECDSA"
        } else if name.starts_with("dsa") {
            "DSA"
        } else {
            ""
        };
        let text = match family {
            "RSA" => format!("{} with RSA", hash.to_uppercase()),
            _ => format!("{family} with {}", hash.to_uppercase()),
        };
        if ["Ed25519", "Ed448"].contains(&name.as_str())
            || name.starts_with("ML-DSA")
            || name.starts_with("SLH-DSA")
        {
            self.r.prln(Style::Good, &name);
            self.file(id, Sev::Ok, &name);
            return;
        }
        if let Some(digest) = ["MD2", "MD4", "MD5"]
            .into_iter()
            .find(|digest| name.to_uppercase().starts_with(digest))
        {
            self.r.prln(Style::Critical, digest);
            self.file(id, Sev::Critical, digest);
            if digest != "MD4" {
                self.r
                    .grade
                    .cap('F', format!("Supports a insecure signature ({digest})"));
            }
            return;
        }
        match (family, hash) {
            ("", _) => {
                self.r.out(format!("{name} ("));
                self.r.pr(
                    Style::Warning,
                    "FIXME: can't tell whether this is good or not",
                );
                self.r.outln(")");
                self.file(id, Sev::Debug, &name);
            }
            (_, "sha1") => {
                self.r.pr(Style::Medium, &text);
                if family == "RSA" && self.is_http() {
                    self.r.out(" -- besides: users will receive a ");
                    self.r.pr(Style::High, "strong browser WARNING");
                }
                self.r.out("\n");
                self.file(id, Sev::Medium, &text);
                self.r.grade.cap('T', "Uses SHA1 algorithm");
            }
            (_, "sha224") => {
                self.r.outln(&text);
                self.file(id, Sev::Info, &text);
            }
            (_, "sha256" | "sha384" | "sha512") => {
                self.r.prln(Style::Good, &text);
                self.file(id, Sev::Ok, &text);
            }
            _ => {
                self.r.out(&text);
                self.r.prln(Style::Warning, " (Unknown hash algorithm)");
                self.file(id, Sev::Debug, &text);
            }
        }
    }

    fn key(&mut self) {
        self.label(" Server key size              ");
        let id = "cert_keySize";
        let cert = &self.host.cert;
        let name = cert.key_name();
        let Some(size) = cert.key_size() else {
            self.r.outln("(couldn't determine)");
            self.file(id, Sev::Warn, "cannot be determined");
            return;
        };
        let has = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
        let short = if has(&["RSA", "rsa"]) {
            "RSA"
        } else if has(&["ecdsa", "ecPublicKey"]) {
            "EC"
        } else if has(&["Ed25519", "Ed448"]) {
            "EdDSA"
        } else if has(&["ML-DSA"]) {
            "ML-DSA"
        } else if has(&["SLH-DSA"]) {
            "SLH-DSA"
        } else if has(&["DSA", "dsa"]) {
            "DSA"
        } else if has(&["GOST", "gost"]) {
            "GOST"
        } else if has(&["dh", "DH"]) {
            "DH"
        } else {
            self.r.pr(Style::Magenta, format!("don't know {name} "));
            ""
        };
        let (severity, mut finding) = if matches!(short, "EdDSA" | "ML-DSA") {
            self.r.pr(Style::Good, &name);
            (Sev::Ok, format!("{short} {name}"))
        } else if matches!(short, "EC" | "RSA" | "DSA" | "DH") {
            self.r.out(format!("{short} "));
            let limits = if short == "EC" {
                [110, 123, 163, 224, 533]
            } else {
                [512, 768, 1024, 2048, 4096]
            };
            let step = limits.iter().position(|limit| size <= *limit);
            let finding = format!("{short} {size} bits");
            match step {
                Some(3) => self.r.out(format!("{size} bits")),
                Some(step) => {
                    let style = [
                        Style::Critical,
                        Style::High,
                        Style::Medium,
                        Style::Plain,
                        Style::Good,
                    ]
                    .get(step)
                    .copied()
                    .unwrap_or(Style::Plain);
                    self.r.pr(style, size.to_string());
                    self.r.out(" bits");
                }
                None if short == "EC" => self
                    .r
                    .out(format!("keysize: {size} (not expected, FIXME) bits")),
                None => {
                    self.r
                        .pr(Style::Warning, format!("weird key size: {size} bits"));
                    self.r.out(" (could cause compatibility problems)");
                }
            }
            match step {
                Some(0) => (Sev::Critical, finding),
                Some(1) => (Sev::High, finding),
                Some(2) => (Sev::Medium, finding),
                Some(3) => (Sev::Info, finding),
                Some(_) => (Sev::Ok, finding),
                None if short == "EC" => (Sev::Debug, format!(" {finding} (not expected)")),
                None => (Sev::Warn, format!("{finding} (Odd)")),
            }
        } else {
            self.r.out(format!("{short} {name} + {size} bits ("));
            self.r.pr(
                Style::Warning,
                "FIXME: can't tell whether this is good or not",
            );
            self.r.out(")");
            (
                Sev::Warn,
                format!("Server keys {size} bits, unknown public key algorithm {name}"),
            )
        };
        if matches!(short, "EC" | "RSA" | "DSA" | "DH" | "EdDSA" | "ML-DSA") {
            self.r.grade.key_strength(short, size);
        }
        let severity = self.key_details(severity, &mut finding);
        self.r.out("\n");
        self.file(id, severity, finding);
    }

    /// Показатель RSA, кривая или известное простое число.
    fn key_details(&mut self, mut severity: Sev, finding: &mut String) -> Sev {
        match &self.host.cert.key {
            Key::Rsa { exponent, .. } => {
                let text = num_bigint::BigUint::from_bytes_be(exponent).to_string();
                if text == "1" {
                    self.r.out(" (exponent is ");
                    self.r.pr(Style::Critical, &text);
                    self.r.out(")");
                    severity = Sev::Critical;
                    self.r.grade.cap('F', "RSA certificate uses exponent of 1");
                } else {
                    self.r.out(format!(" (exponent is {text})"));
                }
                let _ = write!(finding, " (exponent is {text})");
            }
            key @ Key::Ec { .. } => {
                let curve = key.curve();
                if !curve.is_empty() {
                    self.r.out(format!(" (curve {curve})"));
                    let _ = write!(finding, " (curve {curve})");
                }
            }
            Key::Dh { p, .. } => {
                if let Some(name) = data::common_prime(p) {
                    self.r.out(format!(" ({name})"));
                    let _ = write!(finding, " ({name})");
                }
            }
            _ => {}
        }
        severity
    }

    fn usage(&mut self) {
        self.label(" Server key usage             ");
        let id = "cert_keyUsage";
        let usage = self.host.cert.key_usage_text();
        if usage.is_empty() {
            self.r.outln("--");
            self.file(id, Sev::Info, "No server key usage information");
        } else {
            self.r.outln(&usage);
            let kinds = &self.host.kinds;
            let any = |list: &[Kind]| kinds.iter().any(|kind| list.contains(kind));
            let wrong = [
                (
                    any(&[Kind::RsaSign, Kind::Dsa, Kind::Ecdsa, Kind::EdDsa])
                        && !usage.contains("Digital Signature"),
                    "digital signatures",
                ),
                (
                    any(&[Kind::RsaKey]) && !usage.contains("Key Encipherment"),
                    "key encipherment",
                ),
                (
                    any(&[Kind::Dh, Kind::Ecdh]) && !usage.contains("Key Agreement"),
                    "key agreement",
                ),
            ];
            for (_, what) in wrong.iter().filter(|(bad, _)| *bad) {
                self.wrong_use(id, what, &usage);
            }
            if wrong.iter().all(|(bad, _)| !bad) {
                self.file(id, Sev::Info, &usage);
            }
        }
        self.label(" Server extended key usage    ");
        let id = "cert_extKeyUsage";
        let usage = self.host.cert.purposes_text();
        if usage.is_empty() {
            self.r.outln("--");
            self.file(id, Sev::Info, "No server extended key usage information");
        } else {
            self.r.outln(&usage);
            if usage.contains("TLS Web Server Authentication")
                || usage.contains("Any Extended Key Usage")
            {
                self.file(id, Sev::Info, &usage);
            } else {
                self.wrong_use(id, "TLS Web Server Authentication", &usage);
            }
        }
    }

    fn wrong_use(&mut self, id: &str, what: &str, usage: &str) {
        let text = format!("Certificate incorrectly used for {what}");
        let line = format!("{}{text}", self.spaces());
        self.r.prln(Style::High, line);
        self.file(id, Sev::High, format!("{text}: \"{usage}\""));
    }

    /// Серийный номер, отпечатки и сам сертификат.
    fn identity(&mut self) {
        self.label(" Serial                       ");
        let cert = &self.host.cert;
        let serial = data::hex_upper(&cert.serial);
        self.file("cert_serialNumber", Sev::Info, &serial);
        self.r.out(&serial);
        let len = serial.len() / 2;
        let id = "cert_serialNumberLen";
        if len > 20 {
            self.r.out("\n");
            let line = format!(
                "{}NOT ok: length must not exceed 20 bytes (is: {len} bytes)",
                self.spaces()
            );
            self.r.prln(Style::Low, line);
            self.file(id, Sev::Low, format!("{len} is too long"));
        } else if len < 8 && self.ctx.service == "HTTP" {
            self.r.prln(
                Style::Low,
                format!("   NOT ok: length should be >= 64 bits entropy (is: {len} bytes)"),
            );
            self.file(id, Sev::Low, format!("{len} is not enough entropy"));
        } else {
            self.r.outln(format!(" (OK: length {len})"));
            self.file(id, Sev::Info, len.to_string());
        }
        self.label(" Fingerprints                 ");
        let sha1 = data::hex_upper(&crypto::sha1(&cert.der));
        let sha256 = data::hex_upper(&crypto::sha256(&cert.der));
        self.r.outln(format!("SHA1 {sha1}"));
        self.file("cert_fingerprintSHA1", Sev::Info, sha1);
        self.file("cert_fingerprintSHA256", Sev::Info, &sha256);
        let line = format!("{}SHA256 {sha256}", self.spaces());
        self.r.outln(line);
        self.file("cert", Sev::Info, one_line(cert));
    }

    fn names(&mut self) {
        let cert = &self.host.cert;
        self.label(" Common Name (CN)             ");
        let missing = "no CN field in subject";
        let spaced = |cert: &Cert| -> String {
            cert.subject
                .awk("CN")
                .iter()
                .map(|cn| format!("{cn} "))
                .collect()
        };
        let mut cn = spaced(cert);
        if cn.is_empty() {
            cn = missing.to_owned();
            self.r.out(format!("({cn})"));
            self.file("cert_commonName", Sev::Info, &cn);
        } else {
            self.r.pr(Style::Italic, &cn);
            self.file("cert_commonName", Sev::Ok, &cn);
        }
        let bare = self.bare.map(|cert| {
            let name = spaced(cert);
            if name.is_empty() {
                missing.to_owned()
            } else {
                name
            }
        });
        let finding = match bare {
            _ if !self.host.sni => {
                self.r.out("\n");
                cn
            }
            Some(bare) if bare.eq_ignore_ascii_case(&cn) => {
                self.r.out("\n");
                cn
            }
            None => {
                let mut finding = "request w/o SNI didn't succeed".to_owned();
                if cert.method.name().contains("ecdsa") {
                    finding += ", usual for EC certificates";
                }
                self.r.outln(format!(" ({finding})"));
                finding
            }
            Some(bare) if bare == missing => {
                self.r.outln(format!(", (request w/o SNI: {bare})"));
                bare
            }
            Some(bare) => {
                self.r.out(" (CN in response to request w/o SNI: ");
                self.r.pr(Style::Italic, &bare);
                self.r.outln(")");
                bare
            }
        };
        self.file("cert_commonName_wo_SNI", Sev::Info, finding);
        self.label(" subjectAltName (SAN)         ");
        let id = "cert_subjectAltName";
        let sans: String = cert
            .alt_names()
            .iter()
            .flat_map(|name| {
                let text = match name {
                    General::Email(text) | General::Dns(text) | General::Uri(text) => text.clone(),
                    General::Rid(text) => text.clone(),
                    General::Ip(bytes) => ip_text(bytes),
                    General::Dir(name) => name.oneline(),
                    General::Other(..) | General::Unknown => String::new(),
                };
                text.split(',')
                    .map(|part| part.trim().to_owned())
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
            })
            .map(|part| format!("{part} "))
            .collect();
        if !sans.is_empty() {
            let text = self.r.wrap(&sans, &self.spaces());
            self.r.prln(Style::Italic, text);
            self.file(id, Sev::Info, &sans);
        } else if self.is_http() {
            self.r.pr(Style::High, "missing (NOT ok)");
            self.r.outln(" -- Browsers are complaining");
            self.file(id, Sev::High, "No SAN, browsers are complaining");
        } else {
            self.r.pr(Style::Medium, "missing");
            self.r.outln(" -- no SAN is deprecated");
            self.file(id, Sev::Medium, "Providing no SAN is deprecated");
        }
        self.host_match();
    }

    fn host_match(&mut self) {
        self.label(" Trust (hostname)             ");
        let xmpp = self.ctx.opts.xmpp_host.as_deref();
        let (full, has_dns) = name_match(&self.ctx.node, xmpp, &self.host.cert);
        let code = full & 127;
        let mut finding = match (code, has_dns) {
            (0, _) => "certificate does not match supplied URI",
            (code, has_dns) => via(code, has_dns),
        }
        .to_owned();
        let severity = match code {
            0 => {
                self.r.grade.cap('M', "Domain name mismatch");
                self.r.pr(Style::High, &finding);
                Sev::High
            }
            4 | 8 if self.is_http() => {
                self.r.pr(Style::High, &finding);
                self.r.out(" -- Browsers are complaining");
                Sev::High
            }
            4 | 8 => {
                self.r.pr(Style::Medium, &finding);
                if !has_dns {
                    self.r.out(" -- CN only match is deprecated");
                }
                Sev::Medium
            }
            _ => {
                self.r.pr(Style::Good, &finding);
                Sev::Ok
            }
        };
        let (bare_full, bare_dns) = self
            .bare
            .map_or((0, false), |cert| name_match(&self.ctx.node, xmpp, cert));
        let bare = bare_full & 127;
        let cn_only = |code: u8| matches!(code, 4 | 8);
        let note = if !self.host.sni {
            String::new()
        } else if (code == bare && has_dns == bare_dns) || (code == 0 && bare == 0) {
            " (same w/o SNI)".to_owned()
        } else if bare == 0 {
            if cn_only(code) {
                " (w/o SNI: certificate does not match supplied URI)".to_owned()
            } else {
                " (SNI mandatory)".to_owned()
            }
        } else if cn_only(bare) || cn_only(code) {
            format!(" (w/o SNI: {})", via(bare, bare_dns))
        } else if code != 0 {
            " (works w/o SNI)".to_owned()
        } else {
            " (however, works w/o SNI)".to_owned()
        };
        self.r.outln(&note);
        finding += &note;
        self.file("cert_trust", severity, finding);
        if (full | bare_full) & 128 != 0 {
            let spaces = self.spaces();
            let sha256 = data::hex_upper(&crypto::sha256(&self.host.cert.der));
            self.r.out(&spaces);
            self.r.pr(Style::Low, "wildcard certificate");
            self.r.outln(" could be problematic, see other hosts at");
            self.r.outln(format!(
                "{spaces}https://search.censys.io/search?resource=hosts&virtual_hosts=INCLUDE&q={sha256}"
            ));
            let id = format!("{}_wildcard", self.id("cert_trust"));
            self.r.fileout(id, Sev::Low, "trust is via wildcard");
        }
    }

    /// Доверие по каждому хранилищу (`determine_trust`).
    fn chain(&mut self) {
        self.label(" Chain of trust");
        self.r.out("               ");
        let id = "cert_chain_of_trust";
        let organization = self.host.cert.issuer.awk("O").join("\n");
        if organization.starts_with("TrustCor Systems") {
            self.r.pr(Style::Italic, &organization);
            self.r.out(" is ");
            self.r.prln(
                Style::Critical,
                "actively removed from one or more root stores (NOT ok)",
            );
            self.file(
                id,
                Sev::Critical,
                format!("Issuer removed from one or more root stores ({organization})"),
            );
            self.r.grade.cap('T', "Untrusted certificate chain");
            return;
        }
        let extra = self.extra_roots();
        let at = now();
        let codes: Vec<u8> = (0..data::STORES.len())
            .map(|index| {
                let store = Store {
                    index,
                    extra: &extra,
                };
                trust::verify(
                    &self.host.cert,
                    &self.host.chain,
                    store,
                    Purpose::Server,
                    at,
                )
                .map_or_else(|code| code, |_| 0)
            })
            .collect();
        self.store = codes.iter().position(|code| *code == 0);
        if codes.iter().all(|code| *code == 0) {
            self.r.pr(Style::Good, "Ok   ");
            self.r.out("\n");
            self.file(id, Sev::Ok, "passed. ");
            return;
        }
        self.r.pr(Style::Critical, "NOT ok");
        let reason = |r: &mut Report, code: u8, java: bool| -> String {
            let text = trust::reason(code);
            if text.contains("pls report") {
                r.pr(Style::Warning, &text);
            } else {
                r.out(&text);
            }
            if !java {
                let grade = if text.contains("chain incomplete") {
                    'B'
                } else {
                    'T'
                };
                r.grade
                    .cap(grade, format!("Issues with chain of trust {text}"));
            }
            text
        };
        if self.store.is_none() {
            self.r.out(" ");
            let code = codes.first().copied().unwrap_or(20);
            let text = reason(&mut self.r, code, false);
            self.r.out("\n");
            self.file(id, Sev::Critical, format!("failed {text}. "));
            return;
        }
        self.r.pr(Style::Critical, ":");
        let (mut good, mut bad) = (String::new(), String::new());
        for (name, code) in data::STORES.iter().zip(&codes) {
            if *code == 0 {
                good = format!("{name} {good}");
            } else {
                self.r.pr(Style::High, format!(" {name} "));
                let text = reason(&mut self.r, *code, name.contains("Java"));
                bad = format!("{name} {text} {bad}");
            }
        }
        let line = format!("\n{}", self.spaces());
        self.r.out(line);
        self.r.pr(Style::Good, format!("OK: {good}"));
        self.r.out("\n");
        self.file(
            id,
            Sev::Critical,
            format!("Some certificate trust checks failed -> {bad} , OK -> {good}"),
        );
    }

    fn extra_roots(&self) -> Vec<Cert> {
        self.ctx
            .opts
            .extra_roots
            .iter()
            .filter_map(|der| Cert::parse(der))
            .collect()
    }

    fn policy(&mut self) {
        const EXTENDED: [&str; 9] = [
            "2.23.140.1.1",
            "2.16.840.1.114028.10.1.2",
            "2.16.840.1.114412.1.3.0.2",
            "2.16.840.1.114412.2.1",
            "2.16.578.1.26.1.3.3",
            "1.3.6.1.4.1.17326.10.14.2.1.2",
            "1.3.6.1.4.1.17326.10.8.12.1.2",
            "1.3.6.1.4.1.38064.1.3.1.4",
            "1.3.6.1.4.1.13177.10.1.3.10",
        ];
        const WORDS: [&str; 5] = [
            "Extended Validation",
            "Extended Validated",
            "EV SSL",
            "EV CA",
            "EV TLS",
        ];
        self.label(" EV cert");
        self.r.out(" (experimental)       ");
        let id = "cert_certificatePolicies_EV";
        let cert = &self.host.cert;
        let named = cert
            .issuer
            .parts
            .iter()
            .any(|(_, value, _)| WORDS.iter().any(|word| value.contains(word)));
        let listed = cert
            .policies()
            .first()
            .is_some_and(|policy| EXTENDED.contains(&policy.as_str()));
        if named || listed {
            self.r.outln("yes ");
            self.file(id, Sev::Ok, "yes");
        } else {
            self.r.outln("no ");
            self.file(id, Sev::Info, "no");
        }
    }

    /// Срок действия. Возвращает `true` для просроченного сертификата.
    fn validity(&mut self) -> bool {
        self.label(" Certificate Validity (UTC)   ");
        let cert = &self.host.cert;
        let at = now();
        // testssl.sh считает по датам, округлённым до минуты.
        let minute = |t: i64| t - t.rem_euclid(60);
        let (start, end) = (minute(cert.not_before), minute(cert.not_after));
        let life = end - start;
        let left = (end - at) / DAY;
        let organization = cert.issuer.awk("O").join("\n");
        let half = organization.starts_with("Let") && organization.get(4..) == Some("s Encrypt");
        let (soon, later) = if half { (15, 30) } else { (30, 60) };
        let ends_in = |seconds: i64| cert.not_after <= at + seconds;
        let expired = ends_in(1);
        let (severity, style, text) = if expired {
            self.r.grade.cap('T', "Certificate expired");
            (Sev::Critical, Style::Critical, "expired".to_owned())
        } else if life > 0 && life <= 10 * DAY {
            if life > DAY && ends_in(DAY) {
                (
                    Sev::High,
                    Style::High,
                    "short-lived cert, expires < 24h".to_owned(),
                )
            } else {
                (
                    Sev::Ok,
                    Style::Good,
                    format!("short-lived cert ({left} days)"),
                )
            }
        } else if ends_in(soon * DAY) {
            (
                Sev::High,
                Style::High,
                format!("expires < {soon} days ({left})"),
            )
        } else if ends_in(later * DAY) {
            (
                Sev::Medium,
                Style::Medium,
                format!("expires < {later} days ({left})"),
            )
        } else {
            (Sev::Ok, Style::Good, format!("{left} >= {later} days"))
        };
        let (from, till) = (stamp(cert.not_before), stamp(cert.not_after));
        self.r.pr(style, &text);
        self.r.outln(format!(" ({from} --> {till})"));
        self.file("cert_expirationStatus", severity, text);
        self.file("cert_notBefore", Sev::Info, from);
        self.file("cert_notAfter", severity, till);
        self.lifetime(life, start);
        expired
    }

    fn lifetime(&mut self, life: i64, start: i64) {
        let id = "cert_extlifeSpan";
        let days = life / DAY;
        let spaces = self.spaces();
        let (severity, style, text, finding) = if life >= DAY * 3650 {
            (
                Sev::High,
                Style::High,
                ">= 10 years is way too long",
                format!("{days} days"),
            )
        } else if life >= DAY * 1825 {
            (
                Sev::Medium,
                Style::Medium,
                ">= 5 years is too long",
                format!("{days} days"),
            )
        } else if life > DAY * 398 && start >= 1_598_918_400 {
            (
                Sev::Medium,
                Style::Medium,
                "> 398 days issued after 2020/09/01 is too long",
                format!("{days} > 398 days"),
            )
        } else if life > DAY * 398 {
            (
                Sev::Info,
                Style::Plain,
                ">= 398 days certificate life time but issued before 2020/09/01",
                format!("{days} =< 398 days"),
            )
        } else {
            self.file(
                id,
                Sev::Ok,
                "certificate has no extended life time according to browser forum",
            );
            return;
        };
        self.r.out(spaces);
        self.r.prln(style, text);
        self.file(id, severity, finding);
    }

    /// Метки перехвата ETSI (`etsi_ets_visibility_info`).
    fn visibility(&mut self) {
        self.label(" ETS/\"eTLS\"");
        self.r.out(", visibility info  ");
        let id = "cert_eTLS";
        let mut found = Vec::new();
        for name in self.host.cert.alt_names() {
            let General::Other(kind, value) = name else {
                continue;
            };
            if kind != "0.4.0.3523.3.1" {
                continue;
            }
            let mut body =
                crate::x509::Der::new(crate::x509::Der::new(&value).expect(0x30).unwrap_or(&[]));
            let (Some(print), Some(about)) =
                (body.expect(4).filter(|v| v.len() == 10), body.expect(12))
            else {
                continue;
            };
            found.push(format!(
                "{} / {}",
                String::from_utf8_lossy(print),
                String::from_utf8_lossy(about)
            ));
        }
        if found.is_empty() {
            self.r.outln("not present");
            self.file(id, Sev::Info, "not present");
        }
        for (index, text) in found.iter().enumerate() {
            let spaces = self.spaces();
            if index > 0 {
                self.r.out(&spaces);
            }
            let wrapped = self.r.wrap(text, &spaces);
            self.r.outln(wrapped);
            self.file(id, Sev::Info, text);
        }
    }

    /// Известен ли закрытый ключ (`check_pwnedkeys`).
    async fn pwned(&mut self) {
        self.label(" In pwnedkeys.com DB          ");
        let id = "pwnedkeys";
        let cert = &self.host.cert;
        let size = cert.key_size().unwrap_or(0);
        let fits = match &cert.key {
            Key::Rsa { .. } => size >= 1024,
            Key::Ec { .. } => matches!(size, 256 | 384 | 521),
            _ => false,
        };
        let answer = if fits {
            let url = format!(
                "https://v1.pwnedkeys.com/{}",
                data::hex_upper(&crypto::sha256(&cert.spki)).to_lowercase()
            );
            phone::fetch(self.ctx, "HEAD", &url, "", &[])
                .await
                .map(|answer| answer.status)
        } else {
            Some(0)
        };
        match answer {
            None => {
                self.r
                    .prln(Style::Warning, "error querying https://v1.pwnedkeys.com");
                self.file(id, Sev::Warn, "connection error");
            }
            Some(404) => {
                self.r.prln(Style::Good, "not in database");
                self.file(id, Sev::Ok, "not in database");
            }
            Some(200) => {
                self.r.pr(Style::Critical, "NOT ok --");
                self.r.outln(" key appears in database");
                self.file(id, Sev::Critical, "private key is known");
            }
            Some(_) => {
                self.r.outln("not checked");
                self.file(id, Sev::Info, "not checked");
            }
        }
    }

    async fn revocation(&mut self, expired: bool) {
        let spaces = self.spaces();
        self.label(" Certificate Revocation List  ");
        let crls = self.host.cert.crl_uris();
        if crls.is_empty() {
            self.r.outln("--");
            self.file("cert_crlDistributionPoints", Sev::Info, "--");
        } else {
            for (index, url) in crls.iter().enumerate() {
                if index > 0 {
                    self.r.out(&spaces);
                }
                self.r.out(url);
                if !expired {
                    self.crl(url).await;
                }
                self.r.out("\n");
            }
            self.file("cert_crlDistributionPoints", Sev::Info, crls.join("\n"));
        }
        self.label(" OCSP URI                     ");
        let urls = self.host.cert.ocsp_uris();
        if urls.is_empty() {
            self.r.outln("--");
            self.file("cert_ocspURL", Sev::Info, "--");
        } else {
            for (index, url) in urls.iter().enumerate() {
                if index > 0 {
                    self.r.out(&spaces);
                }
                self.r.out(url);
                if !expired && self.ctx.opts.phone_out {
                    self.ocsp(Some(url)).await;
                }
                self.r.out("\n");
            }
            self.file("cert_ocspURL", Sev::Info, urls.join("\n"));
        }
        if urls.is_empty() && crls.is_empty() {
            self.r.out(&spaces);
            self.r.pr(Style::High, "NOT ok --");
            self.r.outln(" neither CRL nor OCSP URI provided");
            self.file(
                "cert_revocation",
                Sev::High,
                "Neither CRL nor OCSP URI provided",
            );
        }
        let stapled = self.stapling(!urls.is_empty()).await;
        self.label(" OCSP must staple extension   ");
        let id = "cert_mustStapleExtension";
        if !self.host.cert.must_staple() {
            self.r.outln("--");
            self.file(id, Sev::Info, "--");
        } else if stapled {
            self.r.prln(Style::Good, "supported");
            self.file(id, Sev::Ok, "supported");
        } else {
            self.r.prln(Style::High, "requires OCSP stapling (NOT ok)");
            self.file(
                id,
                Sev::High,
                "extension detected but no OCSP stapling provided",
            );
        }
    }

    /// Ищет сертификат в списке отзыва (`check_revocation_crl`).
    async fn crl(&mut self, url: &str) {
        let Some(index) = self.store.filter(|_| self.ctx.opts.phone_out) else {
            return;
        };
        let scheme = url.split("://").next().unwrap_or("").to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return;
        }
        let id = "cert_crlRevoked";
        let Some(answer) = phone::fetch(self.ctx, "GET", url, "", &[]).await else {
            self.r.out(", ");
            self.r
                .pr(Style::Warning, format!("retrieval of \"{url}\" failed"));
            self.file(id, Sev::Warn, format!("CRL retrieval from {url} failed"));
            return;
        };
        let text = String::from_utf8_lossy(&answer.body).into_owned();
        let der = crate::opts::pem_blocks(&text, "X509 CRL")
            .into_iter()
            .next()
            .unwrap_or(answer.body);
        let extra = self.extra_roots();
        let store = Store {
            index,
            extra: &extra,
        };
        let at = now();
        let verdict = trust::verify(&self.host.cert, &self.host.chain, store, Purpose::Any, at)
            .and_then(|chain| {
                if trust::Crl::parse(&der).is_none() {
                    return Err(0);
                }
                trust::revoked_by_crl(&chain, &der, at)
            });
        match verdict {
            Err(0) => {
                let name = url.rsplit('/').next().unwrap_or("");
                self.r
                    .pr(Style::Warning, format!("conversion of \"{name}\" failed"));
                self.file(id, Sev::Warn, "conversion of CRL to PEM format failed");
            }
            Ok(false) => {
                self.r.out(", ");
                self.r.pr(Style::Good, "not revoked");
                self.file(id, Sev::Ok, "not revoked");
            }
            Ok(true) => self.revoked(id),
            Err(code) => {
                let text = trust::reason(code);
                self.r.out(format!(" {text}"));
                let plain = text
                    .strip_prefix('(')
                    .and_then(|t| t.strip_suffix(')'))
                    .unwrap_or(&text);
                self.file(id, Sev::Warn, plain);
                self.r
                    .grade
                    .cap('T', format!("Issues with certificate {plain}"));
            }
        }
    }

    fn revoked(&mut self, id: &str) {
        self.r.out(", ");
        self.r.pr(Style::Critical, "revoked");
        self.file(id, Sev::Critical, "revoked");
        self.r.grade.cap('T', "Certificate revoked");
    }

    /// Спрашивает ответчик или разбирает приложенный ответ
    /// (`check_revocation_ocsp`).
    async fn ocsp(&mut self, url: Option<&str>) {
        let Some(index) = self.store else {
            return;
        };
        let id = "cert_ocspRevoked";
        if self.ctx.ep.proxy.is_some() {
            self.r.out(", ");
            self.r.pr(
                Style::Warning,
                "revocation not tested as \"openssl ocsp\" doesn't support a proxy",
            );
            self.file(
                id,
                Sev::Warn,
                "Revocation not tested as openssl ocsp doesn't support a proxy",
            );
            return;
        }
        if self.host.chain.is_empty() {
            return;
        }
        let issuer = self.host.issuer.and_then(|at| self.host.chain.get(at));
        let bytes = match url {
            None => self.host.staple.clone().ok_or_else(String::new),
            Some(url) => {
                let request =
                    issuer.and_then(|issuer| trust::ocsp_request(&self.host.cert, issuer));
                match phone::fetch(
                    self.ctx,
                    "POST",
                    url,
                    "application/ocsp-request",
                    &request.unwrap_or_default(),
                )
                .await
                {
                    Some(answer) if answer.status == 200 => Ok(answer.body),
                    Some(answer) => Err(format!("Code={},Reason={}", answer.status, answer.reason)),
                    None => Err(String::new()),
                }
            }
        };
        let extra = self.extra_roots();
        let store = Store {
            index,
            extra: &extra,
        };
        let at = now();
        let verdict = bytes
            .and_then(|bytes| Ocsp::parse(&bytes).map_err(str::to_owned))
            .and_then(|ocsp| match issuer {
                Some(issuer) if ocsp.trusted(issuer, &self.host.chain, store, at) => {
                    Ok(ocsp.status(&self.host.cert, issuer, at))
                }
                _ => Err("unable to verify response".to_owned()),
            });
        match verdict {
            Ok(Status::Good) => {
                self.r.out(", ");
                self.r.pr(Style::Good, "not revoked");
                self.file(id, Sev::Ok, "not revoked");
            }
            Ok(Status::Revoked) => self.revoked(id),
            Ok(status) => {
                let text = match status {
                    Status::Missing => "ERROR: No Status found",
                    Status::Stale => "WARNING: Status times invalid",
                    _ => "unknown",
                };
                self.r.out(", ");
                self.r.pr(Style::Warning, "error querying OCSP responder ");
                self.file(id, Sev::Warn, format!("{text} "));
                self.r.out(format!(" ({text})"));
            }
            Err(text) => {
                self.r.out(", ");
                self.r.pr(Style::Warning, "error querying OCSP responder");
                self.file(id, Sev::Warn, &text);
                if !text.is_empty() {
                    self.r.out(format!(" ({text})"));
                }
            }
        }
    }

    /// Ответ OCSP, приложенный к рукопожатию.
    async fn stapling(&mut self, has_url: bool) -> bool {
        self.label(" OCSP stapling                ");
        let id = "OCSP_stapling";
        let mut provided = false;
        match self.host.staple.as_deref().map(Ocsp::parse) {
            None if has_url => {
                self.r.pr(Style::Low, "not offered");
                self.file(id, Sev::Low, "not offered");
            }
            None => {
                self.r.out("not offered");
                self.file(id, Sev::Info, "not offered");
            }
            Some(Ok(_)) => {
                provided = true;
                self.r.pr(Style::Good, "offered");
                self.file(id, Sev::Ok, "offered");
                self.ocsp(None).await;
            }
            Some(Err("")) => {
                self.r.out("(response status unknown)");
                self.file(id, Sev::Ok, " not sure what's going on here, ''");
            }
            Some(Err(error)) => {
                let text = format!(
                    "stapled OCSP response contained an error response from OCSP responder: {error}"
                );
                self.r.pr(Style::Warning, &text);
                self.file(id, Sev::Warn, text);
            }
        }
        self.r.out("\n");
        provided
    }

    /// Записи CAA (`get_caa_rr_record`) и Certificate Transparency.
    async fn caa(&mut self) {
        self.label(" DNS CAA RR");
        self.r.out(" (experimental)    ");
        let id = "DNS_CAArecord";
        if self.ctx.opts.dns == Dns::Full {
            let records = caa_records(&self.ctx.node).await;
            if records.is_empty() {
                self.r.pr(Style::Low, "not offered");
                self.file(id, Sev::Low, "--");
            } else {
                let spaces = self.spaces();
                self.r.pr(Style::Good, "available");
                self.r
                    .out(" - please check for match with \"Issuer\" below");
                if records.len() == 1 {
                    self.r.out(": ");
                } else {
                    self.r.out(format!("\n{spaces}"));
                }
                let all = records.join(", ");
                let text = self.r.wrap(&all, &spaces);
                self.r.pr(Style::Italic, text);
                self.file(id, Sev::Ok, all);
            }
        } else {
            self.r.out("(instructed to minimize/skip DNS queries)");
            self.file(id, Sev::Info, "check skipped as instructed");
        }
        self.r.out("\n");
        self.label(" Certificate Transparency     ");
        let id = "certificate_transparency";
        let source = self.transparency;
        if source.contains("extension") {
            self.r.pr(Style::Good, "yes");
            self.r.outln(format!(" ({source})"));
            self.file(id, Sev::Ok, format!("yes ({source})"));
        } else {
            self.r.outln(source);
            self.file(id, Sev::Info, source);
        }
    }

    fn provided(&mut self) {
        self.label(" Certificates provided");
        let count = self.host.chain.len() + 1;
        self.r.out(format!("        {count}"));
        self.file("certs_countServer", Sev::Info, count.to_string());
        let id = "certs_list_ordering_problem";
        if self.host.disordered {
            self.r
                .prln(Style::Low, " (certificate list ordering problem)");
            self.file(id, Sev::Low, "yes");
        } else {
            self.file(id, Sev::Info, "no");
            self.r.out("\n");
        }
    }

    fn issuer(&mut self) {
        self.label(" Issuer                       ");
        let name = &self.host.cert.issuer;
        let common = name.awk("CN").join("\n");
        self.r.pr(Style::Italic, &common);
        let mut finding = common;
        let mut organization = name.awk("O").join("\n");
        if organization.is_empty() {
            let domains = name.awk("DC");
            organization = domains.iter().rev().cloned().collect::<Vec<_>>().join(".");
        }
        if !organization.is_empty() {
            self.r.out(" (");
            self.r.pr(Style::Italic, &organization);
            let _ = write!(finding, " ({organization}");
            let country = name.all("C").collect::<Vec<_>>().join("\n");
            if !country.is_empty() {
                self.r.out(" from ");
                self.r.pr(Style::Italic, &country);
                let _ = write!(finding, " from {country}");
            }
            self.r.out(")");
            finding.push(')');
        }
        self.r.out("\n");
        self.file("cert_caIssuers", Sev::Info, finding);
    }

    fn intermediates(&mut self) {
        let at = now();
        let spaces = self.spaces();
        for (index, cert) in self.host.chain.iter().enumerate() {
            let number = index + 1;
            let id = |name: &str| format!("intermediate_cert{name} <#{number}>");
            self.file(&id(""), Sev::Info, one_line(cert));
            self.file(
                &id("_fingerprintSHA256"),
                Sev::Info,
                data::hex_upper(&crypto::sha256(&cert.der)),
            );
            self.file(&id("_notBefore"), Sev::Info, stamp(cert.not_before));
            if index == 0 {
                self.label(" Intermediate cert validity   ");
            } else {
                self.r.out(&spaces);
            }
            self.r.out(format!("#{number}: "));
            let ends_in = |seconds: i64| cert.not_after <= at + seconds;
            let (severity, style, text) = if ends_in(1) {
                (Sev::Critical, Style::Critical, "expired!")
            } else if ends_in(20 * DAY) {
                (Sev::High, Style::High, "expires <= 20 days")
            } else if ends_in(40 * DAY) {
                (Sev::Medium, Style::Medium, "expires <= 40 days")
            } else {
                (Sev::Ok, Style::Good, "ok > 40 days")
            };
            self.r.pr(style, text);
            let end = stamp(cert.not_after);
            self.r.out(format!(" ({end}). "));
            let or = |text: String, name: &str| {
                if text.is_empty() {
                    format!("FIXME: {name} error")
                } else {
                    text
                }
            };
            let subject = or(cert.subject.last_cn(5), "cn");
            let issuer = or(cert.issuer.last_cn(7), "issuer_CN");
            self.r.pr(Style::Italic, &subject);
            self.r.out(" <-- ");
            self.r.prln(Style::Italic, &issuer);
            self.file(&id("_notAfter"), severity, end);
            self.file(&id("_expiration"), severity, text);
            self.file(&id("_chain"), Sev::Info, format!("{subject} <-- {issuer}"));
        }
        self.label(" Intermediate Bad OCSP");
        self.r.out(" (exp.) ");
        let id = "intermediate_cert_badOCSP";
        let bad = self
            .host
            .chain
            .iter()
            .position(|cert| cert.purposes_text().contains("OCSP Signing"));
        if let Some(index) = bad {
            self.r.prln(Style::Medium, "NOT ok");
            self.file(
                id,
                Sev::Medium,
                format!("NOT ok is intermediate certificate {}", index + 1),
            );
        } else {
            self.r.prln(Style::Good, "Ok");
            self.file(id, Sev::Ok, "intermediate certificate(s) is/are ok");
        }
        self.r.out("\n");
    }
}

/// Чем подтверждено имя.
const fn via(code: u8, has_dns: bool) -> &'static str {
    match (code, has_dns) {
        (1, _) => "Ok via SAN",
        (2, _) => "Ok via SAN wildcard",
        (4, true) => "via CN, but not SAN",
        (4, false) => "via CN only",
        (5, _) => "Ok via SAN and CN",
        (6, _) => "Ok via SAN wildcard and CN",
        (8, true) => "via CN wildcard, but not SAN",
        (8, false) => "via CN (wildcard) only",
        (9, _) => "Ok via CN wildcard and SAN",
        _ => "Ok via SAN wildcard and CN wildcard",
    }
}

/// PEM одной строкой: переводы строк остаются только у заголовка и конца и
/// записаны как `\n`.
fn one_line(cert: &Cert) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\\n{}\\n-----END CERTIFICATE-----",
        data::base64(&cert.der)
    )
}

/// Записи CAA узла или ближайшего родителя: `issue=letsencrypt.org`.
async fn caa_records(node: &str) -> Vec<String> {
    if net::parse_ip_literal(node).is_some() {
        return Vec::new();
    }
    let mut name = node.trim_end_matches('.').to_owned();
    while !name.is_empty() {
        let asked = name.clone();
        let reply =
            tokio::task::spawn_blocking(move || query(&DnsCache::system(), &asked, RrType::Caa))
                .await;
        if let Ok(Ok(reply)) = reply {
            let mut found: Vec<String> = reply
                .records
                .into_iter()
                .filter_map(|record| match record.data {
                    RecordData::Caa { tag, value, .. } => {
                        let value = value.split(' ').next().unwrap_or("").to_owned();
                        Some(format!("{tag}={value}"))
                    }
                    _ => None,
                })
                .collect();
            if !found.is_empty() {
                found.sort();
                return found;
            }
        }
        name = name
            .split_once('.')
            .map_or_else(String::new, |(_, parent)| parent.to_owned());
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_cover_one_label() {
        assert!(is_wildcard("*.lab.test"));
        assert!(is_wildcard("a*.lab.test"));
        assert!(!is_wildcard("xn--a*.lab.test"));
        assert!(!is_wildcard("a.*.test"));
        assert!(wildcard_match("www.lab.test", "*.LAB.test"));
        assert!(!wildcard_match("a.b.lab.test", "*.lab.test"));
        assert!(!wildcard_match("lab.test", "*.lab.test"));
    }

    #[test]
    fn kinds_follow_the_cipher() {
        assert_eq!(Kind::of(0xc02f), Some(Kind::RsaSign));
        assert_eq!(Kind::of(0x002f), Some(Kind::RsaKey));
        assert_eq!(Kind::of(0xc02b), Some(Kind::Ecdsa));
        assert_eq!(Kind::of(0x0032), Some(Kind::Dsa));
        assert_eq!(Kind::of(0x1301), None);
        for kind in [Kind::RsaSign, Kind::RsaKey, Kind::Gost] {
            assert!(!kind.ciphers().is_empty());
        }
    }
}
