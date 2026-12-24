//! Известные уязвимости (`Testing vulnerabilities`).
//!
//! Heartbleed, CCS, Ticketbleed и ROBOT здесь не проверяются: certscan
//! эти пробы не отправляет. `--active` — это прежний отчёт по сертификату,
//! а не эти четыре проверки.

use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use super::ciphers::{Row, header};
use super::fs::DhGroup;
use crate::ctx::{ClientAuth, Ctx, Found, Proto, join_all};
use crate::data::{self, Cipher};
use crate::opts::{Check, VULNERABILITIES};
use crate::report::{Report, Sev, Style};
use crate::tls::client::{self, Depth};
use crate::tls::crypto;
use crate::tls::hello::ext;
use crate::tls::wire::Fail;
use crate::x509::Key;

/// Отступ до колонки с вердиктом.
const PAD: &str = "                                           ";
const SAFE: &str = "not vulnerable (OK)";
const BROKEN: &str = "VULNERABLE (NOT ok)";
const NO_CONNECT: &str = "test failed (couldn't connect)";
const NO_IDENTITY: &str = "not having provided client certificate and private key file, \
    the client x509-based authentication prevents this from being tested";

/// `TLS_FALLBACK_SCSV`.
const FALLBACK: u16 = 0x5600;
/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`.
const RENEGO: u16 = 0x00ff;

const EXPORT_RSA: [u16; 9] = [
    0x0062, 0x0061, 0x0064, 0x0060, 0x0014, 0x000e, 0x0008, 0x0006, 0x0003,
];
const EXPORT_DH: [u16; 4] = [0x0063, 0x0065, 0x0014, 0x0011];
const SSL2_EXPORT: [u32; 3] = [0x04_0080, 0x02_0080, 0x00_0000];
const SSL2_64BIT: [u32; 8] = [
    0x03_0080, 0x04_0080, 0x05_0080, 0x06_0040, 0x06_0140, 0x07_00c0, 0x07_01c0, 0xff_8000,
];

/// Отчёт одной проверки.
struct Vuln {
    r: Report,
    id: &'static str,
    cve: &'static str,
    cwe: &'static str,
}

impl Vuln {
    /// Печатает название: `bold` жирным, `note` обычным, вместе до [`PAD`].
    fn new(bold: &str, note: &str, id: &'static str, cve: &'static str, cwe: &'static str) -> Self {
        let mut r = Report::default();
        let width = PAD.len();
        if note.is_empty() {
            r.bold(format!("{bold:<width$}"));
        } else {
            r.bold(bold);
            r.out(format!("{note:<0$}", width - bold.len()));
        }
        Self { r, id, cve, cwe }
    }

    /// Находка этой проверки.
    fn note(&mut self, severity: Sev, text: impl AsRef<str>) {
        let id = self.id;
        self.note_as(id, severity, text);
    }

    fn note_as(&mut self, id: &'static str, severity: Sev, text: impl AsRef<str>) {
        self.r
            .fileout_cve(id, severity, text, self.cve, self.cwe, "");
    }

    /// Вердикт в одну строку и находка к нему.
    fn verdict(mut self, style: Style, shown: &str, rest: &str, sev: Sev, note: &str) -> Report {
        self.r.pr(style, shown);
        self.r.outln(rest);
        self.note(sev, note);
        self.r
    }

    /// «Не уязвим», найденное без оговорок.
    fn best(self, rest: &str, note: &str) -> Report {
        self.verdict(Style::Best, SAFE, rest, Sev::Ok, note)
    }

    fn good(self, rest: &str, note: &str) -> Report {
        self.verdict(Style::Good, SAFE, rest, Sev::Ok, note)
    }

    fn unreachable(self) -> Report {
        self.verdict(
            Style::Warning,
            NO_CONNECT,
            "",
            Sev::Warn,
            "Check failed, couldn't connect",
        )
    }
}

/// Все включённые проверки. Идут параллельно, печатаются в порядке testssl.sh.
pub async fn run(ctx: &Ctx) -> Report {
    let shared = ctx.opts.vulnerability_headline();
    let checks = VULNERABILITIES
        .into_iter()
        .filter(|check| ctx.opts.runs(*check));
    let mut all = Report::default();
    let title = |r: &mut Report, text: &str| {
        r.out("\n");
        r.headline(text);
        r.out("\n\n");
    };
    if shared {
        title(&mut all, " Testing vulnerabilities ");
    }
    for part in join_all(checks.map(|check| Box::pin(one(ctx, check)))).await {
        let Some((own, report)) = part else { continue };
        if !shared {
            title(&mut all, own);
        }
        all.append(report);
    }
    all
}

/// Одна проверка и её заголовок. `None`, если к этому серверу она неприменима.
async fn one(ctx: &Ctx, check: Check) -> Option<(&'static str, Report)> {
    Some(match check {
        Check::Renego => {
            let (mut secure, client) = tokio::join!(async { secure_renego(ctx) }, renego(ctx));
            secure.append(client);
            (" Testing for Renegotiation vulnerabilities ", secure)
        }
        Check::Crime => (" Testing for CRIME vulnerability ", crime(ctx).await),
        Check::Breach => (
            " Testing for BREACH (HTTP compression) vulnerability ",
            breach(ctx).await?,
        ),
        Check::Poodle => (
            " Testing for SSLv3 POODLE (Padding Oracle On Downgraded Legacy Encryption) ",
            poodle(ctx).await,
        ),
        Check::Fallback => (
            " Testing for TLS_FALLBACK_SCSV Protection ",
            fallback(ctx).await,
        ),
        Check::Sweet32 => (
            " Testing for SWEET32 (Birthday Attacks on 64-bit Block Ciphers)       ",
            sweet32(ctx).await,
        ),
        Check::Freak => (" Testing for FREAK attack ", freak(ctx).await),
        Check::Drown => (" Testing for DROWN vulnerability ", drown(ctx).await),
        Check::Logjam => (" Testing for LOGJAM vulnerability ", logjam(ctx).await),
        Check::Beast => (" Testing for BEAST vulnerability ", beast(ctx).await),
        Check::Lucky13 => (" Testing for LUCKY13 vulnerability ", lucky13(ctx).await),
        Check::Winshock => (" Testing for winshock vulnerability ", winshock(ctx).await),
        Check::Rc4 => (" Checking for vulnerable RC4 Ciphers ", rc4(ctx).await),
        Check::StarttlsInjection => (
            " Checking for STARTTLS injection ",
            starttls_injection(ctx).await?,
        ),
        _ => return None,
    })
}

/// Самая новая версия до TLS 1.3.
fn classic(ctx: &Ctx) -> Option<Proto> {
    ctx.facts.offered().find(|proto| *proto != Proto::Tls13)
}

fn tls13_only(ctx: &Ctx) -> bool {
    ctx.facts.only(Proto::Tls13)
}

fn is_http(ctx: &Ctx) -> bool {
    ctx.service == "HTTP"
}

/// Сервер требует сертификат клиента, а его не дали.
fn locked(ctx: &Ctx) -> bool {
    ctx.facts.client_auth == ClientAuth::Required && ctx.identity.is_none()
}

/// Принимает ли сервер хоть один набор из списка по SSLv3–TLS 1.2.
async fn accepts(ctx: &Ctx, list: &[u16]) -> bool {
    for proto in ctx.facts.offered().filter(|p| *p != Proto::Tls13) {
        if ctx.accepts(proto, list).await {
            return true;
        }
    }
    false
}

fn accepts_ssl2(ctx: &Ctx, list: &[u32]) -> bool {
    ctx.facts
        .ssl2
        .ciphers()
        .iter()
        .any(|code| list.contains(code))
}

/// Поддержка RFC 5746.
fn secure_renego(ctx: &Ctx) -> Report {
    let mut v = Vuln::new(
        " Secure Renegotiation (RFC 5746)",
        "",
        "secure_renego",
        "",
        "CWE-310",
    );
    if tls13_only(ctx) {
        return v.best("", "TLS 1.3 only server");
    }
    let supported = classic(ctx)
        .and_then(|proto| ctx.facts.reply(proto))
        .is_some_and(|reply| reply.extension(ext::RENEGOTIATION).is_some());
    if supported {
        return v.verdict(Style::Best, "supported (OK)", "", Sev::Ok, "supported");
    }
    v.r.grade.warn("Secure renegotiation is not supported");
    v.verdict(
        Style::Critical,
        "Not supported / VULNERABLE (NOT ok)",
        "",
        Sev::Critical,
        "VULNERABLE",
    )
}

/// Чем кончились попытки пересогласования.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Renego {
    /// Соединение не установилось.
    Unreachable,
    /// Сервер согласился на все.
    Accepted,
    /// Сервер отказал на попытке с этим номером.
    Refused(u64),
    /// Сервер замолчал на попытке с этим номером.
    Silent(u64),
}

/// Пересогласование по инициативе клиента.
async fn renego(ctx: &Ctx) -> Report {
    let mut v = Vuln::new(
        " Secure Client-Initiated Renegotiation",
        "",
        "secure_client_renego",
        "CVE-2011-1473",
        "CWE-310",
    );
    if tls13_only(ctx) {
        return v.best("", "not vulnerable, TLS 1.3 only");
    }
    if locked(ctx) {
        v.r.prln(Style::Warning, NO_IDENTITY);
        v.r.fileout(v.id, Sev::Warn, NO_IDENTITY);
        return v.r;
    }
    // node.js разрешает 3 попытки, F5 BIG-IP 5, Stormshield 9.
    let web = is_http(ctx);
    let tries: u64 = if web { 10 } else { 1 };
    let limit = tries * 3 + 3;
    match (web, renegotiate(ctx, tries + 1, limit).await) {
        (_, Renego::Unreachable) => v.unreachable(),
        (true, Renego::Accepted) => v.verdict(
            Style::High,
            BROKEN,
            &format!(", DoS threat ({tries} attempts)"),
            Sev::High,
            "VULNERABLE, DoS threat",
        ),
        (_, Renego::Refused(1)) => v.good("", "not vulnerable"),
        (true, Renego::Refused(at)) => v.good(
            &format!(" -- mitigated (disconnect after {at}/{tries} attempts)"),
            "not vulnerable, mitigated",
        ),
        (true, Renego::Silent(at)) => v.good(
            &format!(" -- mitigated ({at} successful reneg within {tries} in {limit}s(timeout))"),
            "not vulnerable, mitigated",
        ),
        (false, Renego::Silent(1)) => v.verdict(
            Style::Good,
            "likely not vulnerable (OK)",
            &format!(", timed out ({limit}s)"),
            Sev::Ok,
            "likely not vulnerable (timed out)",
        ),
        (false, _) => v.verdict(
            Style::Medium,
            BROKEN,
            ", potential DoS threat",
            Sev::Medium,
            "VULNERABLE, potential DoS threat",
        ),
    }
}

/// Пересогласует соединение `tries` раз, но не дольше `limit` секунд.
async fn renegotiate(ctx: &Ctx, tries: u64, limit: u64) -> Renego {
    let Some(proto) = classic(ctx) else {
        return Renego::Unreachable;
    };
    let hello = ctx.session_hello(proto);
    let mut first = hello.clone();
    first.ciphers.push(RENEGO);
    let (ep, _quiet) = ctx.ep.alone().await;
    let Ok(mut client) = client::connect(&ep, &first, ctx.identity.as_ref()).await else {
        return Renego::Unreachable;
    };
    let limit = Duration::from_secs(limit);
    let deadline = Instant::now() + limit;
    client.wire.wait = limit;
    for at in 1..=tries {
        match timeout_at(deadline, client.renegotiate(&hello)).await {
            Ok(Ok(())) => {}
            Err(_) | Ok(Err(Fail::Timeout)) => return Renego::Silent(at),
            Ok(Err(_)) => return Renego::Refused(at),
        }
    }
    client.close().await;
    Renego::Accepted
}

/// CRIME: сжатие TLS.
async fn crime(ctx: &Ctx) -> Report {
    let mut v = Vuln::new(
        " CRIME, TLS ",
        "(CVE-2012-4929)",
        "CRIME_TLS",
        "CVE-2012-4929",
        "CWE-310",
    );
    if tls13_only(ctx) {
        return v.best("", "TLS 1.3 only server");
    }
    let Some(proto) = classic(ctx) else {
        return v.unreachable();
    };
    let mut hello = ctx.hello(proto.version(), ctx.list(proto));
    hello.compression = true;
    let Ok(reply) = client::probe(&ctx.ep, &hello, Depth::Hello).await else {
        return v.unreachable();
    };
    let web = is_http(ctx) || ctx.facts.client_auth == ClientAuth::Required;
    if reply.compression == 0 {
        return if web {
            v.good("", "not vulnerable")
        } else {
            v.good(
                " (not using HTTP anyway)",
                "not vulnerable (not using HTTP anyway)",
            )
        };
    }
    v.r.grade.cap('C', "Vulnerable to CRIME");
    if web || ctx.identity.is_some() {
        v.verdict(Style::High, BROKEN, "", Sev::High, "VULNERABLE")
    } else {
        v.verdict(
            Style::Medium,
            "VULNERABLE but not using HTTP: probably no exploit known",
            "",
            Sev::Medium,
            "VULNERABLE, but not using HTTP. Probably no exploit known",
        )
    }
}

/// Значение `Content-Encoding`, пустое без сжатия. `None`, если сервер
/// ничего не ответил.
async fn encoding(ctx: &Ctx, accept: &str, extra: &str) -> Option<String> {
    let http = ctx.fetch(&ctx.request(accept, extra)).await?;
    if http.raw.is_empty() {
        return None;
    }
    let head = http.head();
    let value = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-encoding")
            .then(|| value.split_whitespace().collect::<String>())
    });
    Some(value.unwrap_or_default())
}

/// BREACH: сжатие HTTP.
async fn breach(ctx: &Ctx) -> Option<Report> {
    const METHODS: &str = "gzip deflate compress br";
    if !is_http(ctx) && ctx.facts.client_auth != ClientAuth::Required {
        return None;
    }
    let mut v = Vuln::new(
        " BREACH",
        " (CVE-2013-3587)",
        "BREACH",
        "CVE-2013-3587",
        "CWE-310",
    );
    if locked(ctx) {
        return Some(v.verdict(Style::Warning, NO_IDENTITY, "", Sev::Warn, NO_IDENTITY));
    }
    let only = format!(" - only supplied \"{}\" tested", ctx.path);
    // Google отвечает по-своему, когда ссылается сам на себя.
    let referer = if ctx.node.contains("google") {
        "Referer: https://yandex.ru/\r\n"
    } else {
        "Referer: https://google.com/\r\n"
    };
    let Some(first) = encoding(ctx, &METHODS.replace(' ', ","), referer).await else {
        return Some(v.verdict(
            Style::Warning,
            "First request failed (HTTP header request stalled and was terminated)",
            "",
            Sev::Warn,
            "Test failed as first HTTP request stalled and was terminated",
        ));
    };
    if first.is_empty() {
        return Some(v.verdict(
            Style::Good,
            "no gzip/deflate/compress/br HTTP compression (OK) ",
            &only,
            Sev::Ok,
            &format!("not vulnerable, no gzip/deflate/compress/br HTTP compression {only}"),
        ));
    }
    // Одно сжатие уже известно, остальные спрашиваются по отдельности.
    let left = METHODS.replace(&first, "");
    let asked: Vec<&str> = left.split_whitespace().collect();
    let answers = join_all(asked.iter().map(|name| encoding(ctx, name, referer))).await;
    let mut names = first;
    for (name, answer) in asked.iter().zip(answers) {
        if answer.is_some_and(|value| !value.is_empty()) {
            names = format!("{names} {name}");
        }
    }
    v.r.pr(
        Style::Medium,
        format!("potentially NOT ok, \"{names}\" HTTP compression detected."),
    );
    v.r.outln(&only);
    v.r.outln(format!(
        "{PAD}Can be ignored for static pages or if no secrets in the page"
    ));
    v.note(
        Sev::Medium,
        format!("potentially VULNERABLE, {names} HTTP compression detected {only}"),
    );
    Some(v.r)
}

/// Принимает ли сервер CBC по SSLv3.
async fn is_poodle(ctx: &Ctx) -> bool {
    ctx.accepts(Proto::Ssl3, data::list("POODLE")).await
}

/// POODLE: CBC в SSLv3.
async fn poodle(ctx: &Ctx) -> Report {
    let mut v = Vuln::new(
        " POODLE, SSL",
        " (CVE-2014-3566)",
        "POODLE_SSL",
        "CVE-2014-3566",
        "CWE-310",
    );
    if !ctx.facts.offers(Proto::Ssl3) {
        return v.best(", no SSLv3 support", "not vulnerable, no SSLv3");
    }
    if !is_poodle(ctx).await {
        return v.best("", "not vulnerable");
    }
    v.r.grade.cap('C', "Vulnerable to POODLE");
    v.verdict(
        Style::High,
        BROKEN,
        ", uses SSLv3+CBC (check TLS_FALLBACK_SCSV mitigation below)",
        Sev::High,
        "VULNERABLE, uses SSLv3+CBC",
    )
}

/// Защита от понижения версии (RFC 7507).
async fn fallback(ctx: &Ctx) -> Report {
    let v = Vuln::new(" TLS_FALLBACK_SCSV", " (RFC 7507)", "fallback_SCSV", "", "");
    let mut below = ctx.facts.offered().filter(|p| *p != Proto::Tls13);
    let Some(high) = below.next() else {
        return if ctx.facts.offers(Proto::Tls13) {
            v.verdict(
                Style::Good,
                "No fallback possible (OK)",
                ", TLS 1.3 is the only protocol",
                Sev::Ok,
                "only TLS 1.3 supported",
            )
        } else {
            v.verdict(
                Style::Critical,
                "No fallback possible, SSLv2 is the only protocol",
                "",
                Sev::Critical,
                "SSLv2 is the only protocol",
            )
        };
    };
    if high == Proto::Ssl3 {
        return v.verdict(
            Style::High,
            "No fallback possible, SSLv3 is the only protocol",
            "",
            Sev::High,
            "only SSLv3 supported",
        );
    }
    let Some(low) = below.next() else {
        let name = match high {
            Proto::Tls10 => "TLS 1",
            Proto::Tls11 => "TLS 1.1",
            _ => "TLS 1.2",
        };
        let note = format!("no protocol below {name} offered");
        return if high == Proto::Tls12 {
            v.verdict(
                Style::Good,
                "No fallback possible (OK)",
                &format!(", {note}"),
                Sev::Ok,
                &note,
            )
        } else {
            v.verdict(
                Style::Plain,
                "No fallback possible, ",
                &format!("{note} (OK)"),
                Sev::Ok,
                &note,
            )
        };
    };
    downgrade(ctx, v, low).await
}

/// Подключается по версии `low` и сообщает серверу, что это понижение.
async fn downgrade(ctx: &Ctx, mut v: Vuln, low: Proto) -> Report {
    const REFUSED: &str = "Downgrade attack prevention NOT supported";
    const OTHER: &str = "\"handshake failure\" instead of \"inappropriate fallback\"";
    // Набор, который сервер уже принял: отказ будет относиться к понижению.
    let suite = ctx.facts.reply(low).map(|reply| reply.cipher);
    let list: Vec<u16> = [Some(FALLBACK), suite, Some(RENEGO)]
        .into_iter()
        .flatten()
        .collect();
    let hello = ctx.hello(low.version(), &list);
    match client::probe(&ctx.ep, &hello, Depth::Hello).await {
        Ok(_) if !ctx.opts.runs(Check::Poodle) => {
            v.r.pr(Style::Warning, "Rerun including POODLE SSL check. ");
            v.verdict(
                Style::Medium,
                REFUSED,
                "",
                Sev::Warn,
                "NOT supported. Pls rerun with POODLE SSL check",
            )
        }
        Ok(_) if is_poodle(ctx).await => {
            v.r.grade.cap('C', "Vulnerable to POODLE");
            v.verdict(
                Style::High,
                &format!("{REFUSED} and vulnerable to POODLE SSL"),
                "",
                Sev::High,
                "NOT supported and vulnerable to POODLE SSL",
            )
        }
        Ok(_) => v.verdict(Style::Medium, REFUSED, "", Sev::Medium, "NOT supported"),
        Err(Fail::Alert(86)) => v.verdict(
            Style::Good,
            "Downgrade attack prevention supported (OK)",
            "",
            Sev::Ok,
            "supported",
        ),
        Err(Fail::Alert(40)) => {
            let text = format!("received non-RFC-compliant {OTHER}");
            v.r.pr(Style::Good, "Probably OK. ");
            v.note(Sev::Ok, "Probably oK");
            v.verdict(
                Style::Medium,
                &format!("But {text}"),
                "",
                Sev::Medium,
                &text,
            )
        }
        Err(Fail::Closed) => {
            let text = format!("some unexpected {OTHER}");
            let note = format!("{text} (likely: warning)");
            v.verdict(Style::Medium, &text, "", Sev::Medium, &note)
        }
        Err(Fail::Connect | Fail::StartTls) => v.verdict(
            Style::Warning,
            NO_CONNECT,
            "",
            Sev::Warn,
            "Check failed. (couldn't connect)",
        ),
        Err(fail) => {
            let text = match fail {
                Fail::Alert(code) => format!("Check failed, unexpected result (alert {code})"),
                _ => "Check failed, unexpected result".to_owned(),
            };
            v.verdict(Style::Warning, &text, "", Sev::Warn, &text)
        }
    }
}

/// SWEET32: блоки по 64 бита.
async fn sweet32(ctx: &Ctx) -> Report {
    let v = Vuln::new(
        " SWEET32",
        " (CVE-2016-2183, CVE-2016-6329)",
        "SWEET32",
        "CVE-2016-2183 CVE-2016-6329",
        "CWE-327",
    );
    let text = match (
        accepts(ctx, data::list("SWEET32")).await,
        accepts_ssl2(ctx, &SSL2_64BIT),
    ) {
        (true, true) => "uses 64 bit block ciphers for SSLv2 and above",
        (true, false) => "uses 64 bit block ciphers",
        (false, true) => "uses 64 bit block ciphers with SSLv2 only",
        (false, false) => return v.best("", "not vulnerable"),
    };
    v.verdict(
        Style::Low,
        "VULNERABLE",
        &format!(", {text}"),
        Sev::Low,
        text,
    )
}

/// FREAK: экспортный RSA.
async fn freak(ctx: &Ctx) -> Report {
    let v = Vuln::new(
        " FREAK",
        " (CVE-2015-0204)",
        "FREAK",
        "CVE-2015-0204",
        "CWE-310",
    );
    if accepts(ctx, &EXPORT_RSA).await || accepts_ssl2(ctx, &SSL2_EXPORT) {
        v.verdict(
            Style::Critical,
            BROKEN,
            ", uses EXPORT RSA ciphers",
            Sev::Critical,
            "VULNERABLE, uses EXPORT RSA ciphers",
        )
    } else {
        v.best("", "not vulnerable")
    }
}

/// DROWN: SSLv2 с тем же сертификатом RSA.
async fn drown(ctx: &Ctx) -> Report {
    const HOSTS: &str = "https://search.censys.io/search?resource=hosts&virtual_hosts=INCLUDE&q=";
    let mut v = Vuln::new(
        " DROWN",
        " (CVE-2016-0800, CVE-2016-0703)",
        "DROWN",
        "CVE-2016-0800 CVE-2016-0703",
        "CWE-310",
    );
    let print = ctx
        .survey()
        .await
        .hosts
        .iter()
        .find(|host| matches!(host.cert.key, Key::Rsa { .. }))
        .map(|host| data::hex_upper(&crypto::sha256(&host.cert.der)));
    let url = format!("{HOSTS}{}", print.as_deref().unwrap_or_default());
    let link = |r: &mut Report| {
        r.out(PAD);
        r.pr(Style::Url, &url);
        r.out("\n");
    };
    if ctx.facts.offers(Proto::Ssl2) {
        let count = ctx.facts.ssl2.ciphers().len();
        if count == 0 {
            v.r.prln(
                Style::High,
                "CVE-2015-3197: SSLv2 supported but couldn't detect a cipher (NOT ok)",
            );
            v.cve = "CVE-2016-0800 CVE-2016-0703 CVE-2015-3197";
            v.note(
                Sev::High,
                format!(
                    "SSLv2 offered, but could not detect a cipher. Make sure you don't use this \
                     certificate elsewhere, see {url}"
                ),
            );
        } else {
            v.r.prln(
                Style::Critical,
                format!("{BROKEN}, SSLv2 offered with {count} ciphers"),
            );
            v.note(
                Sev::Critical,
                format!(
                    "VULNERABLE, SSLv2 offered with {count} ciphers. Make sure you don't use \
                     this certificate elsewhere, see {url}"
                ),
            );
            v.r.grade.cap('F', "Vulnerable to DROWN");
        }
        v.r.outln(format!(
            "{PAD}Make sure you don't use this certificate elsewhere, see:"
        ));
        link(&mut v.r);
        return v.r;
    }
    v.r.prln(Style::Best, "not vulnerable on this host and port (OK)");
    v.note(Sev::Ok, "not vulnerable on this host and port");
    if print.is_some() {
        v.r.outln(format!(
            "{PAD}make sure you don't use this certificate elsewhere with SSLv2 enabled services, see"
        ));
        link(&mut v.r);
        v.note_as(
            "DROWN_hint",
            Sev::Info,
            format!(
                "Make sure you don't use this certificate elsewhere with SSLv2 enabled services, \
                 see {url}"
            ),
        );
    } else {
        v.r.outln(format!(
            "{PAD}no RSA certificate, thus certificate can't be used with SSLv2 elsewhere"
        ));
        v.note_as(
            "DROWN_hint",
            Sev::Info,
            "no RSA certificate, can't be used with SSLv2 elsewhere",
        );
    }
    v.r
}

/// Группа DH, которую выбирает сервер по TLS 1.2 и старше.
async fn dh_group(ctx: &Ctx) -> Option<DhGroup> {
    if ctx.opts.runs(Check::Fs)
        && let Some(group) = ctx.dh.wait().await
    {
        return Some(group.clone());
    }
    let proto = classic(ctx)?;
    let mut list: Vec<u16> = data::list("LOGJAM_DH").to_vec();
    list.push(RENEGO);
    let key = ctx.try_ciphers(proto.version(), &list).await.reply?.key?;
    (!key.prime.is_empty()).then(|| DhGroup::from_prime(&key.prime))
}

const PRIMES: &str = "LOGJAM-common_primes";

/// Название группы и её длина (`pr_dh`).
fn print_group(r: &mut Report, group: &DhGroup) {
    r.pr(Style::Italic, &group.name);
    r.out(" (");
    r.pr(Style::dh(group.bits), format!("{} bits", group.bits));
    r.out(")");
}

/// Известное простое число (`out_common_prime`).
fn common_prime(v: &mut Vuln, group: &DhGroup) {
    let mut name = group.name.clone();
    if name.starts_with("ffdhe") && !name.contains(' ') {
        name = format!("RFC7919/{name}");
    }
    if name.contains("ffdhe") && name.contains(' ') {
        v.r.out("common primes detected: ");
        v.r.pr(Style::Italic, &name);
        v.note_as(PRIMES, Sev::Info, &name);
        return;
    }
    let severity = match group.bits {
        0..=800 => Sev::Critical,
        801..=1024 => Sev::High,
        1025..=1536 => Sev::Low,
        _ => Sev::Info,
    };
    match severity {
        Sev::Critical | Sev::High => {
            v.r.pr(Style::for_sev(severity), "VULNERABLE (NOT ok):");
            v.r.out(" common prime: ");
        }
        Sev::Low => v.r.pr(Style::Low, "common prime: "),
        _ => {
            v.r.out(format!("common prime with {} bits detected: ", group.bits))
        }
    }
    v.note_as(PRIMES, severity, &name);
    print_group(
        &mut v.r,
        &DhGroup {
            name,
            bits: group.bits,
        },
    );
}

/// LOGJAM: экспортный DH и известные простые числа.
async fn logjam(ctx: &Ctx) -> Report {
    const NO_EXPORT: &str = "not vulnerable, no DH EXPORT ciphers,";
    let mut v = Vuln::new(
        " LOGJAM",
        " (CVE-2015-4000), experimental",
        "LOGJAM",
        "CVE-2015-4000",
        "CWE-310",
    );
    let export = accepts(ctx, &EXPORT_DH).await;
    let group = dh_group(ctx).await;
    let known = group
        .as_ref()
        .filter(|group| !group.name.contains("Unknown"));
    if export {
        v.r.pr(Style::High, "VULNERABLE (NOT ok):");
        v.r.out(" uses DH EXPORT ciphers");
        v.note(Sev::High, "VULNERABLE, uses DH EXPORT ciphers");
        if let Some(group) = known {
            v.r.out(format!("\n{PAD}"));
            common_prime(&mut v, group);
        } else if group.is_some() {
            v.r.out(" no common primes detected");
            v.note_as(PRIMES, Sev::Info, "--");
        } else {
            v.r.out(", no DH key detected with <= TLS 1.2");
            v.r.fileout(PRIMES, Sev::Ok, "no DH key detected with <= TLS 1.2");
        }
        v.r.out("\n");
        return v.r;
    }
    if let Some(group) = known {
        common_prime(&mut v, group);
        v.r.outln(",");
        v.r.outln(format!("{PAD}but no DH EXPORT ciphers"));
        v.note(Sev::Ok, NO_EXPORT);
        return v.r;
    }
    v.r.pr(Style::Good, "not vulnerable (OK):");
    v.r.out(" no DH EXPORT ciphers");
    v.note(Sev::Ok, NO_EXPORT);
    match group {
        None => {
            v.r.out(", no DH key detected with <= TLS 1.2");
            v.note_as(PRIMES, Sev::Ok, "no DH key with <= TLS 1.2");
        }
        Some(group) if group.bits <= 1024 => {
            v.r.out(format!("\n{PAD}But: "));
            print_group(&mut v.r, &group);
            let severity = match Style::dh(group.bits) {
                Style::Critical => Sev::Critical,
                Style::High => Sev::High,
                _ => Sev::Medium,
            };
            v.note(
                severity,
                format!(
                    "no DH EXPORT ciphers, no common prime but {} has only {} bits,",
                    group.name, group.bits
                ),
            );
        }
        Some(_) => {
            v.r.out(", no common prime detected");
            v.note_as(PRIMES, Sev::Ok, "--");
        }
    }
    v.r.out("\n");
    v.r
}

/// Наборы CBC, которые проверяет BEAST: без SHA-2, их в SSLv3 и TLS 1.0 нет.
fn is_cbc(cipher: &Cipher) -> bool {
    cipher.rfc.contains("CBC") && !cipher.rfc.contains("SHA256") && !cipher.rfc.contains("SHA384")
}

/// Наборы CBC одной версии в порядке, в котором их отдаёт сервер.
async fn cbc_suites(ctx: &Ctx, proto: Proto) -> Vec<Found> {
    let table = ctx.pick(proto, is_cbc).await;
    let codes: Vec<u16> = table.iter().map(|f| f.cipher.short()).collect();
    let [head, .., tail] = codes.as_slice() else {
        return table;
    };
    // Сервер без своих предпочтений берёт первый набор клиента, тогда порядок
    // совпадает с таблицей.
    let first = async |list: &[u16]| {
        let list = [list, &[RENEGO]].concat();
        let answer = ctx.try_ciphers(proto.version(), &list).await;
        answer.reply.map(|reply| reply.cipher)
    };
    let mut reversed = codes.clone();
    reversed.reverse();
    let (straight, back) = tokio::join!(first(&codes), first(&reversed));
    if straight == Some(*head) && back == Some(*tail) {
        return table;
    }
    if ctx.enumerates() {
        let ordered = ctx.ordered(proto).await;
        return ordered
            .iter()
            .filter(|f| is_cbc(f.cipher))
            .cloned()
            .collect();
    }
    let ciphers = table.iter().map(|f| f.cipher).collect();
    ctx.drain(proto, ciphers).await
}

/// Имена наборов, каждое с пробелом после него.
fn names<'a>(ctx: &Ctx, ciphers: impl IntoIterator<Item = &'a Cipher>) -> String {
    let rfc = ctx.opts.mapping.prefers_rfc();
    ciphers
        .into_iter()
        .map(|cipher| format!("{} ", cipher.name(rfc)))
        .collect()
}

/// Строки подробной таблицы (`--wide`), с `--show-each` вместе с наборами,
/// которых сервер не предлагает.
fn table(
    r: &mut Report,
    ctx: &Ctx,
    ciphers: impl Iterator<Item = &'static Cipher>,
    offered: impl Fn(&Cipher) -> Option<String>,
    available: Style,
) {
    for cipher in ciphers {
        let kx = offered(cipher);
        if kx.is_none() && !ctx.opts.show_each {
            continue;
        }
        let row = Row {
            cipher,
            kx: kx.clone().unwrap_or_else(|| cipher.kx.to_owned()),
            names: ctx.opts.mapping,
        };
        if kx.is_some() {
            row.print(r, ctx.opts.color);
        } else {
            r.pr(Style::Deemph, row.text());
        }
        if ctx.opts.show_each {
            match kx {
                Some(_) => r.pr(available, "available"),
                None => r.pr(Style::Deemph, "not a/v"),
            }
        }
        r.out("\n");
    }
}

/// BEAST: CBC в SSLv3 и TLS 1.0.
async fn beast(ctx: &Ctx) -> Report {
    const INDENT: &str = "                                                 ";
    let mut v = Vuln::new(
        " BEAST",
        " (CVE-2011-3389)",
        "BEAST",
        "CVE-2011-3389",
        "CWE-20",
    );
    let versions = [
        (Proto::Ssl3, "SSL3", "BEAST_CBC_SSL3"),
        (Proto::Tls10, "TLS1", "BEAST_CBC_TLS1"),
    ];
    if !versions.iter().any(|(p, ..)| ctx.facts.offers(*p)) {
        return v.good(", no SSL3 or TLS1", "not vulnerable, no SSL3 or TLS1");
    }
    let higher: String = [(Proto::Tls11, " TLSv1.1"), (Proto::Tls12, " TLSv1.2")]
        .into_iter()
        .filter(|(proto, _)| ctx.facts.offers(*proto))
        .map(|(_, name)| name)
        .collect();
    let level = if higher.is_empty() {
        Style::Medium
    } else {
        Style::Low
    };
    let wide = ctx.opts.wide;
    let (mut started, mut vulnerable) = (false, false);
    let found = join_all(versions.iter().map(|(proto, ..)| cbc_suites(ctx, *proto))).await;
    for ((proto, name, id), found) in versions.into_iter().zip(found) {
        if !ctx.facts.offers(proto) {
            continue;
        }
        vulnerable |= !found.is_empty();
        if wide {
            if !found.is_empty() {
                v.r.out("\n ");
                v.r.pr(Style::Underline, format!("{name}:\n"));
                if !started {
                    header(&mut v.r, ctx.opts.mapping);
                }
                started = true;
                let all = data::ciphers().iter().filter(|c| is_cbc(c) && !c.is_ssl2());
                let offered = |cipher: &Cipher| {
                    let hit = found.iter().find(|f| f.cipher.code == cipher.code)?;
                    Some(hit.kx())
                };
                table(&mut v.r, ctx, all, offered, level);
            }
            if !vulnerable {
                v.r.prln(Style::Good, format!("no CBC ciphers for {name} (OK)"));
                v.note_as(id, Sev::Ok, format!("No CBC ciphers for {name}"));
            }
            continue;
        }
        if found.is_empty() {
            if started && proto == Proto::Tls10 {
                v.r.out(format!("{PAD} "));
            }
            v.r.prln(Style::Good, format!("no CBC ciphers for {name} (OK)"));
        } else {
            let list = names(ctx, found.iter().map(|f| f.cipher));
            v.note_as(id, Sev::Medium, &list);
            if started {
                v.r.out(PAD);
            }
            v.r.out(format!("{name}: "));
            let text = v.r.wrap(&list, INDENT);
            v.r.prln(level, text);
        }
        started = true;
    }
    if vulnerable {
        v.r.out(if wide { "\n" } else { PAD });
        beast_verdict(&mut v, wide, level, &higher);
    } else if !started {
        v.r.prln(Style::Good, "no CBC ciphers found for any protocol (OK)");
    }
    v.r
}

fn beast_verdict(v: &mut Vuln, wide: bool, level: Style, higher: &str) {
    if higher.is_empty() {
        const REST: &str = " -- and no higher protocols as mitigation supported";
        v.r.pr(level, "VULNERABLE");
        v.r.outln(REST);
        v.note(Sev::Medium, format!("VULNERABLE{REST}"));
        v.r.grade.cap('B', "Vulnerable to BEAST");
        return;
    }
    let rest = format!(" -- but also supports higher protocols {higher} (likely mitigated)");
    if wide {
        v.r.out(" ");
    }
    v.r.pr(level, "VULNERABLE");
    if wide {
        v.r.outln(format!(
            " -- but also supports higher protocols (possible mitigation) {higher}\n"
        ));
    } else {
        v.r.outln(&rest);
    }
    v.note(Sev::Low, format!("VULNERABLE{rest}"));
}

/// LUCKY13: любые CBC.
async fn lucky13(ctx: &Ctx) -> Report {
    let mut v = Vuln::new(
        " LUCKY13",
        " (CVE-2013-0169), experimental",
        "LUCKY13",
        "CVE-2013-0169",
        "CWE-310",
    );
    if tls13_only(ctx) {
        return v.best("", "not vulnerable, TLS 1.3 only");
    }
    if accepts(ctx, data::list("LUCKY13_1")).await || accepts(ctx, data::list("LUCKY13_2")).await {
        v.r.out("potentially ");
        v.verdict(
            Style::Low,
            "VULNERABLE",
            ", uses obsolete cipher block chaining ciphers with TLS, see server prefs.",
            Sev::Low,
            "potentially vulnerable, uses obsolete TLS CBC ciphers",
        )
    } else {
        v.best("", "not vulnerable")
    }
}

/// Winshock (MS14-066): косвенные признаки SChannel без исправления.
async fn winshock(ctx: &Ctx) -> Report {
    const GCM_RSA: [u16; 2] = [0xc02f, 0xc030];
    const ROLLUP: [u16; 4] = [0x009f, 0x009d, 0x009e, 0x009c];
    const NIST: &str = "prime256v1 secp384r1 secp521r1";
    const LOCAL: &str = " - check patches locally to confirm";
    let mut v = Vuln::new(
        " Winshock",
        " (CVE-2014-6321), experimental",
        "winshock",
        "CVE-2014-6321",
        "CWE-94",
    );
    if ctx.facts.offers(Proto::Tls13) {
        return v.best("", "not vulnerable");
    }
    // Этих наборов в Windows Server 2012 нет даже с исправлением.
    if accepts(ctx, data::list("WINSHOCK_ARIA")).await
        || accepts(ctx, data::list("WINSHOCK_CHACHA_CCM")).await
    {
        return v.best(" - ARIA, CHACHA or CCM ciphers found", "not vulnerable");
    }
    if accepts(ctx, data::list("WINSHOCK_CAMELLIA")).await || accepts(ctx, &GCM_RSA).await {
        return v.best(
            " - CAMELLIA or ECDHE_RSA GCM ciphers found",
            "not vulnerable",
        );
    }
    // А эти появились вместе с ним.
    if accepts(ctx, &ROLLUP).await {
        return v.best(" - GCM rollup ciphers found", "not vulnerable");
    }
    if ctx.opts.runs(Check::Fs) {
        let curves = ctx.curves.wait().await;
        if let Some(curve) = curves.iter().find(|curve| !NIST.contains(**curve)) {
            let text = format!(" - curve {curve} detected");
            return v.best(&text, &format!("not vulnerable {text}"));
        }
    }
    let probably = |mut v: Vuln, guess: &str, shown: &str| {
        v.r.out(guess);
        v.r.pr(Style::Critical, shown);
        v.r.outln(LOCAL);
        v.r.fileout(
            v.id,
            Sev::Critical,
            format!("{guess}vulnerable (NOT OK) {LOCAL}"),
        );
        v.r
    };
    if !is_http(ctx) {
        return if ctx.ep.port == 3389 {
            probably(v, "probably ", "vulnerable (NOT ok)")
        } else {
            v.best(" - no HTTP or RDP", "not vulnerable - no HTTP or RDP")
        };
    }
    let Some(http) = ctx.http().await.filter(|http| !http.raw.is_empty()) else {
        return v.verdict(
            Style::Warning,
            "check failed, rerun with cmd line option --header ",
            "",
            Sev::Warn,
            "check failed, connect problem",
        );
    };
    let banner: String = http
        .head()
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("server:"))
        .collect();
    if banner.contains("Microsoft-IIS/8.5") {
        probably(v, "probably ", "vulnerable (NOT ok)")
    } else if banner.contains("Microsoft-IIS/8.0") {
        probably(v, "likely ", BROKEN)
    } else if banner.contains("Microsoft-HTTPAPI/2.0") {
        v.r.out("likely ");
        v.best("\n", "not vulnerable")
    } else {
        v.best(
            " - doesn't seem to be IIS 8.x",
            "not vulnerable - doesn't seem to be IIS 8.x",
        )
    }
}

/// RC4 во всех версиях.
async fn rc4(ctx: &Ctx) -> Report {
    const INDENT: &str = "                                                                ";
    let is_rc4 = |cipher: &Cipher| cipher.rfc.contains("RC4");
    let mut v = Vuln::new(
        " RC4",
        " (CVE-2013-2566, CVE-2015-2808)",
        "RC4",
        "CVE-2013-2566 CVE-2015-2808",
        "CWE-310",
    );
    if tls13_only(ctx) {
        return v.best("", "not vulnerable, TLS 1.3 only");
    }
    let versions: Vec<Proto> = ctx.facts.offered().filter(|p| *p != Proto::Tls13).collect();
    let found = join_all(versions.iter().map(|proto| ctx.pick(*proto, is_rc4))).await;
    let has = |part: &[Found], cipher: &Cipher| part.iter().any(|f| f.cipher.code == cipher.code);
    let offered = |cipher: &Cipher| {
        if cipher.is_ssl2() {
            let codes = ctx.facts.ssl2.ciphers();
            return codes.contains(&cipher.code).then(|| cipher.kx.to_owned());
        }
        let hit = found.iter().flatten();
        hit.into_iter()
            .find(|f| f.cipher.code == cipher.code)
            .map(Found::kx)
    };
    let all = || data::ciphers().iter().filter(|c| is_rc4(c));
    let list = names(ctx, all().filter(|cipher| offered(cipher).is_some()));
    if list.is_empty() {
        return v.verdict(
            Style::Good,
            "no RC4 ciphers detected (OK)",
            "",
            Sev::Ok,
            "not vulnerable",
        );
    }
    if ctx.opts.wide {
        v.r.out("\n\n");
        header(&mut v.r, ctx.opts.mapping);
        table(&mut v.r, ctx, all(), offered, Style::High);
        v.r.out("\n ");
        v.r.prln(Style::High, BROKEN);
    } else {
        v.r.pr(Style::High, "VULNERABLE (NOT ok): ");
        let text = v.r.wrap(&list, INDENT);
        v.r.prln(Style::High, text);
    }
    v.note(Sev::High, format!("VULNERABLE, Detected ciphers: {list}"));
    // RC4 в новых версиях наказывается строже: считаются наборы TLS 1.1,
    // которых нет в самой новой версии.
    let newest = found.first().map(Vec::as_slice).unwrap_or_default();
    let extra = versions
        .iter()
        .zip(&found)
        .filter(|(proto, _)| **proto == Proto::Tls11)
        .flat_map(|(_, part)| part)
        .any(|f| !has(newest, f.cipher));
    if extra {
        v.r.grade.cap('C', "RC4 ciphers offered on TLS 1.1");
    }
    v.r.grade.cap('B', "RC4 ciphers offered");
    v.r
}

/// Признак того, что сервер выполнил подставленную команду уже внутри TLS.
type Executed = fn(&str) -> bool;

/// Команда, дописанная к запросу STARTTLS, и признак её выполнения.
fn injected(service: &str) -> Option<(&'static str, Executed)> {
    Some(match service {
        "smtp" => ("EHLO google.com\r\n", |line| {
            line.starts_with("250-") || line.starts_with("503 ")
        }),
        "pop3" => ("CAPA\r\n", |line| {
            ["USER", "PIPELINING", "+OK "]
                .iter()
                .any(|word| line.starts_with(word))
        }),
        "imap" => ("CSCAN NOOP\r\n", |line| line.contains(" OK NOOP ")),
        _ => return None,
    })
}

/// Команды из открытой части соединения, выполненные после STARTTLS.
async fn starttls_injection(ctx: &Ctx) -> Option<Report> {
    ctx.ep.starttls?;
    let mut v = Vuln::new(
        " STARTTLS injection",
        " (CVE-2011-0411, exp.)",
        "starttls_injection",
        "CVE-2011-0411 CVE-2021-38084 CVE-2021-33515 CVE-2020-15955 CVE-2021-37844 \
         CVE-2021-37845 CVE-2021-37846 CVE-2020-29548 CVE-2020-15955 CVE-2020-29547",
        "CWE-74",
    );
    let Some((command, executed)) = injected(&ctx.service) else {
        let text = format!("STARTTLS injection test doesn't work for {}", ctx.service);
        return Some(v.verdict(Style::Plain, &text, ", yet", Sev::Info, &text));
    };
    let mut endpoint = ctx.ep.clone();
    endpoint.inject = command;
    let mut answer = Vec::new();
    if let Some(proto) = ctx.facts.best() {
        let hello = ctx.session_hello(proto);
        if let Ok(mut client) = client::connect(&endpoint, &hello, ctx.identity.as_ref()).await {
            let deadline = Instant::now() + Duration::from_secs(1);
            while let Ok(Ok(bytes)) = timeout_at(deadline, client.recv()).await {
                answer.extend(bytes);
            }
            client.close().await;
        }
    }
    let answer = String::from_utf8_lossy(&answer);
    Some(if answer.lines().any(executed) {
        v.r.out("likely ");
        v.verdict(Style::High, BROKEN, "", Sev::High, "VULNERABLE")
    } else {
        v.good("", "not vulnerable")
    })
}
