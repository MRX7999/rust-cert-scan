//! Заголовки ответа HTTP (`run_http_header` и проверки после неё).

use crate::ctx::{Ctx, Http};
use crate::data;
use crate::report::{Report, Sev, Style};
use crate::sections::ciphers::has_word;
use crate::tls::crypto::sha256;
use crate::x509::{Cert, epoch};

const INDENT: &str = "                              ";
const HSTS_MIN: u64 = 180 * 86_400;
const HPKP_MIN: u64 = 30 * 86_400;
const HPKP_CAP: &str = "Problems with HTTP Public Key Pinning (HPKP)";

/// Слова, которые testssl.sh выделяет в баннерах. Длинные стоят раньше своих
/// частей.
const TOKENS: [&str; 44] = [
    "Unix",
    "Debian",
    "Win32",
    "Win64",
    "Ubuntu",
    "ubuntu",
    "buster",
    "stretch",
    "jessie",
    "squeeze",
    "wheezy",
    "lenny",
    "SUSE",
    "Red Hat Enterprise Linux",
    "Red Hat",
    "CentOS",
    "Via",
    "X-Forwarded",
    "X-TYPO3-Parsetime",
    "Liferay-Portal",
    "X-Cache-Lookup",
    "X-Cache",
    "X-Squid",
    "X-Server",
    "X-Varnish",
    "X-OWA-Version",
    "MicrosoftSharePointTeamServices",
    "X-Application-Context",
    "X-Version",
    "X-Powered-By",
    "X-UA-Compatible",
    "Link",
    "X-DNS-Prefetch-Control",
    "X-Rack-Cache",
    "X-Runtime",
    "X-Pingback",
    "X-Permitted-Cross-Domain-Policies",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "x-note",
    "x-global-transaction-id",
    "X-Global-Transaction-ID",
    "Alt-Svc",
    "system-wsgw-management-loopback",
];

/// Заголовки безопасности и уровень находки, если заголовок есть.
const SECURITY: [(&str, Sev); 20] = [
    ("X-Frame-Options", Sev::Ok),
    ("X-Content-Type-Options", Sev::Ok),
    ("Content-Security-Policy", Sev::Ok),
    ("X-Content-Security-Policy", Sev::Info),
    ("X-WebKit-CSP", Sev::Info),
    ("Content-Security-Policy-Report-Only", Sev::Ok),
    ("Expect-CT", Sev::Info),
    ("Permissions-Policy", Sev::Ok),
    ("Cross-Origin-Opener-Policy", Sev::Info),
    ("Cross-Origin-Resource-Policy", Sev::Info),
    ("Cross-Origin-Embedder-Policy", Sev::Info),
    ("X-XSS-Protection", Sev::Info),
    ("Access-Control-Allow-Origin", Sev::Info),
    ("Access-Control-Allow-Credentials", Sev::Info),
    ("Upgrade", Sev::Info),
    ("X-Served-By", Sev::Info),
    ("Referrer-Policy", Sev::Info),
    ("X-UA-Compatible", Sev::Info),
    ("Cache-Control", Sev::Info),
    ("Pragma", Sev::Info),
];

/// Начинается ли строка с `prefix` без учёта регистра.
fn starts(line: &str, prefix: &str) -> bool {
    line.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Значение заголовка, если строка о нём.
fn value_of<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let (key, value) = line.split_once(':')?;
    key.trim_start()
        .eq_ignore_ascii_case(name)
        .then(|| value.trim_start())
}

/// Дата HTTP в секундах Unix. Понимает три формата RFC 9110.
fn http_date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let (mut day, mut month, mut year, mut clock, mut shift) = (None, None, None, None, 0);
    for word in text.split([' ', ',', '-']).filter(|w| !w.is_empty()) {
        if word.contains(':') {
            let parts: Vec<i64> = word.split(':').filter_map(|n| n.parse().ok()).collect();
            let [h, m, s] = parts.as_slice() else {
                return None;
            };
            clock = Some(h * 3600 + m * 60 + s);
        } else if let Some(zone) = word.strip_prefix('+') {
            let zone: i64 = zone.parse().ok()?;
            shift = zone / 100 * 3600 + zone % 100 * 60;
        } else if let Ok(number) = word.parse::<i64>() {
            if day.is_none() {
                day = Some(number);
            } else {
                year = Some(match number {
                    0..=68 => number + 2000,
                    69..=99 => number + 1900,
                    _ => number,
                });
            }
        } else {
            let word = word.to_ascii_lowercase();
            if let Some(at) = MONTHS.iter().position(|m| word.starts_with(m)) {
                month = Some(i64::try_from(at).ok()? + 1);
            }
        }
    }
    Some(epoch(year?, month?, day?, clock? - shift))
}

/// Есть ли в строке адрес IPv4.
fn has_ipv4(line: &str) -> bool {
    let octet = |text: &str| {
        (text.len() == 1 || !text.starts_with('0')) && text.len() < 4 && text.parse::<u8>().is_ok()
    };
    let digits = |c: char| c.is_ascii_digit();
    let parts: Vec<&str> = line.split('.').collect();
    parts.windows(4).any(|four| {
        let [first, second, third, last] = four else {
            return false;
        };
        first.ends_with(digits) && octet(second) && octet(third) && last.starts_with(digits)
    })
}

/// Адрес узла за балансировщиком F5 BIG-IP, раскрытый значением cookie.
#[derive(Debug, PartialEq, Eq)]
enum F5 {
    Pool4(String),
    Routed4(String, String),
    Pool6(String),
    Routed6(String, String),
    Encrypted,
}

/// Порт в cookie записан байтами в обратном порядке.
fn f5_port(text: &str) -> Option<u16> {
    text.parse::<u16>().ok().map(u16::swap_bytes)
}

fn f5_ipv4(hex: &str) -> Option<String> {
    let number = u32::from_str_radix(hex, 16).ok()?;
    Some(std::net::Ipv4Addr::from(number).to_string())
}

fn f5_ipv6(hex: &str) -> String {
    let groups: Vec<String> = hex
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    format!("[{}]", groups.join(":"))
}

/// Разбирает значение cookie F5 (`sub_f5_bigip_check`).
fn f5(value: &str) -> Option<F5> {
    let numeric = |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_digit());
    let hex = |text: &str| {
        text.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'))
    };
    if let Some(rest) = value.strip_prefix('!') {
        return (value.len() == 81 && rest.ends_with('=')).then_some(F5::Encrypted);
    }
    if let Some(rest) = value.strip_prefix("vi") {
        let (address, port) = rest.split_once('.')?;
        let port = f5_port(port.split('.').next()?)?;
        return (address.len() == 32 && hex(address))
            .then(|| F5::Pool6(format!("{}:{port}", f5_ipv6(address))));
    }
    if let Some(rest) = value.strip_prefix("rd") {
        let (domain, rest) = rest.split_once('o')?;
        let (address, port) = rest.rsplit_once('o')?;
        let fits = numeric(domain) && domain.len() < 4 && address.len() == 32;
        if !fits || !numeric(port) || port.len() > 5 {
            return None;
        }
        // У адресов IPv4 впереди двадцать букв «o» или нулей и ffff.
        let mapped = address
            .get(..20)
            .is_some_and(|zeros| zeros.chars().all(|c| matches!(c, 'o' | '0')));
        let domain = domain.to_owned();
        return match address.get(20..24) {
            Some("ffff") if mapped => {
                let ip = f5_ipv4(address.get(24..)?)?;
                Some(F5::Routed4(domain, format!("{ip}:{port}")))
            }
            _ if hex(address) => Some(F5::Routed6(domain, format!("{}:{port}", f5_ipv6(address)))),
            _ => None,
        };
    }
    let mut parts = value.split('.');
    let (address, port, tail) = (parts.next()?, parts.next()?, parts.next()?);
    let fits = numeric(address) && (8..=10).contains(&address.len()) && tail.starts_with("0000");
    if !fits || !numeric(port) {
        return None;
    }
    let ip = std::net::Ipv4Addr::from(address.parse::<u32>().ok()?.to_le_bytes());
    Some(F5::Pool4(format!("{ip}:{}", f5_port(port)?)))
}

/// SPKI сертификата в виде значения HPKP.
fn pin(cert: &Cert) -> String {
    data::base64(&sha256(&cert.spki))
}

/// Проверки заголовков одного ответа.
struct Page<'a> {
    ctx: &'a Ctx,
    http: &'a Http,
    lines: Vec<String>,
    status: String,
    r: Report,
}

/// Раздел «Testing HTTP header response».
pub async fn run(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    if ctx.service != "HTTP" {
        return r;
    }
    r.out("\n");
    r.headline(format!(" Testing HTTP header response @ \"{}\" ", ctx.path));
    r.out("\n\n");
    let http = ctx.http().await;
    let lines: Vec<String> = http
        .map(|http| http.head().lines().map(str::to_owned).collect())
        .unwrap_or_default();
    let (Some(http), false) = (http, lines.is_empty()) else {
        silent(&mut r);
        return r;
    };
    let mut page = Page {
        ctx,
        http,
        lines,
        status: String::new(),
        r,
    };
    page.status();
    page.clock();
    page.addresses();
    page.hsts();
    page.hpkp().await;
    page.server_banner();
    page.application_banner();
    page.cookies();
    page.security();
    page.proxy_banner();
    page.r
}

/// Сервер ничего не ответил на запрос.
fn silent(r: &mut Report) {
    const LABEL: &str = " HTTP Status Code           ";
    r.bold(LABEL);
    r.pr(Style::Warning, "HTTP header reply empty. ");
    r.fileout("HTTP_status_code", Sev::Warn, "HTTP header reply empty");
    r.prln(Style::Warning, "No HTTP status code.");
    r.fileout("HTTP_status_code", Sev::Warn, "No HTTP status code");
    r.bold(LABEL);
    r.prln(Style::Magenta, "HTTP header was repeatedly zero.");
    r.outln("Skipping complete HTTP header section.");
    r.out("\n");
    r.fileout("scanProblem", Sev::Warn, "HTTP header was repeatedly zero.");
}

/// Печатает строку баннера, выделяя цифры и приметные слова
/// (`emphasize_stuff_in_headers`).
fn emphasize(r: &mut Report, text: &str) {
    let mut chars = text.chars();
    while !chars.as_str().is_empty() {
        let rest = chars.as_str();
        let token = TOKENS.iter().find(|token| rest.starts_with(**token));
        if let Some(token) = token {
            r.pr(Style::Token, token);
            chars = rest.strip_prefix(token).unwrap_or_default().chars();
        } else if let Some(c) = chars.next() {
            let style = if c.is_ascii_digit() {
                Style::Digit
            } else {
                Style::Plain
            };
            r.pr(style, c.encode_utf8(&mut [0; 4]));
        }
    }
    r.out("\n");
}

impl Page<'_> {
    /// Строки, которые начинаются с одного из имён.
    fn matching(&self, names: &[&str]) -> Vec<String> {
        self.lines
            .iter()
            .filter(|line| names.iter().any(|name| starts(line, name)))
            .cloned()
            .collect()
    }

    /// Значение заголовка (`match_httpheader_key`). О повторах сообщает и
    /// берёт первое.
    fn value(&mut self, name: &str, id: &str, first: bool) -> Option<String> {
        let values: Vec<String> = self
            .lines
            .iter()
            .filter_map(|line| value_of(line, name))
            .map(str::to_owned)
            .collect();
        let value = values.first()?.clone();
        if !first {
            self.r.out(INDENT);
        }
        if values.len() > 1 {
            self.r.pr(Style::Medium, "misconfiguration: ");
            self.r.pr(Style::Italic, name);
            self.r.pr(Style::Medium, format!(" {}x", values.len()));
            self.r.outln(" -- checking first one only");
            self.r.out(INDENT);
            self.r.fileout(
                format!("{id}_multiple"),
                Sev::Medium,
                format!("Multiple {id} headers. Using first header: {value}"),
            );
        }
        Some(value)
    }

    /// Код ответа (`run_http_header`).
    fn status(&mut self) {
        const ID: &str = "HTTP_status_code";
        self.r.bold(" HTTP Status Code           ");
        let line = self.lines.iter().find(|line| line.starts_with("HTTP/"));
        let code = line.and_then(|line| line.split_whitespace().nth(1));
        let (Some(line), Some(code)) = (line, code) else {
            self.r.prln(Style::Warning, "No HTTP status code.");
            self.r.fileout(ID, Sev::Warn, "No HTTP status code");
            return;
        };
        self.status = code.to_owned();
        let message = line.split(code).nth(1).unwrap_or_default();
        let full = format!("{code}{message}");
        let at = format!("{full} (\"{}\")", self.ctx.path);
        self.r.out(format!("  {full}"));
        match code {
            "301" | "302" | "307" | "308" => {
                let target = self
                    .lines
                    .iter()
                    .filter_map(|line| value_of(line, "Location"))
                    .collect::<String>();
                self.r.out(", redirecting to \"");
                self.r.pr(Style::Url, &target);
                self.r.out("\"");
                if target.contains("http://") {
                    self.r
                        .pr(Style::High, " -- Redirect to insecure URL (NOT ok)");
                    self.r.fileout(
                        "insecure_redirect",
                        Sev::High,
                        format!("Redirect to insecure URL: \"{target}\""),
                    );
                }
                self.r.fileout(ID, Sev::Info, at);
            }
            "200" | "204" | "403" | "405" => self.r.fileout(ID, Sev::Info, at),
            "206" => {
                self.r.out(" -- WHAT?");
                self.r.fileout(ID, Sev::Info, format!("{at} -- WHAT?"));
            }
            "400" => {
                self.r.pr(Style::Cyan, " (Hint: better try another URL)");
                self.r
                    .fileout(ID, Sev::Info, format!("{at} -- better try another URL"));
            }
            "401" => {
                let asks = self.matching(&["WWW-Authenticate"]);
                if !asks.is_empty() {
                    self.r.out("  ");
                    self.r.out(asks.concat());
                }
                self.r
                    .fileout(ID, Sev::Info, format!("{at} -- {}", asks.join("\n")));
            }
            "404" => {
                self.r.out(format!(
                    " (Hint: supply a path which doesn't give a \"{full}\")"
                ));
                self.r.fileout(ID, Sev::Info, at);
            }
            _ => {
                self.r
                    .pr(Style::Warning, format!(". Oh, didn't expect \"{full}\""));
                self.r.fileout(
                    ID,
                    Sev::Warn,
                    format!("Unexpected {full} @ \"{}\"", self.ctx.path),
                );
            }
        }
        self.r.out("\n");
    }

    /// Часы сервера по заголовкам `Date` и `Age` (`run_http_date`).
    fn clock(&mut self) {
        const ID: &str = "HTTP_clock_skew";
        let find = |name| self.lines.iter().find_map(|line| value_of(line, name));
        let date = find("Date").map(str::to_owned);
        let age = find("Age").map(|age| age.trim().to_owned());
        self.r.bold(" HTTP clock skew              ");
        let Some(date) = date.filter(|date| !date.is_empty()) else {
            const NONE: &str = "Got no HTTP time, maybe try different URL?";
            self.r.outln(NONE);
            self.r.fileout(ID, Sev::Info, NONE);
            return;
        };
        let time = http_date(&date);
        let seconds = age.as_deref().map(str::parse::<i64>);
        let since = seconds.clone().and_then(Result::ok).unwrap_or(0);
        let skew = match time.unwrap_or(0) + since - self.http.at {
            0 => "0".to_owned(),
            skew => format!("{skew:+}"),
        };
        self.r.out(format!("{skew} sec from localtime"));
        self.r
            .fileout(ID, Sev::Info, format!("{skew} seconds from localtime"));
        if let Some(time) = time {
            self.r
                .fileout("HTTP_headerTime", Sev::Info, time.to_string());
        }
        match seconds {
            Some(Ok(seconds)) if seconds >= 0 => {
                self.r.out("\n");
                self.r.bold(" HTTP Age");
                self.r
                    .out(format!(" (RFC 7234)          {}", age.unwrap_or_default()));
                self.r
                    .fileout("HTTP_headerAge", Sev::Info, format!("{seconds} seconds"));
            }
            Some(_) => {
                self.r.out("\n");
                self.r.bold(" HTTP Age");
                self.r.out(" (RFC 7234)          NaN, ");
                self.r
                    .pr(Style::Low, "RFC 7234, sec 1.2.1. requires numbers");
                self.r.fileout(
                    "HTTP_headerAge",
                    Sev::Low,
                    "NaN was not a non-negative integer, see RFC 7234, sec 1.2.1.",
                );
            }
            None => {}
        }
        self.r.out("\n");
    }

    /// Внутренние адреса в заголовках (`match_ipv4_httpheader`).
    fn addresses(&mut self) {
        const SKIPPED: [&str; 5] = [
            "Content-Security-Policy",
            "MicrosoftSharePointTeamServices",
            "X-OWA-Version",
            "Location",
            "Server: ",
        ];
        let mut hint = "(check if it's your IP address or e.g. a cluster IP)";
        for line in self.lines.clone() {
            let lower = line.to_ascii_lowercase();
            if !has_ipv4(&line)
                || lower.contains("pagespeed")
                || lower.contains("page-speed")
                || SKIPPED.iter().any(|name| starts(&line, name))
            {
                continue;
            }
            if hint.is_empty() {
                self.r.out(INDENT);
            } else {
                self.r.bold(" IPv4 address in header       ");
            }
            let line = line.trim();
            self.r.pr(Style::Medium, line);
            self.r.outln(format!("\n{INDENT}{hint}"));
            self.r.fileout_cve(
                "ipv4_in_header",
                Sev::Medium,
                format!("{line} {hint}"),
                "",
                "CWE-212",
                "",
            );
            hint = "";
        }
    }

    /// Действие заголовка на поддомены (`includeSubDomains`).
    fn subdomains(&mut self, text: &str) -> bool {
        let found = has_word(&text.to_ascii_lowercase(), "includesubdomains");
        if found {
            self.r.pr(Style::Good, ", includeSubDomains");
        } else {
            self.r.pr(Style::LiteCyan, ", just this domain");
        }
        found
    }

    /// Пометка для списков предзагрузки (`preload`).
    fn preload(&mut self, text: &str) -> bool {
        let found = has_word(&text.to_ascii_lowercase(), "preload");
        if found {
            self.r.pr(Style::Good, ", preload");
        }
        found
    }

    /// Strict-Transport-Security (`run_hsts`).
    fn hsts(&mut self) {
        self.r.bold(" Strict Transport Security    ");
        let Some(value) = self.value("Strict-Transport-Security", "HSTS", true) else {
            self.r.prln(Style::Low, "not offered");
            self.r.fileout("HSTS", Sev::Low, "not offered");
            return;
        };
        let age = value.split_once('=').map_or(&*value, |(_, rest)| rest);
        let age = age.split(';').next().unwrap_or_default();
        let age = age.trim_end().trim_matches('"');
        let valid = age.starts_with(|c: char| ('1'..='9').contains(&c))
            && age.chars().all(|c| c.is_ascii_digit());
        if valid {
            let seconds: u64 = age.parse().unwrap_or(u64::MAX);
            let days = seconds / 86_400;
            if seconds >= HSTS_MIN {
                self.r.pr(Style::Good, format!("{days} days"));
                self.r.out(format!("={age} s"));
                self.r.fileout(
                    "HSTS_time",
                    Sev::Ok,
                    format!("{days} days (={age} seconds) > {HSTS_MIN} seconds"),
                );
            } else {
                self.r.pr(
                    Style::Medium,
                    format!(
                        "{age} s = {days} days is too short ( >= {HSTS_MIN} seconds recommended)"
                    ),
                );
                self.r.fileout(
                    "HSTS_time",
                    Sev::Medium,
                    format!("max-age too short. {days} days (={age} seconds) < {HSTS_MIN} seconds"),
                );
                self.r.grade.warn("HSTS max-age is too short");
            }
        } else {
            self.r.pr(
                Style::Medium,
                format!("misconfiguration: \\'{age}\\' is not a valid max-age specification"),
            );
            self.r.fileout(
                "HSTS_time",
                Sev::Medium,
                "misconfiguration, specified not a number for max-age",
            );
            self.r.grade.warn("HSTS max-age is misconfigured");
        }
        if self.subdomains(&value) {
            self.r
                .fileout("HSTS_subdomains", Sev::Ok, "includes subdomains");
        } else {
            self.r
                .fileout("HSTS_subdomains", Sev::Info, "only for this domain");
        }
        if self.preload(&value) {
            self.r
                .fileout("HSTS_preload", Sev::Ok, "domain IS marked for preloading");
        } else {
            self.r.fileout(
                "HSTS_preload",
                Sev::Info,
                "domain is NOT marked for preloading",
            );
        }
        self.r.out("\n");
    }

    /// Какой из заголовков HPKP разбирать.
    fn pins_header(&mut self) -> Option<String> {
        let own = self.matching(&["Public-Key-Pins:"]);
        let trial = self.matching(&["Public-Key-Pins-Report-Only:"]);
        let chosen = own.first().or_else(|| trial.first())?.clone();
        match (own.len(), trial.len()) {
            (2.., _) => {
                self.r.pr(
                    Style::Medium,
                    "Misconfiguration, multiple Public-Key-Pins headers",
                );
                self.r.outln(", taking first line");
                self.r.fileout(
                    "HPKP_error",
                    Sev::Medium,
                    "multiple Public-Key-Pins in header",
                );
                self.r.grade.cap('A', HPKP_CAP);
            }
            (_, 2..) => {
                self.r
                    .outln("Multiple HPKP headers (Report-Only), taking first line");
                self.r.fileout(
                    "HPKP_notice",
                    Sev::Info,
                    "multiple Public-Key-Pins-Report-Only in header",
                );
                self.r.out(INDENT);
                return trial.into_iter().next();
            }
            (1, 1) => self.r.outln(
                "Public-Key-Pins + Public-Key-Pins-Report-Only detected. Continue with first one",
            ),
            (1, _) => return Some(chosen),
            _ => {
                self.r.outln("Public-Key-Pins-Only detected");
                self.r
                    .fileout("HPKP_SPKIs", Sev::Info, "Only Public-Key-Pins-Report-Only");
            }
        }
        self.r.out(INDENT);
        Some(chosen)
    }

    /// Public-Key-Pins (`run_hpkp`).
    async fn hpkp(&mut self) {
        self.r.bold(" Public Key Pinning           ");
        let Some(header) = self.pins_header() else {
            self.r.outln("--");
            self.r
                .fileout("HPKP", Sev::Info, "No support for HTTP Public Key Pinning");
            return;
        };
        let body = header.split_once(':').map_or("", |(_, body)| body);
        let parts: Vec<String> = body
            .split(';')
            .map(|part| part.replace('"', "").trim_start().to_owned())
            .collect();
        let count = parts.iter().filter(|part| part.contains("pin-sha")).count();
        if count == 1 {
            self.r.pr(
                Style::High,
                "Only one key pinned (NOT ok), means the site may become unavailable in the future, ",
            );
            self.r
                .fileout("HPKP_SPKIs", Sev::High, "Only one key pinned");
            self.r.grade.cap('A', HPKP_CAP);
        } else {
            self.r.pr(Style::Good, count.to_string());
            self.r.out(" keys, ");
            self.r.fileout(
                "HPKP_SPKIs",
                Sev::Ok,
                format!("{count} keys pinned in header"),
            );
        }
        let value = |part: &String| part.split('=').nth(1).unwrap_or_default().to_owned();
        let age: u64 = parts
            .iter()
            .find(|part| part.contains("max-age"))
            .map(value)
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or(0);
        let days = age / 86_400;
        if age >= HPKP_MIN {
            self.r.pr(Style::Good, format!("{days} days"));
            self.r.out(format!("={age} s"));
            self.r.fileout(
                "HPKP_age",
                Sev::Ok,
                format!("HPKP age is set to {days} days ({age} sec)"),
            );
        } else {
            let least = HPKP_MIN / 86_400;
            self.r.out(format!("{age} s = "));
            self.r.pr(
                Style::Medium,
                format!("{days} days (< {HPKP_MIN} s = {least} days is not good enough)"),
            );
            self.r.fileout(
                "HPKP_age",
                Sev::Medium,
                format!(
                    "age is set to {days} days ({age} sec) < {HPKP_MIN} s = {least} days is not good enough."
                ),
            );
            self.r.grade.cap('A', HPKP_CAP);
        }
        let text = parts.join("\n");
        let scope = if self.subdomains(&text) {
            "is valid for subdomains as well"
        } else {
            "is valid for this domain only"
        };
        self.r.fileout("HPKP_subdomains", Sev::Info, scope);
        let marked = if self.preload(&text) {
            "IS marked for browser preloading"
        } else {
            "NOT marked for browser preloading"
        };
        self.r.fileout("HPKP_preload", Sev::Info, marked);
        let pins: Vec<String> = parts
            .iter()
            .filter(|part| part.contains("pin"))
            .map(value)
            .map(|pin| pin.trim().to_owned())
            .filter(|pin| !pin.is_empty())
            .collect();
        self.attribute(&pins).await;
    }

    /// Кому принадлежат ключи HPKP: сертификату узла, промежуточному или
    /// корневому центру. Остальные считаются запасными.
    async fn attribute(&mut self, pins: &[String]) {
        const NEXT: &str = "\n                   ";
        let survey = self.ctx.survey().await;
        let mut matched = false;
        let mut backups: Vec<(String, &str)> = Vec::new();
        for own in pins {
            let id = format!("HPKP_{own}");
            let full = format!("{own}=");
            if survey.hosts.iter().any(|host| pin(&host.cert) == full) {
                matched = true;
                self.r.out(format!("{NEXT}Host cert: "));
                self.r.pr(Style::Good, own);
                self.r.fileout(
                    id,
                    Sev::Ok,
                    format!("SPKI {own} matches the host certificate"),
                );
                continue;
            }
            let above = survey.hosts.iter().flat_map(|host| &host.chain);
            if let Some(cert) = above.clone().find(|cert| pin(cert) == full) {
                matched = true;
                let name = cert
                    .subject
                    .awk("CN")
                    .pop()
                    .unwrap_or_else(|| cert.subject.oneline());
                self.r.out(format!("{NEXT}Sub CA:    "));
                self.r.pr(Style::Good, own);
                self.r.pr(Style::Italic, format!(" {name}"));
                self.r.fileout(
                    id,
                    Sev::Ok,
                    format!(
                        "SPKI {own} matches Intermediate CA \"{name}\" pinned in the HPKP header"
                    ),
                );
                continue;
            }
            let Some(root) = data::ca_by_pin(&full) else {
                self.r.fileout(
                    id,
                    Sev::Info,
                    format!("SPKI {own} doesn't match anything. This is ok for a backup for any certificate"),
                );
                backups.push((own.clone(), ""));
                continue;
            };
            matched = true;
            let leaves = survey.hosts.iter().map(|host| &host.cert);
            if leaves
                .chain(above)
                .any(|cert| cert.issuer.awk("CN").iter().any(|name| name == root))
            {
                self.r.out(format!("{NEXT}Root CA:   "));
                self.r.pr(Style::Good, own);
                self.r.pr(Style::Italic, format!(" {root}"));
                self.r.fileout(
                    id,
                    Sev::Info,
                    format!(
                        "SPKI {own} matches Root CA \"{root}\" pinned. (Root CA part of the chain)"
                    ),
                );
            } else {
                self.r.fileout(
                    id,
                    Sev::Info,
                    format!("SPKI {own} matches Root CA \"{root}\" pinned. (Root backup SPKI)"),
                );
                backups.push((own.clone(), root));
            }
        }
        self.r.out(format!("{NEXT}Backups:   "));
        if backups.is_empty() {
            self.r.out("\n");
        }
        for (index, (own, root)) in backups.iter().enumerate() {
            if index > 0 {
                self.r.out(INDENT);
            }
            if root.is_empty() {
                self.r.outln(own);
            } else {
                self.r.pr(Style::Good, own);
                self.r.prln(Style::Italic, format!(" {root}"));
            }
        }
        if !matched {
            if !backups.is_empty() {
                self.r.out("                             ");
            }
            self.r.prln(Style::High, " No matching key for SPKI found ");
            self.r.fileout(
                "HPKP_SPKImatch",
                Sev::High,
                "None of the SPKI match your host certificate, intermediate CA or known root CAs. Bricked site?",
            );
            self.r.grade.cap('A', HPKP_CAP);
        }
        if backups.is_empty() {
            const RISK: &str = "No backup keys found. Loss/compromise of the currently pinned key(s) will lead to bricked site.";
            self.r.prln(Style::High, format!(" {RISK} "));
            self.r.fileout("HPKP_backup", Sev::High, RISK);
            self.r.grade.cap('A', HPKP_CAP);
        }
    }

    /// Заголовок Server (`run_server_banner`).
    fn server_banner(&mut self) {
        const ID: &str = "banner_server";
        self.r.bold(" Server banner                ");
        let values: Vec<&str> = self
            .lines
            .iter()
            .filter_map(|line| value_of(line, "Server"))
            .collect();
        if values.is_empty() {
            self.r.outln("(no \"Server\" line in header, interesting!)");
            self.r.fileout(
                ID,
                Sev::Info,
                "No Server banner line in header, interesting!",
            );
            return;
        }
        let banner = values.concat();
        if banner.is_empty() {
            self.r.outln("exists but empty string");
            self.r.fileout(ID, Sev::Info, "Server banner is empty");
        } else {
            emphasize(&mut self.r, &banner);
            self.r.fileout(ID, Sev::Info, banner);
        }
    }

    /// Печатает строки баннеров столбцом.
    fn banners(&mut self, lines: &[String]) {
        for (index, line) in lines.iter().enumerate() {
            if index > 0 {
                self.r.out(INDENT);
            }
            emphasize(&mut self.r, line);
        }
    }

    /// Заголовки приложений (`run_appl_banner`).
    fn application_banner(&mut self) {
        const ID: &str = "banner_application";
        self.r.bold(" Application banner           ");
        let lines = self.matching(&[
            "X-Powered-By",
            "X-AspNet-Version",
            "X-Version",
            "Liferay-Portal",
            "X-TYPO3-Parsetime",
            "X-OWA-Version",
            "MicrosoftSharePointTeamServices",
        ]);
        if lines.is_empty() {
            self.r.outln("--");
            self.r.fileout(ID, Sev::Info, "No application banner found");
        } else {
            self.banners(&lines);
            self.r.fileout(ID, Sev::Info, lines.join(", "));
        }
    }

    /// Флаги cookie (`run_cookie_flags`).
    fn cookies(&mut self) {
        let path = self.ctx.path.clone();
        let (hint, note) = if self.status.contains("20") {
            (String::new(), "")
        } else if self.status.contains("301") || self.status.contains("302") {
            (
                " -- maybe better try target URL of 30x".to_owned(),
                " (30x detected, better try target URL of 30x)",
            )
        } else {
            (
                format!(
                    " -- HTTP status {} signals you maybe missed the web application",
                    self.status
                ),
                " (maybe missed the application)",
            )
        };
        self.r.bold(" Cookie(s)                    ");
        let cookies = self.matching(&["Set-Cookie"]);
        let total = cookies.len();
        if total == 0 {
            self.r.outln(format!("(none issued at \"{path}\"){hint}"));
            self.r
                .fileout("cookie_count", Sev::Info, format!("0 at \"{path}\"{note}"));
            return;
        }
        self.r.out(format!("{total} issued: "));
        self.r.fileout(
            "cookie_count",
            Sev::Info,
            format!("{total} at \"{path}\"{note}"),
        );
        for (flag, id, tail) in [
            ("secure", "cookie_secure", ""),
            ("HttpOnly", "cookie_httponly", note),
        ] {
            let lower = flag.to_ascii_lowercase();
            let with = cookies
                .iter()
                .filter(|line| line.to_ascii_lowercase().contains(&lower))
                .count();
            match (with, total) {
                (0, 1) => self.r.pr(Style::Medium, "NOT"),
                (0, _) => self.r.pr(Style::Medium, "NONE"),
                _ => self.r.pr(Style::Good, format!("{with}/{total}")),
            }
            self.r.out(format!(" {flag}"));
            if id == "cookie_secure" {
                self.r.out(", ");
            }
            if with == total {
                self.r.fileout(
                    id,
                    Sev::Ok,
                    format!("All ({total}) at \"{path}\" marked as {flag}{tail}"),
                );
            } else {
                self.r.fileout(
                    id,
                    Sev::Info,
                    format!("{with}/{total} at \"{path}\" marked as {flag}{tail}"),
                );
            }
        }
        self.r.outln(hint);
        for line in &cookies {
            let pair = line.split_whitespace().nth(1).unwrap_or_default();
            if let Some((name, value)) = pair.trim_end_matches(';').split_once('=') {
                self.balancer(name, value);
            }
        }
    }

    /// Cookie балансировщика F5 BIG-IP.
    fn balancer(&mut self, name: &str, value: &str) {
        const ID: &str = "cookie_bigip_f5";
        let (what, domain, address) = match f5(value) {
            None => return,
            Some(F5::Encrypted) => {
                self.r.out(format!("{INDENT}Encrypted F5 cookie named "));
                self.r.pr(Style::Italic, name);
                self.r.outln(" detected");
                self.r
                    .fileout(ID, Sev::Info, format!("encrypted F5 cookie named {name}"));
                return;
            }
            Some(F5::Pool4(address)) => ("IPv4", None, address),
            Some(F5::Pool6(address)) => ("IPv6", None, address),
            Some(F5::Routed4(domain, address)) => ("IPv4", Some(domain), address),
            Some(F5::Routed6(domain, address)) => ("IPv6", Some(domain), address),
        };
        let place = if let Some(domain) = domain {
            self.r
                .out(format!("{INDENT}F5 cookie ({what} pool in routed domain "));
            self.r.pr(Style::Medium, &domain);
            self.r.out("): ");
            format!("{what} pool member in routed domain {domain}")
        } else {
            self.r
                .out(format!("{INDENT}F5 cookie (default {what} pool member): "));
            format!("default {what} pool member")
        };
        self.r.pr(Style::Italic, format!("{name} "));
        self.r.prln(Style::Medium, &address);
        self.r.fileout_cve(
            ID,
            Sev::Medium,
            format!("Information leakage: F5 cookie {name} {value} is {place} {address}"),
            "",
            "CWE-212",
            "",
        );
    }

    /// Заголовки безопасности (`run_security_headers`).
    fn security(&mut self) {
        self.r.bold(" Security headers             ");
        let mut first = true;
        for (name, severity) in SECURITY {
            let Some(value) = self.value(name, name, first) else {
                continue;
            };
            first = false;
            let style = if severity == Sev::Ok {
                Style::Good
            } else {
                Style::Plain
            };
            self.r.pr(style, name);
            // testssl.sh считает ширину без двух первых букв имени.
            let short = name.get(2..).unwrap_or_default();
            let wrapped = self
                .r
                .wrap(&format!("{short}: {value}"), &format!("{INDENT}  "));
            self.r
                .outln(wrapped.strip_prefix(short).unwrap_or(&wrapped));
            self.r.fileout(name, severity, value);
        }
        if first {
            self.r.prln(Style::Medium, "--");
            self.r.fileout("security_headers", Sev::Medium, "--");
        }
    }

    /// Заголовки обратных прокси (`run_rp_banner`).
    fn proxy_banner(&mut self) {
        self.r.bold(" Reverse Proxy banner         ");
        let lines = self.matching(&[
            "Via:",
            "X-Cache",
            "X-Squid",
            "X-Varnish:",
            "X-Server-Name:",
            "X-Server-Port:",
            "x-forwarded",
            "Forwarded",
        ]);
        let finding = if lines.is_empty() {
            self.r.outln("--");
            "--".to_owned()
        } else {
            self.banners(&lines);
            lines.concat()
        };
        self.r
            .fileout_cve("banner_reverseproxy", Sev::Info, finding, "", "CWE-200", "");
        self.r.out("\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_in_all_http_formats() {
        for text in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(http_date(text), Some(784_111_777), "{text}");
        }
        assert_eq!(http_date("0"), None);
    }

    #[test]
    fn addresses_need_four_octets() {
        assert!(has_ipv4("X-Upstream: 10.1.2.3"));
        assert!(has_ipv4("X-Backend: http://192.168.0.10:8080/"));
        assert!(!has_ipv4("X-Powered-By: PHP/7.4.3"));
        assert!(!has_ipv4("X-Version: 1.300.2.4"));
        assert!(!has_ipv4("X-Version: 1.02.3.4"));
    }

    /// Примеры из статьи F5 K6917.
    #[test]
    fn balancer_cookies() {
        assert_eq!(
            f5("1677787402.36895.0000"),
            Some(F5::Pool4("10.1.1.100:8080".into()))
        );
        assert_eq!(
            f5("vi20010112000000000000000000000030.20480"),
            Some(F5::Pool6(
                "[2001:0112:0000:0000:0000:0000:0000:0030]:80".into()
            ))
        );
        assert_eq!(
            f5("rd5o00000000000000000000ffffc0000201o80"),
            Some(F5::Routed4("5".into(), "192.0.2.1:80".into()))
        );
        assert_eq!(
            f5("rd3o20010112000000000000000000000030o80"),
            Some(F5::Routed6(
                "3".into(),
                "[2001:0112:0000:0000:0000:0000:0000:0030]:80".into()
            ))
        );
        assert_eq!(f5(&format!("!{}=", "a".repeat(79))), Some(F5::Encrypted));
        for other in ["", "abc", "rd", "vi", "!short=", "12345678.1.1", "é.é.0000"] {
            assert_eq!(f5(other), None, "{other}");
        }
    }
}
