//! Раздел «Testing protocols»: версии, NPN и ALPN.

use crate::ctx::{Ctx, Proto};
use crate::report::{Report, Sev, Style};
use crate::tls::client::{Attempt, Depth, attempt, probe};
use crate::tls::hello::{self, ext};
use crate::tls::sslv2::Ssl2;

/// Протоколы ALPN в порядке testssl.sh.
pub const ALPN: [&str; 13] = [
    "h2",
    "spdy/3.1",
    "http/1.1",
    "grpc-exp",
    "h2-fb",
    "spdy/1",
    "spdy/2",
    "spdy/3",
    "stun.turn",
    "stun.nat-discovery",
    "webrtc",
    "c-webrtc",
    "ftp",
];

/// Версия словами по четырём цифрам кода.
fn version_name(detected: &str) -> String {
    match detected {
        "0300" => "SSLv3".to_owned(),
        _ => {
            let code = u16::from_str_radix(detected, 16).unwrap_or(0x0301);
            format!("TLSv1.{}", code.saturating_sub(0x0301))
        }
    }
}

fn dotted(detected: &str) -> String {
    format!(
        "{}.{}",
        detected.get(..2).unwrap_or(""),
        detected.get(2..).unwrap_or("")
    )
}

/// Последняя подтверждённая версия: код и имя.
type Latest = Option<(u16, &'static str)>;

/// Печатает раздел о версиях протоколов.
#[must_use]
pub fn versions(ctx: &Ctx) -> Report {
    let mut r = Report::new(80);
    r.out("\n");
    r.headline(" Testing protocols ");
    let via = if ctx.ep.starttls.is_some() {
        "via sockets "
    } else {
        "via sockets except NPN+ALPN "
    };
    r.prln(Style::Underline, via);
    r.out("\n");
    ssl2(&mut r, &ctx.facts.ssl2);
    let mut latest: Latest = None;
    let [ssl3_try, tls10, tls11, tls12, tls13] = &ctx.facts.attempts;
    ssl3(&mut r, ssl3_try, &mut latest);
    old_tls(&mut r, Proto::Tls10, tls10, &mut latest);
    old_tls(&mut r, Proto::Tls11, tls11, &mut latest);
    tls_12(&mut r, tls12, tls13.code == 0, &mut latest);
    tls_13(&mut r, ctx, tls13, latest);
    r
}

fn plaintext(r: &mut Report, id: &str, what: &str) {
    let text = format!("{what} downgraded to STARTTLS plaintext");
    r.prln(Style::Warning, &text);
    r.fileout(id, Sev::Warn, text);
}

fn no_socket(r: &mut Report, id: &str) {
    r.prln(Style::Warning, "couldn't open socket");
    r.fileout(id, Sev::Warn, "couldn't be tested, socket problem");
}

fn ssl2(r: &mut Report, answer: &Ssl2) {
    r.bold(" SSLv2      ");
    match answer {
        Ssl2::NoSocket => no_socket(r, "SSLv2"),
        Ssl2::Refused => {
            r.prln(Style::Best, "not offered (OK)");
            r.fileout("SSLv2", Sev::Ok, "not offered");
        }
        Ssl2::StartTls => {
            r.out("likely ");
            r.pr(Style::Best, "not offered (OK), ");
            r.fileout("SSLv2", Sev::Ok, "likely not offered");
            let text = "received 4xx/5xx after STARTTLS handshake";
            r.prln(Style::Warning, text);
            r.fileout("SSLv2", Sev::Warn, text);
        }
        Ssl2::Offered { ciphers, .. } => {
            r.grade.cap('F', "SSLv2 is offered");
            if ciphers.is_empty() {
                r.prln(
                    Style::High,
                    "supported but couldn't detect a cipher and vulnerable to CVE-2015-3197 ",
                );
                r.fileout_cve(
                    "SSLv2",
                    Sev::High,
                    "offered, no cipher",
                    "CVE-2015-3197",
                    "CWE-310",
                    "",
                );
            } else {
                r.pr(
                    Style::Critical,
                    "offered (NOT ok), also VULNERABLE to DROWN attack",
                );
                r.outln(format!(" -- {} ciphers", ciphers.len()));
                let text = format!("vulnerable with {} ciphers", ciphers.len());
                r.fileout("SSLv2", Sev::Critical, text);
            }
        }
    }
}

fn ssl3(r: &mut Report, t: &Attempt, latest: &mut Latest) {
    let id = "SSLv3";
    r.bold(" SSLv3      ");
    match t.code {
        0 => {
            r.prln(Style::High, "offered (NOT ok)");
            r.fileout(id, Sev::High, "offered");
            *latest = Some((0x0300, "SSLv3"));
            r.grade.cap('B', "SSLv3 is offered");
        }
        2 => {
            let text = format!(
                "server responded with higher version number ({}) than requested by client",
                version_name(&t.detected)
            );
            r.prln(Style::Critical, format!("{text} (NOT ok)"));
            r.fileout(id, Sev::Critical, text);
        }
        3 => {
            r.pr(Style::Best, "not offered (OK), ");
            r.fileout(id, Sev::Ok, "not offered");
            plaintext(r, id, "SSL");
        }
        6 => no_socket(r, id),
        _ => {
            r.prln(Style::Best, "not offered (OK)");
            r.fileout(id, Sev::Ok, "not offered");
        }
    }
}

fn no_downgrade(r: &mut Report, id: &str, name: &str, suffix: &str) {
    let text = format!("connection failed rather than downgrading to {name}");
    r.prln(Style::Critical, format!(" -- {text}{suffix}"));
    r.fileout(id, Sev::Critical, text);
}

fn old_tls(r: &mut Report, proto: Proto, t: &Attempt, latest: &mut Latest) {
    let tls10 = proto == Proto::Tls10;
    let (id, label, name) = if tls10 {
        ("TLS1", " TLS 1      ", "TLSv1.0")
    } else {
        ("TLS1_1", " TLS 1.1    ", "TLSv1.1")
    };
    r.bold(label);
    match t.code {
        0 => {
            r.pr(Style::Low, "offered");
            r.outln(" (deprecated)");
            r.fileout(id, Sev::Low, "offered (deprecated)");
            *latest = Some((proto.version(), name));
            r.grade.cap(
                'B',
                if tls10 {
                    "TLS 1.0 offered"
                } else {
                    "TLS 1.1 offered"
                },
            );
        }
        2 if tls10 && t.detected == "0300" => {
            r.prln(Style::Medium, "not offered");
            r.fileout(id, Sev::Medium, "not offered, and downgraded to SSL");
        }
        2 => {
            r.pr(
                if tls10 { Style::Medium } else { Style::Plain },
                "not offered",
            );
            let detected = u16::from_str_radix(&t.detected, 16).unwrap_or(0);
            if detected > proto.version() {
                let text = format!(
                    "server responded with higher version number ({}) than requested by client",
                    version_name(&t.detected)
                );
                r.prln(Style::Critical, format!(" -- {text} (NOT ok)"));
                let prefix = if tls10 { "" } else { "not offered, " };
                r.fileout(id, Sev::Critical, format!("{prefix}{text}"));
            } else if latest.map(|(code, _)| code) == Some(detected) {
                r.out("\n");
                r.fileout(
                    id,
                    Sev::Critical,
                    "TLSv1.1 is not offered, and downgraded to a weaker protocol",
                );
            } else {
                r.prln(
                    Style::Critical,
                    " -- server supports TLSv1.0, but downgraded to SSLv3 (NOT ok)",
                );
                r.fileout(
                    id,
                    Sev::Critical,
                    "not offered, and downgraded to SSLv3 rather than TLSv1.0",
                );
            }
        }
        3 => {
            r.out("not offered, ");
            r.fileout(id, Sev::Ok, "not offered");
            plaintext(r, id, "TLS");
        }
        6 => no_socket(r, id),
        _ => {
            r.out("not offered");
            match latest {
                None => {
                    r.out("\n");
                    r.fileout(id, Sev::Info, "not offered");
                }
                Some((_, name)) => no_downgrade(r, id, name, if tls10 { " (NOT ok)" } else { "" }),
            }
        }
    }
}

fn tls_12(r: &mut Report, t: &Attempt, offers_13: bool, latest: &mut Latest) {
    let id = "TLS1_2";
    r.bold(" TLS 1.2    ");
    match t.code {
        0 => {
            r.prln(Style::Best, "offered (OK)");
            r.fileout(id, Sev::Ok, "offered");
            *latest = Some((0x0303, "TLSv1.2"));
        }
        2 => {
            r.grade.cap('C', "TLS 1.2 is not offered");
            r.pr(
                Style::Medium,
                "not offered and downgraded to a weaker protocol",
            );
            let detected = u16::from_str_radix(&t.detected, 16).unwrap_or(0);
            let name = version_name(&t.detected);
            match latest {
                Some((code, best)) if detected < *code => {
                    r.prln(
                        Style::Critical,
                        format!(" -- server supports {best}, but downgraded to {name}"),
                    );
                    let text = format!("not offered, and downgraded to {name} rather than {best}");
                    r.fileout(id, Sev::Critical, text);
                }
                Some((code, _)) if detected == *code => {
                    r.out("\n");
                    let text = "not offered and downgraded to a weaker protocol";
                    r.fileout(id, Sev::Medium, text);
                }
                _ if detected > 0x0303 => {
                    let text = format!(
                        "server responded with higher version number ({name}) than requested by client"
                    );
                    r.prln(Style::Critical, format!(" -- {text} (NOT ok)"));
                    r.fileout(id, Sev::Critical, format!("not offered, {text}"));
                }
                _ => {
                    let text = format!(
                        "server responded with version number {}",
                        dotted(&t.detected)
                    );
                    r.prln(Style::Critical, format!("{text} (NOT ok)"));
                    r.fileout(id, Sev::Critical, text);
                }
            }
        }
        3 => {
            r.out("not offered, ");
            r.fileout(id, Sev::Info, "not offered");
            r.grade.cap('C', "TLS 1.2 is not offered");
            plaintext(r, id, "TLS");
        }
        6 => no_socket(r, id),
        _ => {
            r.pr(
                if offers_13 {
                    Style::Plain
                } else {
                    Style::Medium
                },
                "not offered",
            );
            match latest {
                None if offers_13 => {
                    r.out("\n");
                    r.fileout(id, Sev::Info, "not offered");
                }
                None => {
                    r.out("\n");
                    r.fileout(id, Sev::Medium, "not offered");
                    r.grade.cap('C', "TLS 1.2 or TLS 1.3 are not offered");
                }
                Some((_, name)) => no_downgrade(r, id, name, ""),
            }
        }
    }
}

fn tls_13(r: &mut Report, ctx: &Ctx, t: &Attempt, latest: Latest) {
    let id = "TLS1_3";
    r.bold(" TLS 1.3    ");
    if t.code != 0 {
        r.grade.warn("TLS 1.3 is not supported");
    }
    match t.code {
        0 => {
            let mut drafts = ctx.facts.drafts.clone();
            let last = drafts.contains(&0x0304);
            drafts.retain(|code| *code != 0x0304);
            drafts.sort_unstable_by(|a, b| b.cmp(a));
            let mut names: Vec<String> = drafts
                .iter()
                .map(|code| format!("draft {}", code & 0xff))
                .collect();
            if last {
                names.push("final".to_owned());
            }
            let names = names.join(", ");
            r.pr(
                if last { Style::Best } else { Style::Plain },
                "offered (OK)",
            );
            r.outln(format!(": {names}"));
            let severity = if last { Sev::Ok } else { Sev::Info };
            r.fileout(id, severity, format!("offered with {names}"));
        }
        2 => {
            let detected = u16::from_str_radix(&t.detected, 16).unwrap_or(0);
            let name = version_name(&t.detected);
            match latest {
                Some((code, _)) if code == detected => {
                    r.outln("not offered and downgraded to a weaker protocol");
                    r.fileout(id, Sev::Info, "not offered + downgraded to weaker protocol");
                }
                Some((code, best)) if detected < code => {
                    r.out("not offered");
                    r.prln(
                        Style::Critical,
                        format!(" -- server supports {best}, but downgraded to {name}"),
                    );
                    let text = format!("not offered, and downgraded to {name} rather than {best}");
                    r.fileout(id, Sev::Critical, text);
                }
                _ => {
                    let text = format!(
                        "server responded with version number {}",
                        dotted(&t.detected)
                    );
                    r.out("not offered");
                    r.prln(Style::Critical, format!(" -- {text}"));
                    r.fileout(id, Sev::Critical, text);
                }
            }
        }
        3 => {
            r.out("not offered  ");
            r.fileout(id, Sev::Info, "not offered");
            plaintext(r, id, "TLS");
        }
        6 => no_socket(r, id),
        _ => {
            r.pr(Style::Low, "not offered");
            match latest {
                None => {
                    r.out("\n");
                    r.fileout(id, Sev::Low, "not offered");
                }
                Some((_, name)) => no_downgrade(r, id, name, ""),
            }
        }
    }
}

/// NPN и ALPN (`run_npn`, `run_alpn`).
pub async fn negotiation(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    if ctx.ep.starttls.is_some() {
        return r;
    }
    if !ctx.opts.fast {
        npn(ctx, &mut r).await;
    }
    alpn(ctx, &mut r).await;
    r
}

async fn npn(ctx: &Ctx, r: &mut Report) {
    r.bold(" NPN/SPDY   ");
    if ctx.ep.proxy.is_some() {
        let text = "not tested as proxies do not support proxying it";
        r.prln(Style::Warning, text);
        r.fileout("NPN", Sev::Warn, text);
        return;
    }
    if ctx.facts.only(Proto::Tls13) {
        r.prln(
            Style::Warning,
            "There's no such thing as NPN on TLS 1.3-only hosts",
        );
        r.fileout("NPN", Sev::Warn, "not possible for TLS 1.3-only hosts");
        return;
    }
    let t = attempt(
        &ctx.ep,
        &ctx.hello(0x0303, ctx.list(Proto::Tls12)),
        Depth::Hello,
    )
    .await;
    let list = t
        .reply
        .as_ref()
        .and_then(|reply| reply.npn())
        .unwrap_or_default()
        .join(", ");
    if list.is_empty() {
        r.outln("not offered");
        r.fileout("NPN", Sev::Info, "not offered");
    } else if ["h2", "spdy", "http"]
        .iter()
        .any(|name| list.contains(name))
    {
        r.outln(format!("{list} (advertised)"));
        r.fileout(
            "NPN",
            Sev::Info,
            format!("offered with {list} (advertised)"),
        );
    } else {
        let text = "please check manually, server response was ambiguous ...";
        r.prln(Style::Cyan, text);
        r.fileout("NPN", Sev::Info, text);
    }
}

async fn alpn(ctx: &Ctx, r: &mut Report) {
    r.bold(" ALPN/HTTP2 ");
    if ctx.ep.proxy.is_some() {
        let text = "not tested as proxies do not support proxying it";
        r.prln(Style::Warning, text);
        r.fileout("ALPN", Sev::Warn, text);
        return;
    }
    let mut other = String::new();
    let mut found = false;
    for name in ALPN {
        if !alpn_offered(ctx, name).await {
            continue;
        }
        if found {
            r.out(", ");
        }
        found = true;
        if name == "h2" {
            r.pr(Style::Good, name);
            r.fileout("ALPN_HTTP2", Sev::Ok, name);
        } else {
            r.out(name);
            other.push_str(name);
        }
    }
    if found {
        r.outln(" (offered)");
        if !other.is_empty() {
            r.fileout("ALPN", Sev::Info, other);
        }
    } else {
        r.outln("not offered");
        r.fileout("ALPN", Sev::Info, "not offered");
    }
}

/// Выбирает ли сервер протокол, если предложить только его. В TLS 1.3 ответ
/// приходит зашифрованным, поэтому там читается всё рукопожатие.
async fn alpn_offered(ctx: &Ctx, name: &str) -> bool {
    let chosen = if ctx.facts.offers(Proto::Tls12) || !ctx.facts.offers(Proto::Tls13) {
        let version = ctx
            .facts
            .best()
            .unwrap_or(Proto::Tls12)
            .version()
            .min(0x0303);
        let mut hello = ctx
            .hello(version, ctx.list(Proto::Tls12))
            .with(hello::alpn(&[name]));
        hello.omit.push(ext::NPN);
        probe(&ctx.ep, &hello, Depth::Hello).await
    } else {
        let hello = ctx.session_hello(Proto::Tls13).with(hello::alpn(&[name]));
        probe(&ctx.ep, &hello, Depth::Full).await
    };
    chosen.is_ok_and(|reply| reply.alpn().is_some_and(|value| value == name))
}
