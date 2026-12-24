//! Симуляция клиентов (`run_client_simulation`): серверу отправляются
//! записанные ClientHello браузеров и библиотек.

use crate::ctx::{Ctx, Proto, join_all};
use crate::data::{self, Client};
use crate::report::{Report, Sev, Style};
use crate::tls::client::{Depth, Reply, TempKey, probe_raw};
use crate::tls::hello::with_sni;

/// Раздел «Running client simulations».
pub async fn run(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    let service = match ctx.service.as_str() {
        "" if ctx.opts.assume_http => "HTTP",
        known => known,
    };
    if service.is_empty() {
        r.outln("Could not determine the protocol, only simulating generic clients.");
    }
    r.out("\n");
    r.headline(" Running client simulations ");
    if service == "HTTP" {
        r.headline("(HTTP) ");
    }
    r.headline("via sockets ");
    r.out("\n\n");
    let rfc = ctx.opts.mapping.prefers_rfc();
    let (kind, width) = if rfc {
        ("(IANA/RFC)", 50)
    } else {
        ("(OpenSSL)", 34)
    };
    r.outln(format!(
        " {:<29}{:<10}{:<width$}Forward Secrecy",
        "Browser",
        "Protocol",
        format!("Cipher Suite Name {kind}")
    ));
    r.outln("-".repeat(62 + width));

    // Пустое имя сервиса подходит к любому клиенту, как в testssl.sh.
    let clients: Vec<&Client> = data::clients()
        .iter()
        .filter(|client| client.current || ctx.opts.all_clients)
        .filter(|client| client.services == "ANY" || client.services.contains(service))
        .collect();
    let replies = join_all(clients.iter().map(|client| handshake(ctx, client))).await;
    for (client, reply) in clients.into_iter().zip(replies) {
        r.out(format!(" {:<29}", client.name));
        let id = format!("clientsimulation-{}", client.short);
        let agreed = reply.and_then(|reply| {
            let proto = match Proto::from_version(reply.version)? {
                Proto::Tls10 => "TLSv1.0",
                Proto::Ssl3 => "SSLv3  ",
                proto => proto.name(),
            };
            Some((proto, reply))
        });
        let Some((proto, reply)) = agreed else {
            r.outln("No connection");
            r.fileout(id, Sev::Info, "No connection");
            continue;
        };
        let (cipher, quality) = data::cipher(reply.cipher)
            .map_or((format!("{:#06x}", reply.cipher), 5), |cipher| {
                (cipher.name(rfc).to_owned(), cipher.quality())
            });
        r.out(format!("{proto}   "));
        let style = if ctx.opts.color > 2 {
            Style::quality(quality)
        } else {
            Style::Plain
        };
        r.pr(style, &cipher);
        r.out(" ".repeat(width.saturating_sub(cipher.len())));
        match &reply.key {
            Some(key) => {
                let (style, text) = secrecy(key);
                r.prln(style, text);
            }
            None => r.outln("No FS"),
        }
        r.fileout(id, Sev::Info, format!("{proto} {cipher}"));
    }
    r
}

/// Ответ сервера, если клиент согласился бы продолжить.
async fn handshake(ctx: &Ctx, client: &Client) -> Option<Reply> {
    let hello = match client.hello.first() {
        Some(0x16) => with_sni(&client.hello, ctx.ep.server_name())?,
        _ => client.hello.clone(),
    };
    let reply = probe_raw(&ctx.ep, &hello, Depth::Key).await.ok()?;
    let fits = |value: u16, (min, max): (i32, i32)| {
        let value = i32::from(value);
        (min == -1 || value >= min) && (max == -1 || value <= max)
    };
    let version = (client.lowest..=client.highest).contains(&reply.version);
    let group = reply
        .key
        .as_ref()
        .is_none_or(|key| key.family != "DH" || fits(key.bits, (client.min_dh, client.max_dh)));
    (version && group).then_some(reply)
}

/// Описание эфемерного ключа: `253 bit ECDH (X25519)`.
fn secrecy(key: &TempKey) -> (Style, String) {
    let bits = u32::from(key.bits);
    let family = match (key.family, key.name) {
        (_, "X25519" | "X448") => "ECDH",
        ("", kem) => return (Style::Good, format!("{kem:<12}")),
        (family, _) => family,
    };
    let style = if family == "DH" {
        Style::dh(bits)
    } else {
        Style::ecdh(bits)
    };
    let curve = if key.name.is_empty() {
        String::new()
    } else {
        format!("({})", key.name)
    };
    (
        style,
        format!("{:<12} {curve}", format!("{bits} bit {family}")),
    )
}
