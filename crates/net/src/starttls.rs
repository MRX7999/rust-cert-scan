//! Преамбула STARTTLS перед ClientHello.
//!
//! Диалоги smtp, lmtp, pop3, imap, ftp, xmpp, xmpp-server, nntp, sieve,
//! ldap, postgres, mysql и telnet повторяют последовательность testssl.sh
//! 3.2.5. IRC в 3.2.5 помечен как неподдерживаемый (`FIXME`); здесь это
//! диалог IRCv3 STARTTLS, на который ссылается сам testssl: приветствие,
//! `STARTTLS`, ответ `670`. Это не сырой TLS на том же порту.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Протокол, который надо довести до STARTTLS до рукопожатия TLS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    /// SMTP, RFC 3207.
    Smtp,
    /// LMTP, тот же диалог с `LHLO`.
    Lmtp,
    /// POP3, RFC 2595.
    Pop3,
    /// IMAP, RFC 2595.
    Imap,
    /// FTP `AUTH TLS`, RFC 4217.
    Ftp,
    /// XMPP-клиент, RFC 6120.
    Xmpp,
    /// XMPP-сервер, пространство `jabber:server`.
    XmppServer,
    /// Telnet, байты из testssl.sh 3.2.5.
    Telnet,
    /// LDAP extended request, RFC 4511.
    Ldap,
    /// IRC STARTTLS, IRCv3 tls-3.1. В testssl.sh 3.2.5 сокетный диалог не реализован.
    Irc,
    /// NNTP, RFC 4642.
    Nntp,
    /// ManageSieve, RFC 5804.
    Sieve,
    /// PostgreSQL SSLRequest.
    Postgres,
    /// MySQL capability packet с `CLIENT_SSL`.
    Mysql,
}

impl Protocol {
    /// Имя для `--starttls` и поля отчёта.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Lmtp => "lmtp",
            Self::Pop3 => "pop3",
            Self::Imap => "imap",
            Self::Ftp => "ftp",
            Self::Xmpp => "xmpp",
            Self::XmppServer => "xmpp-server",
            Self::Telnet => "telnet",
            Self::Ldap => "ldap",
            Self::Irc => "irc",
            Self::Nntp => "nntp",
            Self::Sieve => "sieve",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
        }
    }

    /// Разбор флага. Принимает и суффикс `s` (`smtps`), как testssl.sh.
    /// Имена, которые сами кончаются на `s` (`postgres`), не обрезаются.
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let name = value.trim();
        if let Some(protocol) = Self::from_name(name) {
            return Ok(protocol);
        }
        if let Some(stripped) = name.strip_suffix('s')
            && let Some(protocol) = Self::from_name(stripped)
        {
            return Ok(protocol);
        }
        Err(
            "expected smtp, lmtp, pop3, imap, ftp, xmpp, xmpp-server, telnet, ldap, irc, nntp, sieve, postgres or mysql",
        )
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "smtp" => Self::Smtp,
            "lmtp" => Self::Lmtp,
            "pop3" => Self::Pop3,
            "imap" => Self::Imap,
            "ftp" => Self::Ftp,
            "xmpp" => Self::Xmpp,
            "xmpp-server" => Self::XmppServer,
            "telnet" => Self::Telnet,
            "ldap" => Self::Ldap,
            "irc" => Self::Irc,
            "nntp" => Self::Nntp,
            "sieve" => Self::Sieve,
            "postgres" => Self::Postgres,
            "mysql" => Self::Mysql,
            _ => return None,
        })
    }
}

/// Доводит уже открытый поток до момента, когда можно слать ClientHello.
///
/// # Errors
///
/// Сервер не объявил STARTTLS, ответил отказом или не уложился в `timeout`.
pub async fn upgrade<S>(
    stream: &mut S,
    protocol: Protocol,
    host: &str,
    timeout: Duration,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    upgrade_with(stream, protocol, host, timeout, "").await
}

/// То же, что [`upgrade`], но в одном пакете с командой STARTTLS уходит ещё
/// `extra`. Сервер обязан отбросить эти байты: если он выполнит их уже внутри
/// TLS, команды можно подмешать извне (CVE-2011-0411). Учитывается только для
/// SMTP, LMTP, POP3 и IMAP.
///
/// # Errors
///
/// Те же, что у [`upgrade`].
pub async fn upgrade_with<S>(
    stream: &mut S,
    protocol: Protocol,
    host: &str,
    timeout: Duration,
    extra: &str,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    match protocol {
        Protocol::Smtp => text_smtp(stream, deadline, "EHLO certscan\r\n", extra).await,
        Protocol::Lmtp => text_smtp(stream, deadline, "LHLO certscan\r\n", extra).await,
        Protocol::Pop3 => {
            read_until(stream, deadline, |text| line_has(text, "+OK")).await?;
            send(stream, format!("STLS\r\n{extra}").as_bytes()).await?;
            read_until(stream, deadline, |text| line_has(text, "+OK")).await?;
            Ok(())
        }
        Protocol::Imap => {
            read_until(stream, deadline, |text| ends_code(text, "* OK ")).await?;
            send(stream, b"a001 CAPABILITY\r\n").await?;
            let caps = read_until(stream, deadline, |text| ends_code(text, "a001 OK ")).await?;
            if !caps.contains("STARTTLS") {
                return Err("IMAP capabilities do not advertise STARTTLS".to_owned());
            }
            send(stream, format!("a002 STARTTLS\r\n{extra}").as_bytes()).await?;
            read_until(stream, deadline, |text| ends_code(text, "a002 OK ")).await?;
            Ok(())
        }
        Protocol::Ftp => {
            read_until(stream, deadline, |text| final_code(text, "220")).await?;
            send(stream, b"FEAT\r\n").await?;
            let feat = read_until(stream, deadline, |text| final_code(text, "211")).await?;
            if !feat.contains("AUTH") {
                return Err("FTP FEAT does not advertise AUTH".to_owned());
            }
            send(stream, b"AUTH TLS\r\n").await?;
            read_until(stream, deadline, |text| final_code(text, "234")).await?;
            Ok(())
        }
        Protocol::Nntp => {
            read_until(stream, deadline, |text| {
                final_code(text, "200") || final_code(text, "201")
            })
            .await?;
            send(stream, b"STARTTLS\r\n").await?;
            read_until(stream, deadline, |text| final_code(text, "382")).await?;
            Ok(())
        }
        Protocol::Sieve => {
            let greet = read_until(stream, deadline, |text| line_has(text, "OK")).await?;
            if !greet.contains("\"STARTTLS\"") {
                return Err("ManageSieve greeting does not advertise STARTTLS".to_owned());
            }
            send(stream, b"STARTTLS\r\n").await?;
            read_until(stream, deadline, |text| line_has(text, "OK")).await?;
            Ok(())
        }
        Protocol::Xmpp | Protocol::XmppServer => {
            let namespace = if protocol == Protocol::XmppServer {
                "jabber:server"
            } else {
                "jabber:client"
            };
            let open = format!(
                "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' xmlns='{namespace}' to='{host}' version='1.0'>"
            );
            send(stream, open.as_bytes()).await?;
            let features = read_until(stream, deadline, |text| {
                text.contains("features") && text.to_ascii_lowercase().contains("starttls")
            })
            .await?;
            let _ = features;
            send(
                stream,
                b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
            )
            .await?;
            read_until(stream, deadline, |text| text.contains("<proceed")).await?;
            Ok(())
        }
        Protocol::Postgres => {
            send(stream, &[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]).await?;
            let byte = read_byte(stream, deadline).await?;
            if byte == b'S' {
                Ok(())
            } else {
                Err(format!("postgres SSLRequest rejected with {byte}"))
            }
        }
        Protocol::Ldap => {
            send(stream, LDAP_STARTTLS).await?;
            let reply = read_some(stream, deadline, 64).await?;
            ldap_ok(&reply)
        }
        Protocol::Mysql => {
            send(stream, MYSQL_SSL).await?;
            let reply = read_some(stream, deadline, 64).await?;
            if reply.windows(12).any(|window| window == b"Bad handshake") {
                Err("mysql rejected the SSL request".to_owned())
            } else {
                Ok(())
            }
        }
        Protocol::Telnet => {
            send(stream, &[0xff, 0xfb, 0x2e]).await?;
            send(stream, &[0xff, 0xfa, 0x2e, 0x01, 0xff, 0xf0]).await?;
            let reply = read_some(stream, deadline, 32).await?;
            if reply.windows(2).any(|window| window == [0x2e, 0x01]) {
                Ok(())
            } else {
                Err("telnet reply has no START_TLS FOLLOWS".to_owned())
            }
        }
        Protocol::Irc => {
            let _ = read_optional(stream, deadline).await;
            send(stream, b"STARTTLS\r\n").await?;
            let reply = read_until(stream, deadline, |text| {
                text.lines().any(|line| line.trim().starts_with("670"))
            })
            .await?;
            if reply.lines().any(|line| line.trim().starts_with("670")) {
                Ok(())
            } else {
                Err("IRC server did not acknowledge STARTTLS with 670".to_owned())
            }
        }
    }
}

const LDAP_STARTTLS: &[u8] = &[
    0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, 0x31, 0x2e, 0x33, 0x2e, 0x36, 0x2e, 0x31,
    0x2e, 0x34, 0x2e, 0x31, 0x2e, 0x31, 0x34, 0x36, 0x36, 0x2e, 0x32, 0x30, 0x30, 0x33, 0x37,
];

const MYSQL_SSL: &[u8] = &[
    0x20, 0x00, 0x00, 0x01, 0x85, 0xae, 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x21, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

async fn text_smtp<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    hello: &str,
    extra: &str,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greet = read_until(stream, deadline, |text| final_code(text, "220")).await?;
    if greet.lines().any(|line| line.trim().starts_with("421 ")) {
        return Err("SMTP server throttled the connection (421)".to_owned());
    }
    send(stream, hello.as_bytes()).await?;
    let caps = read_until(stream, deadline, |text| final_code(text, "250")).await?;
    if !caps.lines().any(|line| {
        let line = line.trim();
        line.starts_with("250") && line.contains("STARTTLS")
    }) {
        return Err("SMTP capabilities do not advertise STARTTLS".to_owned());
    }
    send(stream, format!("STARTTLS\r\n{extra}").as_bytes()).await?;
    read_until(stream, deadline, |text| final_code(text, "220")).await?;
    Ok(())
}

fn ldap_ok(reply: &[u8]) -> Result<(), String> {
    let code = if reply.get(2) == Some(&0x0c) {
        reply.get(9).copied()
    } else if reply.get(2) == Some(&0x84) {
        reply.get(17).copied()
    } else {
        None
    };
    match code {
        Some(0x00) => Ok(()),
        Some(other) => Err(format!("LDAP STARTTLS result code {other}")),
        None => Err("unrecognized LDAP STARTTLS reply".to_owned()),
    }
}

fn final_code(text: &str, code: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line.starts_with(code) && line.as_bytes().get(code.len()) == Some(&b' ')
    })
}

fn ends_code(text: &str, prefix: &str) -> bool {
    text.lines().any(|line| line.trim().starts_with(prefix))
}

fn line_has(text: &str, needle: &str) -> bool {
    text.lines().any(|line| line.trim().starts_with(needle))
}

async fn send<S>(stream: &mut S, bytes: &[u8]) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(bytes)
        .await
        .map_err(|error| format!("STARTTLS write failed: {error}"))?;
    stream
        .flush()
        .await
        .map_err(|error| format!("STARTTLS flush failed: {error}"))
}

async fn read_until<S, F>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    done: F,
) -> Result<String, String>
where
    S: AsyncRead + Unpin,
    F: Fn(&str) -> bool,
{
    let mut raw = Vec::new();
    loop {
        let text = String::from_utf8_lossy(&raw);
        if done(&text) {
            return Ok(text.into_owned());
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err("STARTTLS timed out".to_owned());
        }
        let mut buf = [0_u8; 512];
        let read = tokio::time::timeout(left, stream.read(&mut buf))
            .await
            .map_err(|_| "STARTTLS timed out".to_owned())?
            .map_err(|error| format!("STARTTLS read failed: {error}"))?;
        if read == 0 {
            return Err("STARTTLS connection closed".to_owned());
        }
        raw.extend_from_slice(buf.get(..read).unwrap_or(&[]));
        if raw.len() > 16 * 1024 {
            return Err("STARTTLS banner exceeded 16 KiB".to_owned());
        }
    }
}

async fn read_some<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    limit: usize,
) -> Result<Vec<u8>, String>
where
    S: AsyncRead + Unpin,
{
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return Err("STARTTLS timed out".to_owned());
    }
    let mut buf = vec![0_u8; limit];
    let read = tokio::time::timeout(left, stream.read(&mut buf))
        .await
        .map_err(|_| "STARTTLS timed out".to_owned())?
        .map_err(|error| format!("STARTTLS read failed: {error}"))?;
    if read == 0 {
        return Err("STARTTLS connection closed".to_owned());
    }
    buf.truncate(read);
    Ok(buf)
}

async fn read_byte<S>(stream: &mut S, deadline: tokio::time::Instant) -> Result<u8, String>
where
    S: AsyncRead + Unpin,
{
    read_some(stream, deadline, 1)
        .await?
        .first()
        .copied()
        .ok_or_else(|| "STARTTLS connection closed".to_owned())
}

async fn read_optional<S>(stream: &mut S, deadline: tokio::time::Instant) -> Result<(), String>
where
    S: AsyncRead + Unpin,
{
    let slice = deadline.saturating_duration_since(tokio::time::Instant::now());
    let wait = slice.min(Duration::from_millis(200));
    if wait.is_zero() {
        return Ok(());
    }
    let mut buf = [0_u8; 256];
    let _ = tokio::time::timeout(wait, stream.read(&mut buf)).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn smtp_dialog_waits_for_starttls_ack() {
        let (mut client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            server
                .write_all(b"220 mail.example ESMTP\r\n")
                .await
                .unwrap();
            let mut buf = [0_u8; 64];
            let n = server.read(&mut buf).await.unwrap();
            assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("EHLO"));
            server
                .write_all(b"250-mail.example\r\n250 STARTTLS\r\n")
                .await
                .unwrap();
            let n = server.read(&mut buf).await.unwrap();
            assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("STARTTLS"));
            server.write_all(b"220 go ahead\r\n").await.unwrap();
        });
        upgrade(
            &mut client,
            Protocol::Smtp,
            "mail.example",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn postgres_accepts_only_s() {
        let (mut client, mut server) = duplex(64);
        let server_task = tokio::spawn(async move {
            let mut buf = [0_u8; 8];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);
            server.write_all(b"S").await.unwrap();
        });
        upgrade(
            &mut client,
            Protocol::Postgres,
            "db.example",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn irc_requires_670() {
        let (mut client, mut server) = duplex(128);
        let server_task = tokio::spawn(async move {
            server
                .write_all(b":irc.example NOTICE * :hi\r\n")
                .await
                .unwrap();
            let mut buf = [0_u8; 32];
            let n = server.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"STARTTLS\r\n");
            server
                .write_all(b"670 STARTTLS successful\r\n")
                .await
                .unwrap();
        });
        upgrade(
            &mut client,
            Protocol::Irc,
            "irc.example",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn parses_aliases_and_rejects_unknown() {
        assert_eq!(Protocol::parse("smtps").unwrap(), Protocol::Smtp);
        assert_eq!(
            Protocol::parse("xmpp-server").unwrap(),
            Protocol::XmppServer
        );
        assert_eq!(Protocol::parse("postgres").unwrap(), Protocol::Postgres);
        assert!(Protocol::parse("acap").is_err());
    }
}
