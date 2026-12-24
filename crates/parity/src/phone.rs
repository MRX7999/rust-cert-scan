//! Запросы к сторонним серверам для `--phone-out`: списки отзыва, OCSP и
//! pwnedkeys.com. Сертификат сервера HTTPS проверяется по хранилищу Mozilla и
//! системным корням: без них запрос не пройдёт через корпоративный прокси.

use std::sync::LazyLock;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

use crate::ctx::{Ctx, now};
use crate::data;
use crate::opts::pem_blocks;
use crate::sections::defaults::name_match;
use crate::tls::client;
use crate::tls::crypto::{self, Suite};
use crate::tls::hello::Hello;
use crate::tls::wire::Endpoint;
use crate::trust::{self, Purpose, Store};
use crate::x509::Cert;

/// Корни операционной системы.
static SYSTEM: LazyLock<Vec<Cert>> = LazyLock::new(|| {
    const BUNDLES: [&str; 4] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    std::env::var("SSL_CERT_FILE")
        .into_iter()
        .chain(BUNDLES.map(str::to_owned))
        .find_map(|path| std::fs::read_to_string(path).ok())
        .map(|text| pem_blocks(&text, "CERTIFICATE"))
        .unwrap_or_default()
        .iter()
        .filter_map(|der| Cert::parse(der))
        .collect()
});

/// Ответ сервера.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// Код состояния.
    pub status: u16,
    /// Пояснение к нему.
    pub reason: String,
    /// Тело.
    pub body: Vec<u8>,
}

/// Части адреса: схема, узел, порт и путь.
fn split(url: &str) -> Option<(bool, String, u16, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let tls = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at_checked(at)?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, port.parse().ok()?),
        _ => (authority, if tls { 443 } else { 80 }),
    };
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((tls, host.to_owned(), port, path))
}

/// Отправляет запрос HTTP/1.1 и читает ответ целиком. `None` означает, что
/// адрес не разобран или сервер не ответил.
pub async fn fetch(ctx: &Ctx, method: &str, url: &str, kind: &str, body: &[u8]) -> Option<Answer> {
    let (tls, host, port, path) = split(url)?;
    let mut addresses = tokio::net::lookup_host((host.as_str(), port)).await.ok()?;
    let mut endpoint = Endpoint::new(addresses.next()?, &host);
    endpoint.proxy = ctx.ep.proxy;
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n");
    if !body.is_empty() {
        request += &format!("Content-Type: {kind}\r\nContent-Length: {}\r\n", body.len());
    }
    request += "\r\n";
    let request = [request.as_bytes(), body].concat();
    let deadline = Instant::now() + Duration::from_secs(20);
    let raw = if tls {
        secure(&endpoint, &request, deadline).await?
    } else {
        let mut stream = endpoint.tcp().await.ok()?;
        stream.write_all(&request).await.ok()?;
        let mut raw = Vec::new();
        timeout_at(deadline, stream.read_to_end(&mut raw))
            .await
            .ok()?
            .ok()?;
        raw
    };
    parse(&raw)
}

/// Тот же обмен через TLS с проверкой сертификата.
async fn secure(endpoint: &Endpoint, request: &[u8], deadline: Instant) -> Option<Vec<u8>> {
    let ciphers: Vec<u16> = [data::list("TLS13_CIPHER"), data::list("TLS12_CIPHER")]
        .concat()
        .into_iter()
        .filter(|code| Suite::new(*code).is_some())
        .collect();
    let mut last = None;
    for version in [0x0304, 0x0303] {
        let mut hello = Hello::new(version, &ciphers, endpoint.server_name());
        hello.random = crypto::random(32);
        if let Ok(client) = client::connect(endpoint, &hello, None).await {
            last = Some(client);
            break;
        }
    }
    let mut client = last?;
    let certs: Vec<Cert> = client
        .reply
        .certs
        .iter()
        .filter_map(|der| Cert::parse(der))
        .collect();
    let (leaf, pool) = certs.split_first()?;
    let store = Store {
        index: 4,
        extra: &SYSTEM,
    };
    trust::verify(leaf, pool, store, Purpose::Server, now()).ok()?;
    if name_match(&endpoint.host, None, leaf).0 & 3 == 0 {
        return None;
    }
    client.send(request).await.ok()?;
    let mut raw = Vec::new();
    while let Ok(Ok(bytes)) = timeout_at(deadline, client.recv()).await {
        raw.extend(bytes);
    }
    client.close().await;
    Some(raw)
}

fn parse(raw: &[u8]) -> Option<Answer> {
    let cut = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(raw.get(..cut)?).into_owned();
    let mut words = head.lines().next()?.splitn(3, ' ');
    let status = words.nth(1)?.parse().ok()?;
    let reason = words.next().unwrap_or("").to_owned();
    let body = raw.get(cut + 4..)?;
    let lower = head.to_ascii_lowercase();
    let body = if lower.contains("transfer-encoding: chunked") {
        unchunk(body)
    } else {
        body.to_vec()
    };
    Some(Answer {
        status,
        reason,
        body,
    })
}

/// Собирает тело из частей `chunked`.
#[must_use]
pub fn unchunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = body.windows(2).position(|w| w == b"\r\n") {
        let size = String::from_utf8_lossy(body.get(..end).unwrap_or_default()).into_owned();
        let size = size.split(';').next().unwrap_or("").trim().to_owned();
        let Ok(size) = usize::from_str_radix(&size, 16) else {
            break;
        };
        let start = end + 2;
        let part = body.get(start..).unwrap_or_default();
        let part = part.get(..size).unwrap_or(part);
        out.extend(part);
        if size == 0 {
            break;
        }
        body = body.get(start + size + 2..).unwrap_or_default();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_answers() {
        assert_eq!(
            split("http://crl.example.org/a.crl"),
            Some((false, "crl.example.org".into(), 80, "/a.crl".into()))
        );
        assert_eq!(
            split("https://[::1]:8443"),
            Some((true, "::1".into(), 8443, "/".into()))
        );
        assert_eq!(split("ldap://example.org/x"), None);
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let answer = parse(raw).unwrap();
        assert_eq!(
            (answer.status, answer.body.as_slice()),
            (200, &b"abcde"[..])
        );
    }
}
