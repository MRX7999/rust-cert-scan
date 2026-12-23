//! Один запрос HTTP/1.1 поверх уже открытого транспорта.
//!
//! Это не общий HTTP-клиент: один `GET /`, без редиректов и без разбора тела.
//! ALPN не объявляется, чтобы сервер без ALPN всё ещё ответил HTTP/1.1.

use std::io::{ErrorKind, Read, Write};
use std::time::Duration;

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::capture::{self, CaptureError};

/// Сколько открытого текста читаем в поисках конца заголовков.
const HEADER_CAP: usize = 64 * 1024;

/// Ответ, достаточный для проверок заголовков.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponse {
    /// Код статуса.
    pub status: u16,
    /// Текст статуса, как прислал сервер.
    pub reason: String,
    /// Заголовки в порядке получения. Имена не нормализованы.
    pub headers: Vec<(String, String)>,
}

/// Разбирает статус и заголовки. Тело отбрасывается.
///
/// # Errors
///
/// Строка не начинается с `HTTP/1.` или оборвана до пустой строки.
pub fn parse_response(bytes: &[u8]) -> Result<HttpResponse, String> {
    let text = String::from_utf8_lossy(bytes);
    let header = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map(|(head, _)| head)
        .ok_or_else(|| "response ended before the header block".to_owned())?;
    let mut lines = header.split('\n').map(|line| line.trim_end_matches('\r'));
    let status_line = lines
        .next()
        .filter(|line| line.starts_with("HTTP/1."))
        .ok_or_else(|| "status line is not HTTP/1.x".to_owned())?;
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    let status = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("status code missing in {status_line:?}"))?;
    let reason = parts.next().unwrap_or("").trim().to_owned();
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }
    Ok(HttpResponse {
        status,
        reason,
        headers,
    })
}

/// Рукопожатие и один `GET /`. `sni` — имя для TLS, `host_header` — значение `Host`.
///
/// # Errors
///
/// Те же, что у захвата цепочки, плюс ответ, который не является HTTP/1.x.
pub async fn http_get<S>(
    stream: &mut S,
    sni: &str,
    host_header: &str,
    timeout: Duration,
) -> Result<HttpResponse, CaptureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if host_header
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n')
    {
        return Err(CaptureError::Http(
            "host header contains a line break".to_owned(),
        ));
    }
    let (mut conn, _ocsp) = capture::client_connection(sni)?;
    let referer = if sni.to_ascii_lowercase().contains("google") {
        "https://yandex.ru/"
    } else {
        "https://google.com/"
    };
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: TLS tester from https://github.com/MRX7999/rust-cert-scan\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate, compress, br\r\nReferer: {referer}\r\nConnection: close\r\n\r\n"
    );
    let exchange = async {
        capture::drive_handshake(stream, &mut conn).await?;
        conn.writer()
            .write_all(request.as_bytes())
            .map_err(|error| CaptureError::Io(error.to_string()))?;
        let bytes = read_headers(stream, &mut conn).await?;
        parse_response(&bytes).map_err(CaptureError::Http)
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| CaptureError::Timeout)?
}

fn headers_complete(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|window| window == b"\r\n\r\n")
        || bytes.windows(2).any(|window| window == b"\n\n")
}

fn drain_plain(conn: &mut ClientConnection, out: &mut Vec<u8>) -> Result<(), CaptureError> {
    let mut buf = [0_u8; 8 * 1024];
    loop {
        if out.len() >= HEADER_CAP {
            return Ok(());
        }
        match conn.reader().read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                let room = HEADER_CAP.saturating_sub(out.len());
                out.extend_from_slice(buf.get(..n.min(room)).unwrap_or(&[]));
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(CaptureError::Io(error.to_string())),
        }
    }
}

async fn read_headers<S>(
    stream: &mut S,
    conn: &mut ClientConnection,
) -> Result<Vec<u8>, CaptureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut plain = Vec::new();
    let mut wire = vec![0_u8; 16 * 1024];
    for _ in 0..32 {
        drain_plain(conn, &mut plain)?;
        if headers_complete(&plain) || plain.len() >= HEADER_CAP {
            break;
        }
        capture::flush_tls(stream, conn).await?;
        let read = stream
            .read(&mut wire)
            .await
            .map_err(|error| CaptureError::Io(error.to_string()))?;
        if read == 0 {
            break;
        }
        let mut chunk: &[u8] = wire
            .get(..read)
            .ok_or_else(|| CaptureError::Io("read beyond buffer".to_owned()))?;
        conn.read_tls(&mut chunk)
            .map_err(|error| CaptureError::Io(error.to_string()))?;
        conn.process_new_packets()
            .map_err(|error| CaptureError::Tls(error.to_string()))?;
    }
    if plain.is_empty() {
        return Err(CaptureError::Http(
            "server sent no HTTP response".to_owned(),
        ));
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_and_folded_header() {
        let raw = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000;\r\n includeSubDomains\r\nSet-Cookie: a=1; Secure\r\n\r\nbody";
        let parsed = parse_response(raw).expect("parse");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.reason, "OK");
        assert_eq!(
            parsed.headers[0],
            (
                "Strict-Transport-Security".to_owned(),
                "max-age=31536000; includeSubDomains".to_owned()
            )
        );
        assert_eq!(parsed.headers.len(), 2);
    }

    #[test]
    fn rejects_a_non_http_banner() {
        let error = parse_response(b"SSH-2.0-OpenSSH\r\n\r\n").unwrap_err();
        assert!(error.contains("HTTP/1"), "{error}");
    }

    #[tokio::test]
    async fn one_get_returns_the_server_headers() {
        use std::sync::Arc;

        use rustls::ServerConfig;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::server::ServerConnection;
        use tokio::io::duplex;

        let key = rcgen::KeyPair::generate().expect("key");
        let params =
            rcgen::CertificateParams::new(vec!["headers.test".to_owned()]).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        let der = cert.der().clone();
        let private = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![der], private)
            .expect("server config");
        let server = ServerConnection::new(Arc::new(config)).expect("server");
        let (mut client, server_end) = duplex(256 * 1024);
        tokio::spawn(async move {
            serve_headers(server, server_end).await;
        });
        let response = http_get(
            &mut client,
            "headers.test",
            "headers.test",
            Duration::from_secs(5),
        )
        .await
        .expect("http");
        assert_eq!(response.status, 200);
        assert!(
            response
                .headers
                .iter()
                .any(|(name, value)| name == "Strict-Transport-Security"
                    && value.contains("31536000")),
            "{response:?}"
        );
    }

    async fn serve_headers(
        mut server: rustls::server::ServerConnection,
        mut stream: tokio::io::DuplexStream,
    ) {
        use std::io::{Read, Write};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut wire = vec![0_u8; 16 * 1024];
        loop {
            while server.wants_write() {
                let mut flight = Vec::new();
                server.write_tls(&mut flight).expect("server write");
                if !flight.is_empty() {
                    stream.write_all(&flight).await.expect("server send");
                }
            }
            if !server.is_handshaking() {
                break;
            }
            let read = stream.read(&mut wire).await.expect("server read");
            if read == 0 {
                return;
            }
            let mut chunk = wire.get(..read).expect("chunk");
            server.read_tls(&mut chunk).expect("server tls");
            server.process_new_packets().expect("server packets");
        }
        let mut plain = Vec::new();
        for _ in 0..8 {
            let mut buf = [0_u8; 4096];
            match server.reader().read(&mut buf) {
                Ok(0) | Err(_) => {}
                Ok(n) => plain.extend_from_slice(buf.get(..n).expect("plain")),
            }
            if plain.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            let read = stream.read(&mut wire).await.expect("request");
            if read == 0 {
                return;
            }
            let mut chunk = wire.get(..read).expect("request chunk");
            server.read_tls(&mut chunk).expect("request tls");
            server.process_new_packets().expect("request packets");
        }
        let body = b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 0\r\n\r\n";
        server.writer().write_all(body).expect("response");
        while server.wants_write() {
            let mut flight = Vec::new();
            server.write_tls(&mut flight).expect("response tls");
            if flight.is_empty() {
                break;
            }
            stream.write_all(&flight).await.expect("response send");
        }
    }
}
