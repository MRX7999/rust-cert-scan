//! SSLv2: собственный формат ClientHello и ServerHello.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

use super::hello::Reader;
use super::wire::{Endpoint, Fail};

/// Наборы, которые testssl.sh предлагает по умолчанию.
pub const CIPHERS: [u32; 13] = [
    0x05_0080, 0x03_0080, 0x01_0080, 0x07_00c0, 0x08_0080, 0x06_0040, 0x04_0080, 0x02_0080,
    0x06_0140, 0x07_01c0, 0xff_8000, 0xff_8010, 0x00_0000,
];

const CHALLENGE: [u8; 16] = [
    0x29, 0x22, 0xbe, 0xb3, 0x5a, 0x01, 0x8b, 0x04, 0xfe, 0x5f, 0x80, 0x03, 0xa0, 0x13, 0xeb, 0xc4,
];

/// Ответ сервера на ClientHello SSLv2 (`sslv2_sockets`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ssl2 {
    /// Соединение не открылось (код 6).
    NoSocket,
    /// Ответа нет или он не похож на SSLv2 (коды 0 и 1).
    Refused,
    /// STARTTLS не удался (код 4).
    StartTls,
    /// ServerHello SSLv2 (код 3).
    Offered {
        /// Наборы, которые назвал сервер.
        ciphers: Vec<u32>,
        /// Сертификат в DER.
        cert: Vec<u8>,
    },
}

impl Ssl2 {
    /// Предлагает ли сервер SSLv2.
    #[must_use]
    pub const fn offered(&self) -> bool {
        matches!(self, Self::Offered { .. })
    }

    /// Наборы, которые назвал сервер.
    #[must_use]
    pub fn ciphers(&self) -> &[u32] {
        match self {
            Self::Offered { ciphers, .. } => ciphers,
            _ => &[],
        }
    }
}

/// Отправляет ClientHello SSLv2 с заданными наборами.
pub async fn probe(endpoint: &Endpoint, ciphers: &[u32]) -> Ssl2 {
    let wire = match endpoint.open().await {
        Ok(wire) => wire,
        Err(Fail::StartTls) => return Ssl2::StartTls,
        Err(_) => return Ssl2::NoSocket,
    };
    let mut stream = wire.stream;
    let suites: Vec<u8> = ciphers
        .iter()
        .flat_map(|code| code.to_be_bytes().into_iter().skip(1))
        .collect();
    let len = u8::try_from(suites.len()).unwrap_or(0);
    let mut hello = vec![0x80, len.saturating_add(0x19), 1, 0, 2, 0, len, 0, 0, 0, 16];
    hello.extend(&suites);
    hello.extend(CHALLENGE);
    if stream.write_all(&hello).await.is_err() {
        return Ssl2::Refused;
    }
    let deadline = Instant::now() + endpoint.read_timeout;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(parsed) = parse(&reply) {
            return parsed;
        }
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(len)) if len > 0 => reply.extend(chunk.iter().take(len)),
            _ => return Ssl2::Refused,
        }
    }
}

/// `None` означает, что ответ пришёл не целиком.
fn parse(reply: &[u8]) -> Option<Ssl2> {
    let mut input = Reader::new(reply);
    let len = input.int(2)?;
    let kind = input.u8()?;
    if len & 0x8000 == 0 || kind != 4 {
        return Some(Ssl2::Refused);
    }
    if reply.len() < (len & 0x7fff) + 2 {
        return None;
    }
    let parsed = (|| {
        input.take(2)?;
        if input.u16()? != 2 {
            return None;
        }
        let (cert, specs) = (input.int(2)?, input.int(2)?);
        input.u16()?;
        let cert = input.take(cert)?.to_vec();
        let mut list = Reader::new(input.take(specs)?);
        let mut ciphers = Vec::new();
        while let Some(code) = list.int(3) {
            ciphers.push(u32::try_from(code).ok()?);
        }
        Some(Ssl2::Offered { ciphers, cert })
    })();
    Some(parsed.unwrap_or(Ssl2::Refused))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_hello_is_parsed() {
        let mut reply = vec![0x80, 0, 4, 0, 1, 0, 2, 0, 2, 0, 6, 0, 1];
        reply.extend([0xaa, 0xbb, 1, 0, 0x80, 7, 0, 0xc0, 0x55]);
        let len = u8::try_from(reply.len() - 2).unwrap();
        reply[1] = len;
        assert_eq!(parse(&reply[..10]), None);
        let want = Ssl2::Offered {
            ciphers: vec![0x01_0080, 0x07_00c0],
            cert: vec![0xaa, 0xbb],
        };
        assert_eq!(parse(&reply), Some(want));
        assert_eq!(parse(&[0x15, 3, 1, 0, 2, 2, 40]), Some(Ssl2::Refused));
    }
}
