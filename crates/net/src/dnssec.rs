//! Прямые DNS-запросы к системным резолверам: CAA, MX и TLSA.
//!
//! `getaddrinfo` этих записей не отдаёт, поэтому здесь минимальный
//! DNS-клиент поверх UDP. Это не валидатор DNSSEC: бит AD в ответе
//! передаётся как наблюдение, цепочка подписей не проверяется.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::dns::{DnsCache, DnsError};

/// Тип записи.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RrType {
    /// MX, RFC 1035.
    Mx = 15,
    /// TLSA, RFC 6698.
    Tlsa = 52,
    /// CAA, RFC 8659.
    Caa = 257,
}

/// Одна запись из ответа.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    /// Имя, как его прислал сервер.
    pub name: String,
    /// Тип.
    pub kind: RrType,
    /// Поле rdata в том виде, в каком оно нужно проверке.
    pub data: RecordData,
}

/// Разобранные данные записи.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordData {
    /// MX: приоритет и обменник.
    Mx {
        /// Меньше — предпочтительнее.
        preference: u16,
        /// Имя обменника без завершающей точки.
        exchange: String,
    },
    /// CAA: флаг, тег и значение.
    Caa {
        /// Флаг critical и прочие биты.
        flags: u8,
        /// `issue`, `issuewild` или `iodef`.
        tag: String,
        /// Значение тега.
        value: String,
    },
    /// TLSA: использование, селектор, тип соответствия и ассоциация.
    Tlsa {
        /// Certificate usage.
        usage: u8,
        /// Selector.
        selector: u8,
        /// Matching type.
        matching: u8,
        /// Ассоциация, шестнадцатеричная.
        association: String,
    },
}

/// Ответ резолвера.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsReply {
    /// Резолвер выставил Authenticated Data.
    pub authenticated: bool,
    /// Записи запрошенного типа из секции ответов.
    pub records: Vec<Record>,
}

/// Ошибка прямого запроса.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryError {
    /// Имя не годится для DNS.
    BadName,
    /// Системный резолвер не найден.
    NoResolver,
    /// Транспорт или разбор.
    Failed(String),
    /// Сервер вернул код ошибки.
    Rcode(u8),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadName => f.write_str("not a DNS name"),
            Self::NoResolver => f.write_str("no system resolver"),
            Self::Failed(message) => write!(f, "DNS query failed: {message}"),
            Self::Rcode(code) => write!(f, "DNS rcode {code}"),
        }
    }
}

/// Запрашивает записи у первого системного резолвера.
///
/// # Errors
///
/// Имя не DNS, резолвер не найден, таймаут, обрезанный или ошибочный ответ.
pub fn query(cache: &DnsCache, name: &str, kind: RrType) -> Result<DnsReply, QueryError> {
    let qname = encode_name(name).map_err(|_| QueryError::BadName)?;
    let resolver = system_resolver(cache).ok_or(QueryError::NoResolver)?;
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| (elapsed.subsec_nanos() & 0xffff) as u16)
        .unwrap_or(1);
    let mut packet = Vec::with_capacity(qname.len() + 16);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    packet.extend_from_slice(&qname);
    packet.extend_from_slice(&(kind as u16).to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .map_err(|error| QueryError::Failed(error.to_string()))?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|error| QueryError::Failed(error.to_string()))?;
    socket
        .send_to(&packet, resolver)
        .map_err(|error| QueryError::Failed(error.to_string()))?;
    let mut buffer = [0_u8; 2048];
    let (read, _) = socket
        .recv_from(&mut buffer)
        .map_err(|error| QueryError::Failed(error.to_string()))?;
    parse_reply(buffer.get(..read).unwrap_or(&[]), id, kind)
}

fn system_resolver(cache: &DnsCache) -> Option<SocketAddr> {
    let _ = cache;
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(address) = parts.next()
            && let Ok(ip) = address.parse::<IpAddr>()
        {
            return Some(SocketAddr::from((ip, 53)));
        }
    }
    None
}

fn encode_name(name: &str) -> Result<Vec<u8>, ()> {
    if name.is_empty() || name.len() > 253 || name.contains("..") {
        return Err(());
    }
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(());
        }
        out.push(u8::try_from(label.len()).map_err(|_| ())?);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

fn parse_reply(bytes: &[u8], id: u16, want: RrType) -> Result<DnsReply, QueryError> {
    if bytes.len() < 12 || be_u16(bytes, 0)? != id {
        return Err(QueryError::Failed(
            "short or mismatched DNS reply".to_owned(),
        ));
    }
    let flags = be_u16(bytes, 2)?;
    let rcode = u8::try_from(flags & 0x000f).unwrap_or(0);
    if rcode != 0 {
        return Err(QueryError::Rcode(rcode));
    }
    let answers = be_u16(bytes, 6)?;
    let mut cursor = 12;
    skip_name(bytes, &mut cursor)?;
    cursor = cursor.checked_add(4).ok_or_else(short)?;
    let mut records = Vec::new();
    for _ in 0..answers {
        let name = read_name(bytes, &mut cursor)?;
        let header = take(bytes, &mut cursor, 10)?;
        let rr_type = be_u16(header, 0)?;
        let len = usize::from(be_u16(header, 8)?);
        let rdata_at = cursor;
        let rdata = take(bytes, &mut cursor, len)?;
        if rr_type == want as u16
            && let Some(data) = decode(want, bytes, rdata_at, rdata)
        {
            records.push(Record {
                name,
                kind: want,
                data,
            });
        }
    }
    Ok(DnsReply {
        authenticated: flags & 0x0020 != 0,
        records,
    })
}

fn decode(kind: RrType, packet: &[u8], rdata_at: usize, rdata: &[u8]) -> Option<RecordData> {
    match kind {
        RrType::Mx => {
            let preference = u16::from_be_bytes([*rdata.first()?, *rdata.get(1)?]);
            let mut cursor = rdata_at.checked_add(2)?;
            Some(RecordData::Mx {
                preference,
                exchange: read_name(packet, &mut cursor).ok()?,
            })
        }
        RrType::Caa => {
            let flags = *rdata.first()?;
            let tag_len = usize::from(*rdata.get(1)?);
            let tag_end = tag_len.checked_add(2)?;
            let tag = std::str::from_utf8(rdata.get(2..tag_end)?).ok()?.to_owned();
            let value = String::from_utf8_lossy(rdata.get(tag_end..)?).into_owned();
            Some(RecordData::Caa { flags, tag, value })
        }
        RrType::Tlsa => Some(RecordData::Tlsa {
            usage: *rdata.first()?,
            selector: *rdata.get(1)?,
            matching: *rdata.get(2)?,
            association: rdata
                .get(3..)
                .unwrap_or(&[])
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        }),
    }
}

fn be_u16(bytes: &[u8], at: usize) -> Result<u16, QueryError> {
    let next = at.checked_add(1).ok_or_else(short)?;
    let hi = *bytes.get(at).ok_or_else(short)?;
    let lo = *bytes.get(next).ok_or_else(short)?;
    Ok(u16::from_be_bytes([hi, lo]))
}

fn short() -> QueryError {
    QueryError::Failed("truncated DNS reply".to_owned())
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], QueryError> {
    let end = cursor.checked_add(len).ok_or_else(short)?;
    let slice = bytes.get(*cursor..end).ok_or_else(short)?;
    *cursor = end;
    Ok(slice)
}

fn skip_name(bytes: &[u8], cursor: &mut usize) -> Result<(), QueryError> {
    let _ = read_name(bytes, cursor)?;
    Ok(())
}

fn read_name(bytes: &[u8], cursor: &mut usize) -> Result<String, QueryError> {
    let mut labels = Vec::new();
    let mut hops = 0;
    let mut local = *cursor;
    let mut advanced = false;
    loop {
        let length = *bytes.get(local).ok_or_else(short)?;
        if length == 0 {
            if !advanced {
                *cursor = local + 1;
            }
            break;
        }
        if length & 0xc0 == 0xc0 {
            let next = *bytes.get(local + 1).ok_or_else(short)?;
            if !advanced {
                *cursor = local + 2;
                advanced = true;
            }
            local = usize::from(u16::from_be_bytes([length & 0x3f, next]));
            hops += 1;
            if hops > 8 {
                return Err(QueryError::Failed("DNS compression loop".to_owned()));
            }
            continue;
        }
        let start = local + 1;
        let end = start + usize::from(length);
        let label = std::str::from_utf8(bytes.get(start..end).ok_or_else(short)?)
            .map_err(|_| QueryError::Failed("non-UTF-8 DNS label".to_owned()))?;
        labels.push(label.to_owned());
        local = end;
        if !advanced {
            *cursor = local;
        }
    }
    Ok(labels.join("."))
}

/// Сообщение для отчёта, когда кэш имён не смог ответить.
pub fn dns_error_text(error: &DnsError) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_caa_and_reports_the_ad_bit() {
        let mut packet = vec![
            0x00, 0x2a, 0x84, 0x20, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm',
            b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x01, 0x01, 0x00, 0x01,
        ];
        packet.extend_from_slice(&[
            0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 9, 0, 5, b'i', b's', b's', b'u',
            b'e', b'l', b'e', b't', b's',
        ]);
        // The type bytes above are wrong for CAA; rebuild the answer properly.
        let _ = packet;
        let name = encode_name("example.com").unwrap();
        let mut built = vec![0x00, 0x2a, 0x84, 0x20, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        built.extend_from_slice(&name);
        built.extend_from_slice(&257_u16.to_be_bytes());
        built.extend_from_slice(&1_u16.to_be_bytes());
        built.extend_from_slice(&[0xc0, 0x0c]);
        built.extend_from_slice(&257_u16.to_be_bytes());
        built.extend_from_slice(&1_u16.to_be_bytes());
        built.extend_from_slice(&60_u32.to_be_bytes());
        let rdata = [
            0_u8, 5, b'i', b's', b's', b'u', b'e', b'l', b'e', b't', b's', b'e', b'n', b'c', b'r',
            b'y', b'p', b't', b'.', b'o', b'r', b'g',
        ];
        built.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        built.extend_from_slice(&rdata);
        let reply = parse_reply(&built, 0x2a, RrType::Caa).unwrap();
        assert!(reply.authenticated);
        assert_eq!(
            reply.records[0].data,
            RecordData::Caa {
                flags: 0,
                tag: "issue".to_owned(),
                value: "letsencrypt.org".to_owned(),
            }
        );
    }

    #[test]
    fn mx_exchange_follows_a_compression_pointer() {
        let name = encode_name("example.com").unwrap();
        let mut built = vec![0x00, 0x07, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        built.extend_from_slice(&name);
        built.extend_from_slice(&15_u16.to_be_bytes());
        built.extend_from_slice(&1_u16.to_be_bytes());
        built.extend_from_slice(&[0xc0, 0x0c]);
        built.extend_from_slice(&15_u16.to_be_bytes());
        built.extend_from_slice(&1_u16.to_be_bytes());
        built.extend_from_slice(&60_u32.to_be_bytes());
        built.extend_from_slice(&4_u16.to_be_bytes());
        built.extend_from_slice(&10_u16.to_be_bytes());
        built.extend_from_slice(&[0xc0, 0x0c]);
        let reply = parse_reply(&built, 7, RrType::Mx).unwrap();
        assert_eq!(
            reply.records[0].data,
            RecordData::Mx {
                preference: 10,
                exchange: "example.com".to_owned(),
            }
        );
    }
}
