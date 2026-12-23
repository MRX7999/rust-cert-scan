//! Сборка ClientHello и один обмен с сервером.
//!
//! Случайные байты здесь не криптографические: пробник не доводит handshake
//! до Finished, а серверу достаточно, чтобы `random` и key share не были
//! нулевыми.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use net::{ProbeSession, ProbeTranscript, Target, Until};
use tls_data::Sslv2CipherKind;
use tls_data::{CipherInfo, CipherSuite, MinProtocol, NamedGroup, SignatureScheme};
use tls_probe::Sslv2ClientHello;
use tls_probe::{
    ClientHello, EncodeError, Extension, KeyShareEntry, ParseLimits, ProtocolVersion, Writer,
    sslv2::SSL2_VERSION,
};

use crate::ctx::CheckCtx;

/// Публичный ключ x25519 из RFC 7748, раздел 6.1. Приватный ключ не хранится:
/// handshake после ServerHello не продолжается.
const X25519_PUBLIC: [u8; 32] = [
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
];

const SIGS: [SignatureScheme; 5] = [
    SignatureScheme(0x0403),
    SignatureScheme(0x0804),
    SignatureScheme(0x0401),
    SignatureScheme(0x0503),
    SignatureScheme(0x0201),
];

const GROUPS: [NamedGroup; 5] = [
    NamedGroup(0x001d),
    NamedGroup(0x0017),
    NamedGroup(0x0018),
    NamedGroup(0x0019),
    NamedGroup(0x001e),
];

fn mix(buf: &mut [u8]) {
    static COUNTER: AtomicU64 = AtomicU64::new(0xA5A5_5A5A_1234_5678);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = COUNTER
        .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        .wrapping_add(nanos);
    for chunk in buf.chunks_mut(8) {
        state = state
            .wrapping_mul(0x5851_F42D_4C95_7F2D)
            .wrapping_add(0x1405_7B7E_F767_814F);
        let bytes = state.to_le_bytes();
        for (slot, byte) in chunk.iter_mut().zip(bytes) {
            *slot = byte;
        }
    }
}

fn random32() -> [u8; 32] {
    let mut out = [0; 32];
    mix(&mut out);
    out
}

fn push(list: &mut Vec<Extension>, built: Result<Extension, EncodeError>) {
    if let Ok(extension) = built {
        list.push(extension);
    }
}

/// SNI только для имени, не для IP (RFC 6066).
pub(crate) fn sni(host: &str) -> Option<Extension> {
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Extension::server_name(host.as_bytes()).ok()
}

/// Расширения, без которых современный сервер часто не отвечает.
pub(crate) fn modern_extensions(host: &str, tls13: bool) -> Vec<Extension> {
    let mut list = Vec::new();
    if let Some(ext) = sni(host) {
        list.push(ext);
    }
    push(&mut list, Extension::supported_groups(&GROUPS));
    push(&mut list, Extension::signature_algorithms(&SIGS));
    push(&mut list, Extension::ec_point_formats(&[0]));
    push(&mut list, Extension::alpn(&[b"h2", b"http/1.1"]));
    list.push(Extension::next_protocol_negotiation());
    list.push(Extension::session_ticket(&[]));
    push(&mut list, Extension::renegotiation_info(&[]));
    list.push(Extension::extended_master_secret());
    list.push(Extension::encrypt_then_mac());
    list.push(Extension::status_request());
    list.push(Extension::signed_certificate_timestamp());
    if tls13 {
        push(
            &mut list,
            Extension::supported_versions(&[ProtocolVersion::TLS1_3, ProtocolVersion::TLS1_2]),
        );
        push(&mut list, Extension::psk_key_exchange_modes(&[1]));
        push(
            &mut list,
            Extension::key_share(&[KeyShareEntry {
                group: NamedGroup(0x001d),
                key_exchange: &X25519_PUBLIC,
            }]),
        );
    }
    list
}

/// Короткий набор для SSLv3 и TLS 1.0: SNI и признак безопасного renegotiation.
pub(crate) fn legacy_extensions(host: &str) -> Vec<Extension> {
    let mut list = Vec::new();
    if let Some(ext) = sni(host) {
        list.push(ext);
    }
    push(&mut list, Extension::renegotiation_info(&[]));
    list
}

/// Записи ClientHello.
pub(crate) fn encode_tls(
    record: ProtocolVersion,
    legacy: ProtocolVersion,
    suites: &[u16],
    extensions: Vec<Extension>,
) -> Result<Vec<u8>, String> {
    ClientHello::new(random32())
        .with_record_version(record)
        .with_legacy_version(legacy)
        .with_cipher_suites(suites.iter().copied())
        .with_extensions(extensions)
        .record_bytes()
        .map_err(|error| error.to_string())
}

/// Запись SSLv2 CLIENT-HELLO со всеми известными cipher kinds.
pub(crate) fn encode_sslv2() -> Result<Vec<u8>, String> {
    let kinds: Vec<Sslv2CipherKind> = tls_data::sslv2::all()
        .iter()
        .map(|entry| entry.code)
        .collect();
    let mut challenge = [0; 16];
    mix(&mut challenge);
    let hello = Sslv2ClientHello {
        version: SSL2_VERSION,
        cipher_kinds: &kinds,
        session_id: &[],
        challenge: &challenge,
    };
    let mut writer = Writer::new();
    hello
        .encode(&mut writer)
        .map_err(|error| error.to_string())?;
    Ok(writer.as_slice().to_vec())
}

/// Шифры не новее `max`, прошедшие `keep`. SSLv2 в этот список не входит.
pub(crate) fn suites_where(max: MinProtocol, keep: impl Fn(&CipherInfo) -> bool) -> Vec<u16> {
    tls_data::cipher::all()
        .iter()
        .filter_map(|entry| {
            let info = entry.info.as_ref()?;
            if info.protocol > max || info.protocol == MinProtocol::Ssl2 {
                return None;
            }
            keep(info).then_some(entry.code.0)
        })
        .collect()
}

/// Обычные шифры TLS 1.2 и ниже: AES, AES-GCM, ChaCha20, без export и anon.
pub(crate) fn modern_suites(max: MinProtocol) -> Vec<u16> {
    suites_where(max, |info| {
        matches!(info.enc, "AES" | "AESGCM" | "AESCCM" | "ChaCha20")
            && !info.is_export()
            && !info.is_anon()
            && !info.is_null()
    })
}

/// Имя шифра для текста находки.
pub(crate) fn cipher_label(code: u16) -> String {
    let suite = CipherSuite(code);
    if let Some(name) = suite.openssl_name() {
        return format!("{name} (0x{code:04X})");
    }
    if let Some(name) = suite.iana_name() {
        return format!("{name} (0x{code:04X})");
    }
    format!("0x{code:04X}")
}

/// Открывает соединение и читает ответ до `until`.
pub(crate) async fn exchange(
    ctx: &CheckCtx<'_>,
    bytes: &[u8],
    sslv2: bool,
    until: Until,
) -> Result<ProbeTranscript, String> {
    let Some(connector) = ctx.connector else {
        return Err("network is disabled".to_owned());
    };
    if ctx.cancel.is_cancelled() {
        return Err("scan interrupted".to_owned());
    }
    let target = Target::new(ctx.target.host.clone(), ctx.target.port);
    let mut conn = connector
        .connect(&target, ctx.stats)
        .await
        .map_err(|error| error.to_string())?;
    if let Some(protocol) = ctx.target.starttls {
        let timeout = conn.timeouts().handshake;
        net::upgrade(conn.stream_mut(), protocol, &ctx.target.host, timeout)
            .await
            .map_err(|error| {
                format!("STARTTLS {protocol}: {error}", protocol = protocol.as_str())
            })?;
    }
    let limits = ParseLimits::default();
    let mut session = if sslv2 {
        let timeouts = *conn.timeouts();
        ProbeSession::sslv2(conn.into_stream(), timeouts, limits)
    } else {
        ProbeSession::from_conn(conn, limits)
    };
    Ok(session.send_and_collect(bytes, until).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_tls12_suites_are_not_empty() {
        let suites = modern_suites(MinProtocol::Tls12);
        assert!(suites.len() > 8, "{}", suites.len());
        assert!(suites.iter().all(|code| *code != 0));
    }

    #[test]
    fn tls12_hello_is_a_handshake_record() {
        let suites = modern_suites(MinProtocol::Tls12);
        let bytes = encode_tls(
            ProtocolVersion::TLS1_0,
            ProtocolVersion::TLS1_2,
            &suites,
            modern_extensions("example.test", false),
        )
        .unwrap();
        assert_eq!(bytes.first().copied(), Some(22));
        assert!(bytes.len() > 100, "{}", bytes.len());
    }
}
