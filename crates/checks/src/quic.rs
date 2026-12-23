//! Проба QUIC без полного стека HTTP/3.
//!
//! Клиент шлёт длинный заголовок с неподдерживаемой версией. Сервер, который
//! говорит QUIC, отвечает Version Negotiation (версия 0). Это не рукопожатие
//! TLS 1.3 и не доказательство HTTP/3: в находке так и написано.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use net::Target;
use output::Severity;

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::TargetFacts;
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::row;

const PRESETS: [Preset; 3] = [Preset::Fast, Preset::Default, Preset::Full];

const META: CheckMeta = CheckMeta {
    id: "proto.quic",
    testssl_id: Some("QUIC"),
    group: "protocols",
    title: "QUIC version negotiation",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Один UDP-пакет с неизвестной версией.
pub struct Probe;

/// Экземпляр для реестра.
pub static PROBE: Probe = Probe;

impl Check for Probe {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::FREE
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let Some(connector) = ctx.connector else {
                return CheckOutcome::not_tested(&META, "network is disabled");
            };
            let target = Target::new(ctx.target.host.clone(), ctx.target.port);
            let addresses = match connector.resolve(&target).await {
                Ok(addresses) => addresses,
                Err(error) => return CheckOutcome::not_tested(&META, &error.to_string()),
            };
            let Some(address) = addresses.first().copied() else {
                return CheckOutcome::not_tested(&META, "no address");
            };
            let packet = version_probe(&[1, 2, 3, 4, 5, 6, 7, 8]);
            match exchange(address, &packet) {
                Ok(Some(reply)) => match negotiated(&reply) {
                    Some(versions) => CheckOutcome::ok(vec![row(
                        &META,
                        "quic",
                        "QUIC",
                        "protocols",
                        Severity::Ok,
                        &format!("offered (version negotiation, not a handshake: {versions})"),
                    )]),
                    None => CheckOutcome::ok(vec![row(
                        &META,
                        "quic",
                        "QUIC",
                        "protocols",
                        Severity::Info,
                        "not offered (UDP reply was not a QUIC version negotiation)",
                    )]),
                },
                Ok(None) => CheckOutcome::ok(vec![row(
                    &META,
                    "quic",
                    "QUIC",
                    "protocols",
                    Severity::Info,
                    "not offered",
                )]),
                Err(error) => CheckOutcome::not_tested(&META, &error),
            }
        })
    }
}

/// Длинный заголовок с версией `0x0a0a0a0a`, чтобы вызвать Version Negotiation.
pub(crate) fn version_probe(dcid: &[u8; 8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(16);
    packet.push(0xc0);
    packet.extend_from_slice(&0x0a0a_0a0a_u32.to_be_bytes());
    packet.push(8);
    packet.extend_from_slice(dcid);
    packet.push(0);
    packet
}

/// Версии из ответа Version Negotiation, если это он.
pub(crate) fn negotiated(packet: &[u8]) -> Option<String> {
    if packet.first()? & 0x80 == 0 || packet.len() < 7 {
        return None;
    }
    let version = packet.get(1..5)?;
    if version != [0, 0, 0, 0] {
        return None;
    }
    let dcid_len = usize::from(*packet.get(5)?);
    let scid_at = 6 + dcid_len;
    let scid_len = usize::from(*packet.get(scid_at)?);
    let mut cursor = scid_at.checked_add(1)?.checked_add(scid_len)?;
    let mut versions = Vec::new();
    while let Some(chunk) = packet.get(cursor..cursor + 4) {
        let value = u32::from_be_bytes([
            *chunk.first()?,
            *chunk.get(1)?,
            *chunk.get(2)?,
            *chunk.get(3)?,
        ]);
        versions.push(format!("0x{value:08x}"));
        cursor += 4;
    }
    (!versions.is_empty()).then(|| versions.join(" "))
}

fn exchange(address: SocketAddr, packet: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let bind = if address.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    };
    let socket = UdpSocket::bind(bind).map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|error| error.to_string())?;
    socket
        .send_to(packet, address)
        .map_err(|error| error.to_string())?;
    let mut buffer = [0_u8; 1500];
    match socket.recv_from(&mut buffer) {
        Ok((read, _)) => Ok(Some(buffer.get(..read).unwrap_or(&[]).to_vec())),
        Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.kind() == std::io::ErrorKind::TimedOut =>
        {
            Ok(None)
        }
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_negotiation_lists_supported_versions() {
        let mut packet = vec![0x80, 0, 0, 0, 0, 8];
        packet.extend_from_slice(&[9, 9, 9, 9, 9, 9, 9, 9]);
        packet.push(0);
        packet.extend_from_slice(&1_u32.to_be_bytes());
        assert_eq!(negotiated(&packet).as_deref(), Some("0x00000001"));
    }

    #[test]
    fn a_short_or_initial_packet_is_not_negotiation() {
        assert!(negotiated(&[0xc0, 0, 0, 0, 1]).is_none());
        assert!(negotiated(&[0x40, 0, 0, 0, 0]).is_none());
    }
}
