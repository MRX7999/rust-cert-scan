//! Forward secrecy: кривые ECDHE и размер DH.
//!
//! Кривая считается поддержанной, если сервер выбирает ECDHE-шифр при
//! `supported_groups` из одной группы. DH читается из открытого
//! ServerKeyExchange. Подпись параметров не проверяется.

use net::Until;
use output::Severity;
use tls_data::{CipherSuite, MinProtocol, NamedGroup};
use tls_probe::{HandshakeType, KeyExchangeKind, ProtocolVersion, ServerHello, ServerKeyExchange};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::{DhSize, FactId, NegotiatedGroups, ProtocolSet, TargetFacts};
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::row;
use crate::wire;

const PRESETS: [Preset; 2] = [Preset::Default, Preset::Full];
const CURVES: [(u16, &str); 5] = [
    (0x001d, "x25519"),
    (0x0017, "secp256r1"),
    (0x0018, "secp384r1"),
    (0x0019, "secp521r1"),
    (0x001e, "x448"),
];

const META: CheckMeta = CheckMeta {
    id: "fs.collect",
    testssl_id: Some("FS"),
    group: "fs",
    title: "Forward secrecy",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Сбор групп и DH.
pub struct Collect;

pub static COLLECT: Collect = Collect;

fn ecdhe_suites() -> Vec<u16> {
    wire::suites_where(MinProtocol::Tls12, |info| {
        info.has_forward_secrecy() && info.kx == "ECDH" && !info.is_anon() && !info.is_export()
    })
}

fn dhe_suites() -> Vec<u16> {
    wire::suites_where(MinProtocol::Tls12, |info| {
        info.kx == "DH" && !info.is_anon() && !info.is_export() && info.enc == "AES"
    })
}

fn group_name(code: u16) -> String {
    NamedGroup(code).name().unwrap_or("unknown").to_owned()
}

async fn curve_offered(ctx: &CheckCtx<'_>, code: u16) -> Result<bool, String> {
    let suites = ecdhe_suites();
    if suites.is_empty() {
        return Ok(false);
    }
    let mut extensions = wire::legacy_extensions(&ctx.target.host);
    let group = NamedGroup(code);
    if let Ok(ext) = tls_probe::Extension::supported_groups(&[group]) {
        extensions.push(ext);
    }
    if let Ok(ext) = tls_probe::Extension::ec_point_formats(&[0]) {
        extensions.push(ext);
    }
    if let Ok(ext) = tls_probe::Extension::signature_algorithms(&[
        tls_data::SignatureScheme(0x0401),
        tls_data::SignatureScheme(0x0201),
    ]) {
        extensions.push(ext);
    }
    let bytes = wire::encode_tls(
        ProtocolVersion::TLS1_0,
        ProtocolVersion::TLS1_2,
        &suites,
        extensions,
    )?;
    let transcript = wire::exchange(ctx, &bytes, false, Until::ServerHello).await?;
    Ok(transcript.handshake(HandshakeType::SERVER_HELLO).is_some())
}

async fn dh_bits(ctx: &CheckCtx<'_>) -> Result<Option<usize>, String> {
    let suites = dhe_suites();
    if suites.is_empty() {
        return Ok(None);
    }
    let extensions = wire::modern_extensions(&ctx.target.host, false);
    let bytes = wire::encode_tls(
        ProtocolVersion::TLS1_0,
        ProtocolVersion::TLS1_2,
        &suites,
        extensions,
    )?;
    let transcript = wire::exchange(ctx, &bytes, false, Until::ServerFlight).await?;
    let Some(hello_msg) = transcript.handshake(HandshakeType::SERVER_HELLO) else {
        return Ok(None);
    };
    let hello = ServerHello::parse(hello_msg.body()).map_err(|error| error.to_string())?;
    let Some(ske) = transcript.handshake(HandshakeType::SERVER_KEY_EXCHANGE) else {
        return Ok(None);
    };
    let kind = CipherSuite(hello.cipher_suite.0)
        .info()
        .map(KeyExchangeKind::from_cipher_info)
        .unwrap_or(KeyExchangeKind::Unsupported(
            tls_probe::UnparsedReason::UnknownKeyExchange,
        ));
    let parsed = ServerKeyExchange::parse(ske.body(), hello.version(), kind)
        .map_err(|error| error.to_string())?;
    Ok(match parsed {
        ServerKeyExchange::Dhe { params, .. } => Some(params.p_bits()),
        _ => None,
    })
}

impl Check for Collect {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn requires(&self) -> &'static [FactId] {
        &[FactId::Protocols]
    }

    fn provides(&self) -> &'static [FactId] {
        &[FactId::Groups, FactId::DhParams]
    }

    fn cost(&self, facts: &TargetFacts) -> Cost {
        let tls12 = facts
            .get::<ProtocolSet>()
            .is_some_and(|set| set.tls12 == Some(true));
        if tls12 { Cost::range(1, 6) } else { Cost::FREE }
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let protocols = ctx.facts.get::<ProtocolSet>();
            let tls12 = protocols
                .as_ref()
                .is_some_and(|set| set.tls12 == Some(true));
            let mut curves = Vec::new();
            if let Some(code) = protocols.as_ref().and_then(|set| set.tls13_group) {
                curves.push(group_name(code));
            }
            if tls12 && !ctx.cancel.is_cancelled() {
                for (code, name) in CURVES {
                    if ctx.cancel.is_cancelled() {
                        break;
                    }
                    if curve_offered(ctx, code).await.unwrap_or(false) {
                        curves.push(name.to_owned());
                    }
                }
            }
            let bits = if tls12 && !ctx.cancel.is_cancelled() {
                dh_bits(ctx).await.ok().flatten()
            } else {
                None
            };
            let fs = !curves.is_empty() || bits.is_some();
            let mut results = vec![row(
                &META,
                "fs",
                "FS",
                "fs",
                if fs { Severity::Ok } else { Severity::Medium },
                if fs { "offered" } else { "not observed" },
            )];
            let curve_text = if curves.is_empty() {
                "none".to_owned()
            } else {
                curves.join(" ")
            };
            results.push(row(
                &META,
                "curves",
                "FS_ECDHE_curves",
                "fs",
                Severity::Info,
                &curve_text,
            ));
            let dh_text = match bits {
                Some(bits) if bits < 2048 => format!("{bits} bits"),
                Some(bits) => format!("{bits} bits"),
                None => "none".to_owned(),
            };
            let dh_severity = match bits {
                Some(bits) if bits < 1024 => Severity::High,
                Some(bits) if bits < 2048 => Severity::Medium,
                Some(bits) if bits < 3072 => Severity::Low,
                Some(_) => Severity::Ok,
                None => Severity::Info,
            };
            results.push(row(&META, "dh", "DH_groups", "fs", dh_severity, &dh_text));
            if let Err(error) = ctx.writer.set(NegotiatedGroups { curves }) {
                return CheckOutcome::error(&META, &error.to_string());
            }
            if let Err(error) = ctx.writer.set(DhSize { bits }) {
                return CheckOutcome::error(&META, &error.to_string());
            }
            CheckOutcome::ok(results)
        })
    }
}
