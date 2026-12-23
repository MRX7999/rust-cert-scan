//! Перебор отдельных шифров, аналог testssl.sh `-e`, а не категорий.
//!
//! Один ClientHello — один suite. В пресет Full, не в обычный запуск: полный
//! каталог — это сотни соединений. Здесь не больше [`CAP`] suites, сначала
//! TLS 1.3, затем AEAD, затем остальное. Непроверенный хвост назван в сводке,
//! а не спрятан за «ок».

use net::Until;
use output::Severity;
use tls_data::{CipherInfo, CipherSuite, MinProtocol};
use tls_probe::{HandshakeType, ProtocolVersion, ServerHello};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::TargetFacts;
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::row;
use crate::wire::{self, cipher_label};

const PRESETS: [Preset; 1] = [Preset::Full];
/// Сколько отдельных ClientHello делает один запуск.
pub(crate) const CAP: usize = 48;

const META: CheckMeta = CheckMeta {
    id: "cipher.each",
    testssl_id: Some("cipher_each"),
    group: "cipherTests",
    title: "Each cipher",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// По одному шифру в ClientHello.
pub struct Each;

/// Экземпляр для реестра.
pub static EACH: Each = Each;

#[derive(Clone, Copy)]
struct Candidate {
    code: u16,
    tls13: bool,
}

impl Check for Each {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::exact(u32::try_from(CAP).unwrap_or(48))
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            if ctx.connector.is_none() {
                return CheckOutcome::not_tested(&META, "network is disabled");
            }
            let (probe, skipped) = candidates();
            let mut results = Vec::new();
            let mut offered = 0_u32;
            for item in probe {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                let legacy = if item.tls13 {
                    ProtocolVersion::TLS1_2
                } else {
                    ProtocolVersion::TLS1_0
                };
                let extensions = if item.tls13 {
                    wire::modern_extensions(&ctx.target.host, true)
                } else {
                    wire::legacy_extensions(&ctx.target.host)
                };
                let bytes = match wire::encode_tls(
                    ProtocolVersion::TLS1_0,
                    if item.tls13 {
                        ProtocolVersion::TLS1_2
                    } else {
                        legacy
                    },
                    &[item.code],
                    extensions,
                ) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        results.push(row(
                            &META,
                            &format!("{:04x}", item.code),
                            &format!("cipher_{:04x}", item.code),
                            "cipherTests",
                            Severity::Info,
                            &format!("not tested: {error}"),
                        ));
                        continue;
                    }
                };
                match wire::exchange(ctx, &bytes, false, Until::ServerHello).await {
                    Ok(transcript) => {
                        if let Some(code) = selected(&transcript) {
                            offered += 1;
                            let (severity, label) = offered_text(code);
                            results.push(row(
                                &META,
                                &format!("{code:04x}"),
                                &format!("cipher_{code:04x}"),
                                "cipherTests",
                                severity,
                                &format!("offered {label}"),
                            ));
                        }
                    }
                    Err(error) => {
                        results.push(row(
                            &META,
                            &format!("{:04x}", item.code),
                            &format!("cipher_{:04x}", item.code),
                            "cipherTests",
                            Severity::Info,
                            &format!("not tested: {error}"),
                        ));
                    }
                }
            }
            let summary = if skipped == 0 {
                format!("offered {offered} of {} probed", probe_len())
            } else {
                format!("offered {offered}; probed {CAP}, {skipped} suites not tested (cap)")
            };
            results.push(row(
                &META,
                "summary",
                "cipher_each",
                "cipherTests",
                Severity::Info,
                &summary,
            ));
            CheckOutcome::ok(results)
        })
    }
}

fn probe_len() -> usize {
    candidates().0.len()
}

fn selected(transcript: &net::ProbeTranscript) -> Option<u16> {
    let message = transcript.handshake(HandshakeType::SERVER_HELLO)?;
    let hello = ServerHello::parse(message.body()).ok()?;
    if hello.is_hello_retry_request() {
        return None;
    }
    Some(hello.cipher_suite.0)
}

fn offered_text(code: u16) -> (Severity, String) {
    let label = cipher_label(code);
    let severity = CipherSuite(code).info().map_or(Severity::Info, severity_of);
    (severity, label)
}

fn severity_of(info: &CipherInfo) -> Severity {
    if info.is_null() || info.is_anon() || info.is_export() {
        Severity::High
    } else if info.is_rc4() {
        Severity::Medium
    } else if info.is_triple_des() || info.is_cbc() {
        Severity::Low
    } else if info.is_aead() {
        Severity::Ok
    } else {
        Severity::Info
    }
}

/// TLS 1.3, затем AEAD, затем прочие известные suites, не больше [`CAP`].
fn candidates() -> (Vec<Candidate>, usize) {
    let mut ranked = Vec::new();
    for entry in tls_data::cipher::all() {
        let Some(info) = entry.info.as_ref() else {
            continue;
        };
        if info.protocol == MinProtocol::Ssl2 || entry.code.is_grease() {
            continue;
        }
        let rank = if info.protocol == MinProtocol::Tls13 {
            0
        } else if info.is_aead() {
            1
        } else if info.is_null() || info.is_anon() || info.is_export() || info.is_rc4() {
            3
        } else {
            2
        };
        ranked.push((rank, entry.code.0, info.protocol == MinProtocol::Tls13));
    }
    ranked.sort_by_key(|item| (item.0, item.1));
    let skipped = ranked.len().saturating_sub(CAP);
    let probe = ranked
        .into_iter()
        .take(CAP)
        .map(|(_, code, tls13)| Candidate { code, tls13 })
        .collect();
    (probe, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_keeps_tls13_ahead_of_the_long_tail() {
        let (probe, skipped) = candidates();
        assert!(probe.len() <= CAP);
        assert!(skipped > 0, "catalog should exceed the cap");
        assert!(probe.first().is_some_and(|item| item.tls13));
        assert!(probe.iter().any(|item| item.code == 0x1301));
    }
}
