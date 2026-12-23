//! Симуляция клиентов по захваченным ClientHello из testssl.sh 3.2.5.
//!
//! Это не все 173 профиля файла `etc/client-simulation.txt`, а восемь
//! реальных записей: байты скопированы, списки шифров не восстановлены.
//! Профиль отправляется как есть, включая чужой SNI из захвата.

use net::Until;
use output::Severity;
use tls_probe::{HandshakeType, ServerHello};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::client_profiles::PROFILES;
use crate::ctx::CheckCtx;
use crate::facts::TargetFacts;
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::{row, unmeasured};
use crate::wire::{self, cipher_label};

const PRESETS: [Preset; 1] = [Preset::Full];

const META: CheckMeta = CheckMeta {
    id: "client.sim",
    testssl_id: Some("clientsimulation"),
    group: "clients",
    title: "Client simulation",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Восемь захваченных ClientHello.
pub struct Sim;

/// Экземпляр для реестра.
pub static SIM: Sim = Sim;

impl Check for Sim {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::exact(u32::try_from(PROFILES.len()).unwrap_or(8))
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            if ctx.connector.is_none() {
                return CheckOutcome::not_tested(&META, "network is disabled");
            }
            let mut results = vec![row(
                &META,
                "summary",
                "clientsimulation",
                "clients",
                Severity::Info,
                &format!(
                    "{} of 173 profiles from testssl.sh 3.2.5; captured ClientHello, not a reconstructed cipher list",
                    PROFILES.len()
                ),
            )];
            for profile in PROFILES {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                let id = format!("clientsimulation-{}", profile.short);
                match wire::exchange(ctx, profile.handshake, false, Until::ServerHello).await {
                    Ok(transcript) => {
                        let text = match selected(&transcript) {
                            Some(code) => format!(
                                "{}: offered {} (profile max 0x{:04x})",
                                profile.name,
                                cipher_label(code),
                                profile.highest
                            ),
                            None => format!(
                                "{}: no handshake (profile max 0x{:04x})",
                                profile.name, profile.highest
                            ),
                        };
                        results.push(row(
                            &META,
                            profile.short,
                            &id,
                            "clients",
                            Severity::Info,
                            &text,
                        ));
                    }
                    Err(error) => {
                        results.push(unmeasured(&META, profile.short, &id, "clients", &error))
                    }
                }
            }
            CheckOutcome::ok(results)
        })
    }
}

fn selected(transcript: &net::ProbeTranscript) -> Option<u16> {
    let message = transcript.handshake(HandshakeType::SERVER_HELLO)?;
    let hello = ServerHello::parse(message.body()).ok()?;
    if hello.is_hello_retry_request() {
        return None;
    }
    Some(hello.cipher_suite.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_real_handshake_records() {
        assert_eq!(PROFILES.len(), 8);
        for profile in PROFILES {
            assert_eq!(
                profile.handshake.first().copied(),
                Some(0x16),
                "{}",
                profile.short
            );
            assert!(profile.highest >= 0x0301, "{}", profile.short);
        }
    }
}
