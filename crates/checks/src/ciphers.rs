//! Категории шифров и порядок выбора сервера.
//!
//! Категория считается предложенной, если сервер выбрал шифр из списка, где
//! были только шифры этой категории. Порядок — повтор того же списка с
//! удалением уже выбранного шифра, не больше 16 раундов. Это не режим `-e`
//! (каждый шифр отдельно).

use net::Until;
use output::Severity;
use tls_data::{CipherSuite, MinProtocol};
use tls_probe::{HandshakeType, ProtocolVersion, ServerHello};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::{
    CipherHit, CipherInventory, FactId, ProtocolSet, ServerCipherOrder, TargetFacts,
};
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::{row, unmeasured};
use crate::wire::{self, cipher_label};

const PRESETS: [Preset; 2] = [Preset::Default, Preset::Full];
const ORDER_CAP: usize = 16;
type Category = (
    &'static str,
    &'static str,
    fn(&tls_data::CipherInfo) -> bool,
);

const META: CheckMeta = CheckMeta {
    id: "cipher.survey",
    testssl_id: Some("cipherlist"),
    group: "ciphers",
    title: "Cipher categories and server order",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Перебор категорий и порядка.
pub struct Survey;

pub static SURVEY: Survey = Survey;

fn hit(code: u16) -> CipherHit {
    let info = CipherSuite(code).info();
    CipherHit {
        code,
        name: cipher_label(code),
        null: info.is_some_and(|item| item.is_null()),
        anon: info.is_some_and(|item| item.is_anon()),
        export: info.is_some_and(|item| item.is_export()),
        export_rsa: info.is_some_and(|item| item.is_export() && item.kx == "RSA"),
        export_dhe: info
            .is_some_and(|item| item.is_export() && (item.kx == "DH" || item.kx == "ECDH")),
        rc4: info.is_some_and(|item| item.is_rc4()),
        triple_des: info.is_some_and(|item| item.is_triple_des()),
        bits64: info.is_some_and(|item| item.has_64bit_block()),
        cbc: info.is_some_and(|item| item.is_cbc()),
        aead: info.is_some_and(|item| item.is_aead()),
        fs: info.is_some_and(|item| item.has_forward_secrecy() && !item.is_anon()),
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

async fn offer(
    ctx: &CheckCtx<'_>,
    legacy: ProtocolVersion,
    suites: &[u16],
) -> Result<Option<u16>, String> {
    if suites.is_empty() {
        return Ok(None);
    }
    let extensions = if legacy == ProtocolVersion::TLS1_2 {
        wire::modern_extensions(&ctx.target.host, false)
    } else if legacy == ProtocolVersion::SSL3_0 {
        Vec::new()
    } else {
        wire::legacy_extensions(&ctx.target.host)
    };
    let record = if legacy == ProtocolVersion::SSL3_0 {
        ProtocolVersion::SSL3_0
    } else {
        ProtocolVersion::TLS1_0
    };
    let bytes = wire::encode_tls(record, legacy, suites, extensions)?;
    let transcript = wire::exchange(ctx, &bytes, false, Until::ServerHello).await?;
    Ok(selected(&transcript))
}

fn legacy_for(protocols: &ProtocolSet) -> Option<ProtocolVersion> {
    if protocols.tls12 == Some(true) {
        Some(ProtocolVersion::TLS1_2)
    } else if protocols.tls11 == Some(true) {
        Some(ProtocolVersion::TLS1_1)
    } else if protocols.tls10 == Some(true) {
        Some(ProtocolVersion::TLS1_0)
    } else if protocols.sslv3 == Some(true) {
        Some(ProtocolVersion::SSL3_0)
    } else {
        None
    }
}

fn max_for(legacy: ProtocolVersion) -> MinProtocol {
    match legacy {
        ProtocolVersion::TLS1_2 => MinProtocol::Tls12,
        ProtocolVersion::SSL3_0 => MinProtocol::Ssl3,
        _ => MinProtocol::Tls10,
    }
}

fn push_hit(inventory: &mut CipherInventory, code: u16) {
    if inventory.hits.iter().any(|item| item.code == code) {
        return;
    }
    inventory.hits.push(hit(code));
}

fn category_text(name: &str, picked: Option<u16>) -> (Severity, String) {
    match picked {
        Some(code) => {
            let severity = match name {
                "null" | "anon" | "export" => Severity::High,
                "rc4" => Severity::Medium,
                "3des" | "cbc" => Severity::Low,
                _ => Severity::Ok,
            };
            (severity, format!("offered: {}", cipher_label(code)))
        }
        None => (Severity::Ok, "not offered".to_owned()),
    }
}

impl Check for Survey {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn requires(&self) -> &'static [FactId] {
        &[FactId::Protocols]
    }

    fn provides(&self) -> &'static [FactId] {
        &[FactId::CiphersByProto, FactId::ServerOrder]
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::range(4, 28)
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let Some(protocols) = ctx.facts.get::<ProtocolSet>() else {
                return CheckOutcome::not_tested(&META, "protocol facts are missing");
            };
            let Some(legacy) = legacy_for(protocols.as_ref()) else {
                let inventory = CipherInventory::default();
                let order = ServerCipherOrder::default();
                if let Err(error) = ctx.writer.set(inventory) {
                    return CheckOutcome::error(&META, &error.to_string());
                }
                if let Err(error) = ctx.writer.set(order) {
                    return CheckOutcome::error(&META, &error.to_string());
                }
                return CheckOutcome::ok(vec![unmeasured(
                    &META,
                    "categories",
                    "cipherlist",
                    "ciphers",
                    "no TLS 1.2, 1.1, 1.0 or SSLv3 to survey",
                )]);
            };
            let max = max_for(legacy);
            let mut inventory = CipherInventory::default();
            let mut results = Vec::new();
            let categories: [Category; 6] = [
                ("null", "NULL", |info| info.is_null() && !info.is_anon()),
                ("anon", "aNULL", |info| info.is_anon()),
                ("export", "EXPORT", |info| info.is_export()),
                ("rc4", "RC4", |info| info.is_rc4() && !info.is_export()),
                ("3des", "3DES", |info| {
                    info.is_triple_des() && !info.is_export()
                }),
                ("cbc", "CBC", |info| {
                    info.is_cbc() && !info.is_export() && !info.has_64bit_block()
                }),
            ];
            for (suffix, label, keep) in categories {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                let mut suites = wire::suites_where(max, keep);
                suites.truncate(32);
                match offer(ctx, legacy, &suites).await {
                    Ok(picked) => {
                        if let Some(code) = picked {
                            push_hit(&mut inventory, code);
                        }
                        let (severity, text) = category_text(suffix, picked);
                        results.push(row(
                            &META,
                            suffix,
                            "cipherlist",
                            "ciphers",
                            severity,
                            &format!("{label} {text}"),
                        ));
                    }
                    Err(error) => {
                        results.push(unmeasured(&META, suffix, "cipherlist", "ciphers", &error))
                    }
                }
            }

            if protocols.tls10 == Some(true) && !ctx.cancel.is_cancelled() {
                let mut suites = wire::suites_where(MinProtocol::Tls10, |info| {
                    info.is_cbc() && !info.is_export()
                });
                suites.truncate(16);
                match offer(ctx, ProtocolVersion::TLS1_0, &suites).await {
                    Ok(Some(_)) => inventory.tls10_cbc = true,
                    Ok(None) => {}
                    Err(_) => {}
                }
            }

            let mut listed = wire::modern_suites(max);
            let reversed: Vec<u16> = listed.iter().rev().copied().collect();
            let first = offer(ctx, legacy, &listed).await.ok().flatten();
            let second = offer(ctx, legacy, &reversed).await.ok().flatten();
            inventory.server_prefers = match (first, second) {
                (Some(a), Some(b)) => Some(a == b),
                _ => None,
            };
            let mut rounds = 0;
            while rounds < ORDER_CAP && !listed.is_empty() && !ctx.cancel.is_cancelled() {
                let picked = match offer(ctx, legacy, &listed).await {
                    Ok(picked) => picked,
                    Err(_) => break,
                };
                let Some(code) = picked else {
                    break;
                };
                inventory.order.push(code);
                push_hit(&mut inventory, code);
                listed.retain(|item| *item != code);
                rounds += 1;
            }
            inventory.enumeration_capped = rounds == ORDER_CAP && !listed.is_empty();
            let aead = inventory.hits.iter().any(|item| item.aead) || protocols.tls13 == Some(true);
            results.push(row(
                &META,
                "aead",
                "cipherlist",
                "ciphers",
                if aead { Severity::Ok } else { Severity::Low },
                if aead {
                    "AEAD offered"
                } else {
                    "AEAD not observed"
                },
            ));
            let order_text = if inventory.order.is_empty() {
                "no modern cipher selected".to_owned()
            } else {
                let names: Vec<String> =
                    inventory.order.iter().copied().map(cipher_label).collect();
                let mut text = names.join(" ");
                if inventory.enumeration_capped {
                    text.push_str(" (truncated)");
                }
                if inventory.server_prefers == Some(true) {
                    text.push_str(" server-preferred");
                } else if inventory.server_prefers == Some(false) {
                    text.push_str(" client-order");
                }
                text
            };
            results.push(row(
                &META,
                "order",
                "cipher_order",
                "serverPreferences",
                Severity::Info,
                &order_text,
            ));
            for code in &protocols.sslv2_ciphers {
                let name = tls_data::sslv2::by_code(*code)
                    .map(|entry| entry.info.openssl_name)
                    .filter(|name| !name.is_empty())
                    .unwrap_or("SSLv2");
                results.push(row(
                    &META,
                    &format!("sslv2_{code:06x}"),
                    "cipherlist",
                    "ciphers",
                    Severity::Critical,
                    &format!("SSLv2 {name} (0x{code:06X})"),
                ));
            }

            let order = ServerCipherOrder {
                suites: inventory.order.clone(),
                server_prefers: inventory.server_prefers,
            };
            if let Err(error) = ctx.writer.set(inventory) {
                return CheckOutcome::error(&META, &error.to_string());
            }
            if let Err(error) = ctx.writer.set(order) {
                return CheckOutcome::error(&META, &error.to_string());
            }
            CheckOutcome::ok(results)
        })
    }
}
