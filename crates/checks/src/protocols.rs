//! Протоколы, ALPN/NPN, расширения ServerHello и TLS_FALLBACK_SCSV.
//!
//! Каждая версия пробуется отдельным ClientHello, в котором объявлена только
//! она. Согласованный ServerHello той же версии — «offered». Alert, обрыв
//! и таймаут после уже открытого TCP — «not offered»: сервер hello получил.
//! Ошибка соединения — «not tested», это не вывод о протоколе.

use net::{ProbeTranscript, StopReason, TranscriptItem, Until};
use output::Severity;
use tls_data::MinProtocol;
use tls_probe::{HandshakeType, ProtocolVersion, ServerExtension, ServerHello, ServerKeyShare};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::{HelloExtensions, ProtocolSet};
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::{row, unmeasured};
use crate::wire;

const PRESETS: [Preset; 3] = [Preset::Default, Preset::Fast, Preset::Full];
const DEFAULT_FULL: [Preset; 2] = [Preset::Default, Preset::Full];

const META: CheckMeta = CheckMeta {
    id: "proto.collect",
    testssl_id: None,
    group: "protocols",
    title: "Protocol versions",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

const GREASE_META: CheckMeta = CheckMeta {
    id: "proto.grease",
    testssl_id: Some("GREASE"),
    group: "grease",
    title: "GREASE tolerance",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &DEFAULT_FULL,
};

/// Сборщик версий и расширений.
pub struct Collect;

/// Проба GREASE: неизвестный cipher и расширение не должны рвать handshake.
pub struct Grease;

fn version_of(transcript: &ProbeTranscript) -> Option<ServerHello<'_>> {
    let message = transcript.handshake(HandshakeType::SERVER_HELLO)?;
    ServerHello::parse(message.body()).ok()
}

fn offered_version(transcript: &ProbeTranscript, want: ProtocolVersion) -> Option<bool> {
    if let Some(hello) = version_of(transcript) {
        if hello.is_hello_retry_request() {
            return Some(true);
        }
        return Some(hello.version() == want);
    }
    match transcript.stop {
        StopReason::FatalAlert
        | StopReason::HandshakeTimeout
        | StopReason::ReadTimeout
        | StopReason::Deadline
        | StopReason::Reset { .. }
        | StopReason::Eof(_)
        | StopReason::NotTls { .. } => Some(false),
        StopReason::ConditionMet | StopReason::Parse(_) | StopReason::LimitExceeded(_) => None,
        StopReason::WriteFailed(_) | StopReason::Io { .. } => None,
    }
}

fn sslv2_offered(transcript: &ProbeTranscript) -> Option<bool> {
    if transcript
        .items
        .iter()
        .any(|item| matches!(item, TranscriptItem::Sslv2ServerHello(_)))
    {
        return Some(true);
    }
    offered_version(transcript, ProtocolVersion::SSL3_0).map(|_| false)
}

fn alert_name(transcript: &ProbeTranscript) -> Option<String> {
    transcript.fatal_alert().map(|alert| {
        alert
            .description
            .name()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}", alert.description.0))
    })
}

fn note(offered: Option<bool>, transcript: &ProbeTranscript) -> String {
    match offered {
        Some(true) => "offered".to_owned(),
        Some(false) => match alert_name(transcript) {
            Some(name) => format!("not offered (alert {name})"),
            None => format!("not offered ({})", transcript.stop.label()),
        },
        None => format!("not tested ({})", transcript.stop.label()),
    }
}

struct Observed {
    names: Vec<String>,
    ticket: bool,
    renegotiation: bool,
    alpn: Vec<String>,
    npn: bool,
    compression: bool,
    group: Option<u16>,
}

fn observe(hello: &ServerHello<'_>) -> Observed {
    let mut observed = Observed {
        names: Vec::new(),
        ticket: false,
        renegotiation: false,
        alpn: Vec::new(),
        npn: false,
        compression: hello.compression_method != 0,
        group: None,
    };
    for ext in hello.extensions() {
        match ext {
            ServerExtension::SupportedVersions(_) => {
                observed.names.push("supported_versions".to_owned())
            }
            ServerExtension::KeyShare(share) => {
                observed.names.push("key_share".to_owned());
                observed.group = Some(match share {
                    ServerKeyShare::Entry { group, .. } | ServerKeyShare::RetryGroup(group) => {
                        group.0
                    }
                });
            }
            ServerExtension::Alpn(proto) => {
                observed
                    .names
                    .push("application_layer_protocol_negotiation".to_owned());
                observed
                    .alpn
                    .push(String::from_utf8_lossy(proto).into_owned());
            }
            ServerExtension::NextProtocolNegotiation(_) => {
                observed.names.push("next_protocol_negotiation".to_owned());
                observed.npn = true;
            }
            ServerExtension::RenegotiationInfo(_) => {
                observed.names.push("renegotiation_info".to_owned());
                observed.renegotiation = true;
            }
            ServerExtension::SessionTicket => {
                observed.names.push("session_ticket".to_owned());
                observed.ticket = true;
            }
            ServerExtension::StatusRequest => observed.names.push("status_request".to_owned()),
            ServerExtension::ExtendedMasterSecret => {
                observed.names.push("extended_master_secret".to_owned())
            }
            ServerExtension::EncryptThenMac => observed.names.push("encrypt_then_mac".to_owned()),
            ServerExtension::Heartbeat(_) => observed.names.push("heartbeat".to_owned()),
            ServerExtension::EcPointFormats(_) => {
                observed.names.push("ec_point_formats".to_owned())
            }
            ServerExtension::ServerName => observed.names.push("server_name".to_owned()),
            ServerExtension::Unknown(raw) => {
                let code = raw.ext_type.0;
                let name = tls_data::extension::by_code(code)
                    .map(|entry| entry.name)
                    .unwrap_or("unknown");
                observed.names.push(format!("{name} ({code})"));
            }
            ServerExtension::Malformed { raw, .. } => {
                observed
                    .names
                    .push(format!("malformed ({})", raw.ext_type.0));
            }
        }
    }
    observed
}

fn sslv2_codes(transcript: &ProbeTranscript) -> Vec<u32> {
    let Some(TranscriptItem::Sslv2ServerHello(hello)) = transcript
        .items
        .iter()
        .find(|item| matches!(item, TranscriptItem::Sslv2ServerHello(_)))
    else {
        return Vec::new();
    };
    hello
        .cipher_specs
        .chunks_exact(3)
        .filter_map(|chunk| chunk.try_into().ok())
        .map(|bytes: [u8; 3]| tls_data::Sslv2CipherKind::from_bytes(bytes).0)
        .collect()
}

async fn probe_tls(
    ctx: &CheckCtx<'_>,
    record: ProtocolVersion,
    legacy: ProtocolVersion,
    suites: &[u16],
    tls13: bool,
) -> Result<ProbeTranscript, String> {
    let extensions = if tls13 || legacy == ProtocolVersion::TLS1_2 {
        wire::modern_extensions(&ctx.target.host, tls13)
    } else if legacy == ProtocolVersion::SSL3_0 {
        Vec::new()
    } else {
        wire::legacy_extensions(&ctx.target.host)
    };
    let bytes = wire::encode_tls(record, legacy, suites, extensions)?;
    wire::exchange(ctx, &bytes, false, Until::ServerHello).await
}

fn protocol_row(
    meta: &CheckMeta,
    suffix: &str,
    testssl_id: &str,
    offered: Option<bool>,
    text: &str,
    when_offered: Severity,
    when_absent: Severity,
) -> output::CheckResult {
    match offered {
        Some(true) => row(meta, suffix, testssl_id, "protocols", when_offered, text),
        Some(false) => row(meta, suffix, testssl_id, "protocols", when_absent, text),
        None => unmeasured(meta, suffix, testssl_id, "protocols", text),
    }
}

impl Check for Collect {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn provides(&self) -> &'static [crate::facts::FactId] {
        &[
            crate::facts::FactId::Protocols,
            crate::facts::FactId::ServerHelloExts,
        ]
    }

    fn cost(&self, _: &crate::facts::TargetFacts) -> Cost {
        Cost::exact(7)
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let mut set = ProtocolSet::default();
            let mut results = Vec::new();
            let mut connect_error = None;

            let sslv2 = match wire::encode_sslv2() {
                Ok(bytes) => wire::exchange(ctx, &bytes, true, Until::ServerHello).await,
                Err(error) => Err(error),
            };
            match sslv2 {
                Ok(transcript) => {
                    set.sslv2 = sslv2_offered(&transcript);
                    set.sslv2_ciphers = sslv2_codes(&transcript);
                    results.push(protocol_row(
                        &META,
                        "sslv2",
                        "SSLv2",
                        set.sslv2,
                        &note(set.sslv2, &transcript),
                        Severity::Critical,
                        Severity::Ok,
                    ));
                }
                Err(error) => {
                    connect_error = Some(error);
                    results.push(unmeasured(
                        &META,
                        "sslv2",
                        "SSLv2",
                        "protocols",
                        "connect failed",
                    ));
                }
            }

            let probes = [
                (
                    "sslv3",
                    "SSLv3",
                    ProtocolVersion::SSL3_0,
                    ProtocolVersion::SSL3_0,
                    MinProtocol::Ssl3,
                    false,
                    Severity::High,
                    Severity::Ok,
                ),
                (
                    "tls10",
                    "TLS1",
                    ProtocolVersion::TLS1_0,
                    ProtocolVersion::TLS1_0,
                    MinProtocol::Tls10,
                    false,
                    Severity::Low,
                    Severity::Ok,
                ),
                (
                    "tls11",
                    "TLS1_1",
                    ProtocolVersion::TLS1_0,
                    ProtocolVersion::TLS1_1,
                    MinProtocol::Tls10,
                    false,
                    Severity::Low,
                    Severity::Ok,
                ),
                (
                    "tls12",
                    "TLS1_2",
                    ProtocolVersion::TLS1_0,
                    ProtocolVersion::TLS1_2,
                    MinProtocol::Tls12,
                    false,
                    Severity::Ok,
                    Severity::Medium,
                ),
                (
                    "tls13",
                    "TLS1_3",
                    ProtocolVersion::TLS1_0,
                    ProtocolVersion::TLS1_2,
                    MinProtocol::Tls13,
                    true,
                    Severity::Ok,
                    Severity::Info,
                ),
            ];

            let mut observed = None;
            for (suffix, testssl_id, record, legacy, max, tls13, offered_sev, absent_sev) in probes
            {
                if connect_error.is_some() || ctx.cancel.is_cancelled() {
                    results.push(unmeasured(
                        &META,
                        suffix,
                        testssl_id,
                        "protocols",
                        "skipped after connect failure",
                    ));
                    continue;
                }
                let suites = if tls13 {
                    wire::suites_where(MinProtocol::Tls13, |info| {
                        info.protocol == MinProtocol::Tls13
                    })
                } else {
                    wire::modern_suites(max)
                };
                let suites = if suites.is_empty() {
                    vec![0x002f]
                } else {
                    suites
                };
                match probe_tls(ctx, record, legacy, &suites, tls13).await {
                    Ok(transcript) => {
                        let want = if tls13 {
                            ProtocolVersion::TLS1_3
                        } else {
                            legacy
                        };
                        let flag = offered_version(&transcript, want);
                        match suffix {
                            "sslv3" => set.sslv3 = flag,
                            "tls10" => set.tls10 = flag,
                            "tls11" => set.tls11 = flag,
                            "tls12" => set.tls12 = flag,
                            "tls13" => set.tls13 = flag,
                            _ => {}
                        }
                        if flag == Some(true)
                            && let Some(hello) = version_of(&transcript)
                        {
                            let seen = observe(&hello);
                            if observed.is_none() || suffix == "tls12" {
                                observed = Some(seen);
                            }
                        }
                        results.push(protocol_row(
                            &META,
                            suffix,
                            testssl_id,
                            flag,
                            &note(flag, &transcript),
                            offered_sev,
                            absent_sev,
                        ));
                    }
                    Err(error) => {
                        connect_error = Some(error);
                        results.push(unmeasured(
                            &META,
                            suffix,
                            testssl_id,
                            "protocols",
                            "connect failed",
                        ));
                    }
                }
            }

            if let Some(seen) = observed {
                set.compression = seen.compression;
                set.renegotiation = seen.renegotiation;
                set.session_ticket = seen.ticket;
                set.alpn = seen.alpn.clone();
                set.npn = seen.npn;
                set.extensions = seen.names.clone();
                set.tls13_group = seen.group;
                let listed = if seen.names.is_empty() {
                    "none".to_owned()
                } else {
                    seen.names.join(" ")
                };
                results.push(row(
                    &META,
                    "extensions",
                    "TLS_extensions",
                    "serverDefaults",
                    Severity::Info,
                    &listed,
                ));
                results.push(row(
                    &META,
                    "ticket",
                    "TLS_session_ticket",
                    "serverDefaults",
                    if seen.ticket {
                        Severity::Info
                    } else {
                        Severity::Ok
                    },
                    if seen.ticket {
                        "supported"
                    } else {
                        "not supported"
                    },
                ));
                let alpn_text = if seen.alpn.is_empty() {
                    "not negotiated"
                } else {
                    "negotiated"
                };
                let alpn_owned = if seen.alpn.is_empty() {
                    alpn_text.to_owned()
                } else {
                    format!("{alpn_text}: {}", seen.alpn.join(","))
                };
                results.push(row(
                    &META,
                    "alpn",
                    "ALPN",
                    "protocols",
                    Severity::Info,
                    &alpn_owned,
                ));
                let h2 = seen.alpn.iter().any(|name| name == "h2");
                results.push(row(
                    &META,
                    "alpn_h2",
                    "ALPN_HTTP2",
                    "protocols",
                    if h2 { Severity::Ok } else { Severity::Info },
                    if h2 { "offered" } else { "not offered" },
                ));
                results.push(row(
                    &META,
                    "npn",
                    "NPN",
                    "protocols",
                    if seen.npn {
                        Severity::Low
                    } else {
                        Severity::Ok
                    },
                    if seen.npn { "offered" } else { "not offered" },
                ));
                results.push(row(
                    &META,
                    "renego",
                    "secure_renego",
                    "vulnerabilities",
                    if seen.renegotiation {
                        Severity::Ok
                    } else {
                        Severity::Medium
                    },
                    if seen.renegotiation {
                        "supported"
                    } else {
                        "not supported (renegotiation_info absent)"
                    },
                ));
            }

            if set.tls12 == Some(true) && connect_error.is_none() && !ctx.cancel.is_cancelled() {
                let mut suites = wire::modern_suites(MinProtocol::Tls10);
                suites.push(0x5600);
                let legacy = ProtocolVersion::TLS1_1;
                match probe_tls(ctx, ProtocolVersion::TLS1_0, legacy, &suites, false).await {
                    Ok(transcript) => {
                        let code = transcript.fatal_alert().map(|alert| alert.description.0);
                        set.fallback_scsv = Some(code == Some(86));
                        let text = if code == Some(86) {
                            "enforced (inappropriate_fallback)"
                        } else if version_of(&transcript).is_some() {
                            "not enforced"
                        } else {
                            "not tested"
                        };
                        let severity = if code == Some(86) {
                            Severity::Ok
                        } else {
                            Severity::Low
                        };
                        results.push(row(
                            &META,
                            "fallback",
                            "fallback_SCSV",
                            "vulnerabilities",
                            severity,
                            text,
                        ));
                    }
                    Err(_) => {
                        results.push(unmeasured(
                            &META,
                            "fallback",
                            "fallback_SCSV",
                            "vulnerabilities",
                            "connect failed",
                        ));
                    }
                }
            }

            let extensions = HelloExtensions {
                names: set.extensions.clone(),
                session_ticket: set.session_ticket,
                renegotiation: set.renegotiation,
                alpn: set.alpn.clone(),
                npn: set.npn,
            };
            if let Err(error) = ctx.writer.set(set) {
                return CheckOutcome::error(&META, &error.to_string());
            }
            if let Err(error) = ctx.writer.set(extensions) {
                return CheckOutcome::error(&META, &error.to_string());
            }
            CheckOutcome::ok(results)
        })
    }
}

impl Check for Grease {
    fn meta(&self) -> &'static CheckMeta {
        &GREASE_META
    }

    fn cost(&self, _: &crate::facts::TargetFacts) -> Cost {
        Cost::exact(1)
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let mut suites = wire::modern_suites(MinProtocol::Tls12);
            suites.insert(0, 0x0a0a);
            let mut extensions = wire::modern_extensions(&ctx.target.host, false);
            extensions.push(tls_probe::Extension::raw(0x0a0a, &[]));
            let bytes = match wire::encode_tls(
                ProtocolVersion::TLS1_0,
                ProtocolVersion::TLS1_2,
                &suites,
                extensions,
            ) {
                Ok(bytes) => bytes,
                Err(error) => return CheckOutcome::error(&GREASE_META, &error),
            };
            let transcript = match wire::exchange(ctx, &bytes, false, Until::ServerHello).await {
                Ok(transcript) => transcript,
                Err(error) => return CheckOutcome::not_tested(&GREASE_META, &error),
            };
            let tolerated = version_of(&transcript).is_some();
            let text = if tolerated {
                "tolerated"
            } else {
                "not tolerated"
            };
            CheckOutcome::ok(vec![row(
                &GREASE_META,
                "grease",
                "GREASE",
                "grease",
                if tolerated {
                    Severity::Ok
                } else {
                    Severity::Medium
                },
                text,
            )])
        })
    }
}

/// Экземпляр сборщика для реестра.
pub static COLLECT: Collect = Collect;

/// Экземпляр пробы GREASE для реестра.
pub static GREASE: Grease = Grease;
