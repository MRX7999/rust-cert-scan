//! Живые отчёты: приложение подключается к цели, выполняет проверки реестра
//! и разбирает присланный сертификат.
//!
//! Путь цели: разбор записи → TCP-соединение через [`net::Connector`] →
//! проверки `checks::registry` → рукопожатие TLS и захват цепочки через
//! [`tls_session::capture`] → тот же каталог полей, что и у файлового режима.
//! Подпись и доверие не проверяются: отчёт фиксирует наблюдение.
//!
//! Порядок целей — порядок аргументов, соединения открываются по одному:
//! живой режим 0.2.0 — это отчёт, а не сканер, и параллелизм ему не нужен.
//! Записи проверяются целиком до первого соединения (`parse_all`), чтобы
//! опечатка в последней цели не оставляла частично выполненный отчёт.

use std::sync::Arc;
use std::time::{Duration, Instant};

use checks::registry;
use engine::pipeline::{PipelineConfig, run_target};
use engine::run::Cancel;
use engine::selection::{SelectionRequest, select};
use engine::targets::{DEFAULT_PORT, ScanTarget, TargetErrorKind, TargetSpec, parse_target};
use net::{
    ConnStats, ConnectError, ConnectErrorClass, Connector, ConnectorConfig, DnsCache, Timeouts,
};
use output::{CheckResult, Target, TargetResult, TargetStatus};
use serde_json::Value;
use tls_session::capture::{CaptureError, presented_chain};

use crate::{Emit, Failure, Options, elapsed_ms};

/// Как часто текущая цель опрашивает токен отмены.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// Предел числа живых целей одного отчёта.
pub(super) const MAX_LIVE_TARGETS: usize = 256;

/// Разбирает записи живых целей заранее: ошибка записи — ошибка аргументов.
///
/// # Errors
///
/// Английское сообщение об ошибке для кода 2: сеть вместо одной цели,
/// опечатка или превышение числа целей.
pub(super) fn parse_all(specs: &[String]) -> Result<Vec<ScanTarget>, String> {
    if specs.len() > MAX_LIVE_TARGETS {
        return Err(format!("use at most {MAX_LIVE_TARGETS} live targets"));
    }
    let mut targets = Vec::with_capacity(specs.len());
    for spec in specs {
        match parse_target(spec, DEFAULT_PORT) {
            Ok(TargetSpec::Single(target)) => targets.push(target),
            Ok(TargetSpec::Network { .. }) => {
                return Err(format!(
                    "network ranges are not supported for live capture: {spec:?}; give one host per argument"
                ));
            }
            Err(error) => {
                return Err(format!(
                    "invalid target {:?}: {}",
                    error.input,
                    kind_text(&error.kind)
                ));
            }
        }
    }
    Ok(targets)
}

/// Английские формулировки видов ошибки разбора цели (в крейте engine —
/// русские Display).
fn kind_text(kind: &TargetErrorKind) -> &'static str {
    match kind {
        TargetErrorKind::Empty => "empty target",
        TargetErrorKind::InvalidCharacter => "whitespace or control character in target",
        TargetErrorKind::UnsupportedScheme => "only the https scheme is supported",
        TargetErrorKind::UserInfo => "user info in URL is not supported",
        TargetErrorKind::UnclosedBracket => "missing closing bracket after IPv6 address",
        TargetErrorKind::InvalidPort => "port must be a number from 1 to 65535",
        TargetErrorKind::InvalidAddress => "invalid IP address",
        TargetErrorKind::InvalidName => "invalid host name",
        TargetErrorKind::NameTooLong => "host name longer than 253 characters",
        TargetErrorKind::NonAsciiName => {
            "non-ASCII name: IDNA is not supported, use punycode (xn--...)"
        }
        TargetErrorKind::InvalidPrefix => "invalid network prefix length",
        TargetErrorKind::NetworkTooLarge { .. } => "network too large",
    }
}

/// Английское сообщение об ошибке соединения.
fn connect_message(error: &ConnectError) -> String {
    let class = match error.class() {
        ConnectErrorClass::Unresolved => "name resolution failed",
        ConnectErrorClass::Refused => "connection refused",
        ConnectErrorClass::Reset => "connection reset",
        ConnectErrorClass::Timeout => "connect timed out",
        ConnectErrorClass::Unreachable => "network unreachable",
        ConnectErrorClass::Other => "connect failed",
    };
    match error.attempts().last() {
        Some(attempt) => format!("{class} ({}): {}", attempt.addr, attempt.message),
        None => class.to_owned(),
    }
}

/// Английское сообщение об ошибке рукопожатия (в tls-session — русский
/// Display).
fn capture_message(error: &CaptureError) -> String {
    match error {
        CaptureError::InvalidServerName => "invalid host for TLS".to_owned(),
        CaptureError::Io(message) => format!("transport error: {message}"),
        CaptureError::Closed => "connection closed during TLS handshake".to_owned(),
        CaptureError::Tls(message) => format!("TLS handshake failed: {message}"),
        CaptureError::Timeout => "TLS handshake timed out".to_owned(),
        CaptureError::Http(message) => format!("HTTP response was not readable: {message}"),
    }
}

/// Завершается, когда выставлен токен отмены.
async fn cancelled(cancel: &Cancel) {
    while !cancel.is_cancelled() {
        tokio::time::sleep(CANCEL_POLL).await;
    }
}

/// Обрабатывает живые цели по порядку и отдаёт каждую готовую в `emit`.
/// После отмены новые цели не начинаются, а незавершённая текущая цель
/// в отчёт не попадает.
///
/// # Errors
///
/// `Failure::Input` для кода 4 (запись цели, время), `Failure::Output` —
/// ошибка записи из `emit`.
pub(super) async fn targets(
    options: &Options,
    evaluation: i64,
    cancel: &Cancel,
    emit: &mut Emit<'_>,
) -> Result<(), Failure> {
    let targets = parse_all(&options.targets).map_err(Failure::Input)?;
    let timeout = Duration::from_secs(options.timeout);
    let connector = Connector::new(
        Arc::new(DnsCache::system()),
        ConnectorConfig {
            timeouts: Timeouts {
                connect: timeout,
                handshake: timeout,
                read: timeout,
                write: timeout,
                exchange: timeout,
            },
            ..ConnectorConfig::default()
        },
    );
    for (input, target) in options.targets.iter().zip(targets) {
        if cancel.is_cancelled() {
            break;
        }
        let target_clock = Instant::now();
        let started_at =
            output::timestamp(output::now()).map_err(|e| Failure::Input(e.to_owned()))?;
        let work = probe(
            options,
            &connector,
            input,
            &target,
            evaluation,
            started_at,
            target_clock,
            cancel,
        );
        let finished = tokio::select! {
            result = work => Some(result),
            () = cancelled(cancel) => None,
        };
        let Some(result) = finished else {
            break;
        };
        emit(result)?;
    }
    Ok(())
}

/// Обрабатывает одну цель: соединение, рукопожатие, разбор, каталог полей.
fn protocol_offered(results: &[CheckResult]) -> bool {
    const IDS: &[&str] = &["SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"];
    results.iter().any(|row| {
        row.testssl_id
            .as_deref()
            .is_some_and(|id| IDS.contains(&id))
            && row.finding.0.starts_with("offered")
    })
}

async fn scan_checks(
    options: &Options,
    connector: &Connector,
    target: &ScanTarget,
    cancel: &Cancel,
) -> Result<(Vec<CheckResult>, u64), String> {
    let plan = select(
        registry(),
        &SelectionRequest {
            preset: options.preset,
            only: Vec::new(),
            skip: Vec::new(),
        },
    )
    .map_err(|error| error.to_string())?;
    let target_ref = checks::TargetRef {
        host: target.host.to_string(),
        port: target.port,
        starttls: options.starttls,
    };
    let run = run_target(
        &plan,
        &target_ref,
        Some(connector),
        cancel,
        PipelineConfig {
            max_connections: None,
        },
    )
    .await;
    Ok((run.results, run.connections))
}

#[allow(clippy::too_many_arguments)]
async fn probe(
    options: &Options,
    connector: &Connector,
    input: &str,
    target: &ScanTarget,
    evaluation: i64,
    started_at: String,
    target_clock: Instant,
    cancel: &Cancel,
) -> TargetResult {
    let scope = connector.stats().child();
    let net_target = target.to_net();
    let mut label = Target {
        input: input.to_owned(),
        host: target.host.to_string(),
        ip: String::new(),
        ip_version: None,
        port: target.port,
        sni: target.server_name().map(str::to_owned),
        starttls: options
            .starttls
            .map(|protocol| protocol.as_str().to_owned()),
        proxy: None,
        rdns: None,
        service: options
            .starttls
            .map(|protocol| protocol.as_str().to_owned())
            .unwrap_or_else(|| "https".to_owned()),
    };
    let conn = match connector.connect(&net_target, &scope).await {
        Ok(conn) => conn,
        Err(error) => {
            return failure(
                label,
                TargetStatus::Unreachable,
                connect_message(&error),
                started_at,
                target_clock,
                &scope,
            );
        }
    };
    let peer = conn.peer_addr();
    label.ip = peer.ip().to_string();
    label.ip_version = Some(if peer.is_ipv6() { 6 } else { 4 });
    drop(conn);
    let (mut results, check_connections) =
        match scan_checks(options, connector, target, cancel).await {
            Ok(pair) => pair,
            Err(error) => {
                return failure(
                    label,
                    TargetStatus::Error,
                    error,
                    started_at,
                    target_clock,
                    &scope,
                );
            }
        };
    let host = target.host.to_string();
    let handshake = connector.config().timeouts.handshake;
    let mut errors = Vec::new();
    let chain = if cancel.is_cancelled() {
        None
    } else {
        match connector.connect(&net_target, &scope).await {
            Ok(mut conn) => {
                let upgraded = if let Some(protocol) = options.starttls {
                    net::upgrade(conn.stream_mut(), protocol, &host, handshake)
                        .await
                        .map_err(|error| format!("STARTTLS {}: {error}", protocol.as_str()))
                } else {
                    Ok(())
                };
                match upgraded {
                    Ok(()) => match presented_chain(conn.stream_mut(), &host, handshake).await {
                        Ok(chain) => Some(chain),
                        Err(error) => {
                            errors.push(Value::String(capture_message(&error)));
                            None
                        }
                    },
                    Err(error) => {
                        errors.push(Value::String(error));
                        None
                    }
                }
            }
            Err(error) => {
                errors.push(Value::String(connect_message(&error)));
                None
            }
        }
    };
    if let Some(chain) = chain {
        match x509_check::parse_der_chain(&chain) {
            Ok(certs) => {
                let mut per_target = options.clone();
                if per_target.check_name.is_none() {
                    per_target.check_name = Some(host);
                }
                match crate::certificate::results(&certs, evaluation, &per_target) {
                    Ok(rows) => results.extend(rows),
                    Err(error) => errors.push(Value::String(format!(
                        "failed to analyze the presented chain: {error}"
                    ))),
                }
            }
            Err(error) => errors.push(Value::String(format!(
                "failed to parse the presented chain: {error}"
            ))),
        }
    }
    let status = if errors.is_empty() {
        TargetStatus::Completed
    } else if protocol_offered(&results) {
        TargetStatus::Partial
    } else {
        TargetStatus::NotTls
    };
    let connections = scope
        .snapshot()
        .connections
        .saturating_add(check_connections);
    TargetResult {
        target: label,
        source: None,
        certificate: None,
        status,
        started_at,
        duration_ms: elapsed_ms(target_clock),
        connections: Some(connections),
        results,
        errors,
    }
}

/// Запись о необработанной цели: метка, статус и английское сообщение.
fn failure(
    label: Target,
    status: TargetStatus,
    message: String,
    started_at: String,
    target_clock: Instant,
    scope: &ConnStats,
) -> TargetResult {
    TargetResult {
        target: label,
        source: None,
        certificate: None,
        status,
        started_at,
        duration_ms: elapsed_ms(target_clock),
        connections: Some(scope.snapshot().connections),
        results: vec![],
        errors: vec![Value::String(message)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn specs(list: &[&str]) -> Vec<String> {
        list.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn live_specs_parse_into_single_targets() {
        let targets = parse_all(&specs(&[
            "example.com",
            "example.com:8443",
            "192.0.2.1",
            "[2001:db8::1]:8443",
            "https://example.com/path",
        ]))
        .unwrap();
        assert_eq!(targets.len(), 5);
        assert_eq!(targets[0].port, 443);
        assert_eq!(targets[1].port, 8443);
        assert_eq!(targets[2].server_name(), None);
        assert_eq!(targets[3].host.to_string(), "2001:db8::1");
        assert_eq!(targets[4].path.as_deref(), Some("/path"));
    }

    #[test]
    fn networks_are_rejected_in_english() {
        let error = parse_all(&specs(&["192.0.2.0/24"])).unwrap_err();
        assert!(
            error.starts_with("network ranges are not supported"),
            "{error}"
        );
    }

    #[test]
    fn bad_specs_report_the_kind_in_english() {
        for (spec, fragment) in [
            ("bad host", "whitespace or control character"),
            ("example.com:99999", "port must be a number"),
            ("http://example.com", "only the https scheme"),
            ("пример.рф", "punycode"),
            ("256.1.1.1", "invalid IP address"),
        ] {
            let error = parse_all(&specs(&[spec])).unwrap_err();
            assert!(error.contains(fragment), "{spec}: {error}");
        }
    }

    #[test]
    fn too_many_live_targets_are_refused() {
        let many = vec!["example.com".to_owned(); MAX_LIVE_TARGETS + 1];
        let error = parse_all(&many).unwrap_err();
        assert!(error.contains("at most 256 live targets"), "{error}");
    }
}
