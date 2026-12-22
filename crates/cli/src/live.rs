//! Живые отчёты: приложение подключается к цели и разбирает присланный
//! сертификат.
//!
//! Путь цели: разбор записи → TCP-соединение через [`net::Connector`] →
//! рукопожатие TLS и захват цепочки через [`tls_session::capture`] → тот же
//! каталог полей, что и у файлового режима. Подпись и доверие не
//! проверяются: отчёт фиксирует наблюдение.
//!
//! Порядок целей — порядок аргументов, соединения открываются по одному:
//! живой режим 0.2.0 — это отчёт, а не сканер, и параллелизм ему не нужен.
//! Записи проверяются целиком до первого соединения (`parse_all`), чтобы
//! опечатка в последней цели не оставляла частично выполненный отчёт.

use std::sync::Arc;
use std::time::{Duration, Instant};

use engine::targets::{DEFAULT_PORT, ScanTarget, TargetErrorKind, TargetSpec, parse_target};
use net::{
    ConnStats, ConnectError, ConnectErrorClass, Connector, ConnectorConfig, DnsCache, Timeouts,
};
use output::{
    Report, SCHEMA_VERSION, ScanMeta, Scanner, Summary, Target, TargetResult, TargetStatus,
};
use serde_json::Value;
use tls_session::capture::{CaptureError, presented_chain};
use uuid::Uuid;

use crate::{Options, VERSION, elapsed_ms};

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
    }
}

/// Строит отчёт по живым целям. Синхронная точка входа: асинхронная работа
/// умещается в однопоточном рантайме.
///
/// # Errors
///
/// Строковое сообщение для кода 4: не удалось создать рантайм или
/// определить время.
pub(super) fn report(options: &Options) -> Result<Report, String> {
    let targets = parse_all(&options.targets)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start the async runtime: {error}"))?;
    runtime.block_on(scan(options, targets))
}

async fn scan(options: &Options, targets: Vec<ScanTarget>) -> Result<Report, String> {
    let clock = Instant::now();
    let started = output::now();
    let evaluation = options.at.unwrap_or(started);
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
    let mut results = Vec::with_capacity(targets.len());
    for (input, target) in options.targets.iter().zip(targets) {
        let target_clock = Instant::now();
        let started_at = output::timestamp(output::now())?;
        results.push(
            probe(
                options,
                &connector,
                input,
                &target,
                evaluation,
                started_at,
                target_clock,
            )
            .await,
        );
    }
    let summary = Summary::from_targets(&results, false);
    Ok(Report {
        schema_version: SCHEMA_VERSION.to_owned(),
        example_note: None,
        scanner: Scanner {
            name: "certscan".to_owned(),
            version: VERSION.to_owned(),
            commit: None,
        },
        scan: ScanMeta {
            id: Uuid::new_v4().to_string(),
            started_at: output::timestamp(started)?,
            finished_at: output::timestamp(output::now())?,
            duration_ms: elapsed_ms(clock),
            evaluated_at: Some(output::timestamp(evaluation)?),
            args: vec![],
            preset: Some("certificate".to_owned()),
            profile: None,
            config_hash: None,
        },
        targets: results,
        summary,
    })
}

/// Обрабатывает одну цель: соединение, рукопожатие, разбор, каталог полей.
async fn probe(
    options: &Options,
    connector: &Connector,
    input: &str,
    target: &ScanTarget,
    evaluation: i64,
    started_at: String,
    target_clock: Instant,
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
        starttls: None,
        proxy: None,
        rdns: None,
        service: "https".to_owned(),
    };
    let mut conn = match connector.connect(&net_target, &scope).await {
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
    let host = target.host.to_string();
    let handshake = connector.config().timeouts.handshake;
    let chain = match presented_chain(conn.stream_mut(), &host, handshake).await {
        Ok(chain) => chain,
        Err(error) => {
            return failure(
                label,
                TargetStatus::NotTls,
                capture_message(&error),
                started_at,
                target_clock,
                &scope,
            );
        }
    };
    let certs = match x509_check::parse_der_chain(&chain) {
        Ok(certs) => certs,
        Err(error) => {
            return failure(
                label,
                TargetStatus::Error,
                format!("failed to parse the presented chain: {error}"),
                started_at,
                target_clock,
                &scope,
            );
        }
    };
    // Имя для cert_trust: явное --check-name, иначе сама цель.
    let mut per_target = options.clone();
    if per_target.check_name.is_none() {
        per_target.check_name = Some(host);
    }
    let rows = match crate::certificate::results(&certs, evaluation, &per_target) {
        Ok(rows) => rows,
        Err(error) => {
            return failure(
                label,
                TargetStatus::Error,
                format!("failed to analyze the presented chain: {error}"),
                started_at,
                target_clock,
                &scope,
            );
        }
    };
    TargetResult {
        target: label,
        source: None,
        certificate: None,
        status: TargetStatus::Completed,
        started_at,
        duration_ms: elapsed_ms(target_clock),
        connections: Some(scope.snapshot().connections),
        results: rows,
        errors: vec![],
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
