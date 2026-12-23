//! CAA, MX и TLSA через прямой DNS-запрос, не через `getaddrinfo`.
//!
//! CAA ходит вверх по имени, как `certificate_info` в testssl.sh 3.2.5, и
//! останавливается на первой непустой зоне. Это не валидатор DNSSEC: бит AD
//! сообщается как наблюдение. TLSA не сравнивается с сертификатом.

use std::net::IpAddr;

use net::{QueryError, RecordData, RrType};
use output::{CheckResult, Finding, Severity, Status};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::TargetFacts;
use crate::meta::{CheckMeta, Cost, Preset};

const PRESETS: [Preset; 3] = [Preset::Fast, Preset::Default, Preset::Full];

const META: CheckMeta = CheckMeta {
    id: "dns.records",
    testssl_id: Some("DNS_CAArecord"),
    group: "serverDefaults",
    title: "DNS CAA, MX and TLSA",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Запросы CAA, MX и TLSA.
pub struct Records;

/// Экземпляр для реестра.
pub static RECORDS: Records = Records;

impl Check for Records {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::FREE
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            if ctx.connector.is_none() {
                return CheckOutcome::not_tested(&META, "network is disabled");
            }
            if ctx.target.host.parse::<IpAddr>().is_ok() {
                return CheckOutcome::not_applicable(&META, "not a DNS name");
            }
            let Some(cache) = ctx.connector.map(|connector| connector.dns().clone()) else {
                return CheckOutcome::not_tested(&META, "network is disabled");
            };
            let mut rows = Vec::new();
            match caa_walk(&cache, &ctx.target.host) {
                Ok((text, present)) => rows.push(measured(
                    "caa",
                    Some("DNS_CAArecord"),
                    if present { Severity::Ok } else { Severity::Low },
                    &text,
                )),
                Err(error) => rows.push(failed("caa", Some("DNS_CAArecord"), &error)),
            }
            match net::query(&cache, &ctx.target.host, RrType::Mx) {
                Ok(reply) => {
                    let exchanges = mx_text(&reply.records);
                    rows.push(native(
                        "mx",
                        Severity::Info,
                        if exchanges.is_empty() {
                            "--"
                        } else {
                            &exchanges
                        },
                    ));
                    rows.push(native(
                        "ad",
                        Severity::Info,
                        if reply.authenticated {
                            "AD bit set, signature chain not validated"
                        } else {
                            "AD bit not set"
                        },
                    ));
                }
                Err(QueryError::Rcode(3)) => rows.push(native("mx", Severity::Info, "--")),
                Err(error) => rows.push(failed("mx", None, &error.to_string())),
            }
            let tlsa_name = format!("_{}._tcp.{}", ctx.target.port, ctx.target.host);
            match net::query(&cache, &tlsa_name, RrType::Tlsa) {
                Ok(reply) => {
                    let text = tlsa_text(&reply.records);
                    let shown = if text.is_empty() {
                        "--".to_owned()
                    } else {
                        format!("{text}; not compared to the certificate")
                    };
                    rows.push(native(
                        "tlsa",
                        if text.is_empty() {
                            Severity::Info
                        } else {
                            Severity::Ok
                        },
                        &shown,
                    ));
                }
                Err(QueryError::Rcode(3)) => rows.push(native("tlsa", Severity::Info, "--")),
                Err(error) => rows.push(failed("tlsa", None, &error.to_string())),
            }
            CheckOutcome::ok(rows)
        })
    }
}

fn caa_walk(cache: &net::DnsCache, host: &str) -> Result<(String, bool), String> {
    let mut name = host.trim_end_matches('.').to_owned();
    loop {
        match net::query(cache, &name, RrType::Caa) {
            Ok(reply) => {
                let text = caa_text(&reply.records);
                if !text.is_empty() {
                    return Ok((text, true));
                }
            }
            Err(QueryError::Rcode(3)) => {}
            Err(error) => return Err(error.to_string()),
        }
        if !name.contains('.') {
            break;
        }
        name = name
            .split_once('.')
            .map(|(_, rest)| rest.to_owned())
            .unwrap_or_default();
        if name.is_empty() || !name.contains('.') {
            break;
        }
    }
    Ok(("--".to_owned(), false))
}

fn caa_text(records: &[net::Record]) -> String {
    let mut parts = Vec::new();
    for record in records {
        if let RecordData::Caa { flags, tag, value } = &record.data {
            parts.push(format!("{flags} {tag} {value}"));
        }
    }
    parts.join(", ")
}

fn mx_text(records: &[net::Record]) -> String {
    let mut parts = Vec::new();
    for record in records {
        if let RecordData::Mx {
            preference,
            exchange,
        } = &record.data
        {
            parts.push(format!("{preference} {exchange}"));
        }
    }
    parts.join(", ")
}

fn tlsa_text(records: &[net::Record]) -> String {
    let mut parts = Vec::new();
    for record in records {
        if let RecordData::Tlsa {
            usage,
            selector,
            matching,
            association,
        } = &record.data
        {
            let shown = association.chars().take(16).collect::<String>();
            parts.push(format!("{usage} {selector} {matching} {shown}"));
        }
    }
    parts.join(", ")
}

fn measured(suffix: &str, testssl_id: Option<&str>, severity: Severity, text: &str) -> CheckResult {
    CheckResult {
        id: format!("{}.{}", META.id, suffix),
        testssl_id: testssl_id.map(str::to_owned),
        group: "serverDefaults".to_owned(),
        title: META.title.to_owned(),
        status: Status::Ok,
        severity: Some(severity),
        finding: Finding(text.to_owned()),
        cve: Vec::new(),
        cwe: Vec::new(),
        hint: None,
        raw: serde_json::Value::Null,
        duration_ms: None,
        connections: None,
        error: None,
    }
}

fn native(suffix: &str, severity: Severity, text: &str) -> CheckResult {
    measured(suffix, None, severity, text)
}

fn failed(suffix: &str, testssl_id: Option<&str>, reason: &str) -> CheckResult {
    let mut row = measured(
        suffix,
        testssl_id,
        Severity::Info,
        &format!("not tested: {reason}"),
    );
    row.status = Status::NotTested;
    row.severity = None;
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::Record;

    #[test]
    fn formats_caa_the_way_the_file_row_expects() {
        let records = vec![Record {
            name: "example.com".to_owned(),
            kind: RrType::Caa,
            data: RecordData::Caa {
                flags: 0,
                tag: "issue".to_owned(),
                value: "letsencrypt.org".to_owned(),
            },
        }];
        assert_eq!(caa_text(&records), "0 issue letsencrypt.org");
    }
}
