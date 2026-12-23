//! CSV в колонках testssl.sh 3.2.5 и самостоятельный HTML-отчёт.
//!
//! CSV повторяет `fileout_csv_finding` без подсказок: id, fqdn/ip, port,
//! severity, finding, cve, cwe. Первая строка — те же имена колонок, как
//! `csv_header` при выключенных подсказках. Кавычки внутри поля удваиваются;
//! сам testssl.sh этого не делает.
//!
//! HTML — отчёт certscan, не шаблон `html_header` testssl.sh.

use std::io::{self, Write};

use crate::{Report, Severity};

pub(crate) fn csv<W: Write>(out: &mut W, report: &Report) -> io::Result<()> {
    write_csv(
        out,
        &["id", "fqdn/ip", "port", "severity", "finding", "cve", "cwe"],
    )?;
    for target in &report.targets {
        let ip = if target.target.ip.is_empty() {
            target.target.host.clone()
        } else {
            format!("{}/{}", target.target.host, target.target.ip)
        };
        let port = target.target.port.to_string();
        write_csv(
            out,
            &[
                "service",
                &ip,
                &port,
                "INFO",
                target.target.service.as_str(),
                "",
                "",
            ],
        )?;
        for check in &target.results {
            let id = check.testssl_id.as_deref().unwrap_or(&check.id);
            let severity = check.assessed().map_or("WARN", Severity::as_str);
            write_csv(
                out,
                &[
                    id,
                    &ip,
                    &port,
                    severity,
                    &check.finding.0,
                    &check.cve.join(" "),
                    &check.cwe.join(" "),
                ],
            )?;
        }
    }
    Ok(())
}

fn write_csv<W: Write>(out: &mut W, fields: &[&str]) -> io::Result<()> {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"\"")?;
        for byte in field.bytes() {
            if byte == b'"' {
                out.write_all(b"\"\"")?;
            } else if byte == b'\n' || byte == b'\r' {
                out.write_all(b" ")?;
            } else {
                out.write_all(&[byte])?;
            }
        }
        out.write_all(b"\"")?;
    }
    out.write_all(b"\n")
}

pub(crate) fn html<W: Write>(out: &mut W, report: &Report) -> io::Result<()> {
    out.write_all(
        b"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>certscan report</title>\n<style>body{font:14px/1.4 sans-serif;margin:1.5rem}table{border-collapse:collapse;width:100%;margin:0 0 1.5rem}td,th{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;vertical-align:top}th{background:#f4f4f4}.HIGH,.CRITICAL{background:#f8d0d0}.MEDIUM,.LOW{background:#fff3cd}.OK{background:#e5f6e5}</style></head><body>\n",
    )?;
    out.write_all(b"<h1>certscan report</h1><p>HTML is a certscan table, not the testssl.sh HTML template.</p>\n")?;
    for target in &report.targets {
        let title = format!(
            "{}:{} {}",
            target.target.host, target.target.port, target.target.service
        );
        out.write_all(b"<h2>")?;
        write_escaped(out, &title)?;
        out.write_all(b"</h2><table><thead><tr><th>id</th><th>severity</th><th>finding</th></tr></thead><tbody>\n")?;
        for check in &target.results {
            let id = check.testssl_id.as_deref().unwrap_or(&check.id);
            let severity = check.assessed().map_or("WARN", Severity::as_str);
            out.write_all(b"<tr><td>")?;
            write_escaped(out, id)?;
            out.write_all(b"</td><td class=\"")?;
            out.write_all(severity.as_bytes())?;
            out.write_all(b"\">")?;
            write_escaped(out, severity)?;
            out.write_all(b"</td><td>")?;
            write_escaped(out, &check.finding.0)?;
            out.write_all(b"</td></tr>\n")?;
        }
        out.write_all(b"</tbody></table>\n")?;
    }
    out.write_all(b"</body></html>\n")
}

fn write_escaped<W: Write>(out: &mut W, text: &str) -> io::Result<()> {
    for ch in text.chars() {
        match ch {
            '&' => out.write_all(b"&amp;")?,
            '<' => out.write_all(b"&lt;")?,
            '>' => out.write_all(b"&gt;")?,
            '"' => out.write_all(b"&quot;")?,
            _ => {
                let mut buf = [0_u8; 4];
                out.write_all(ch.encode_utf8(&mut buf).as_bytes())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Finding, Scanner, Status, Target, TargetResult, TargetStatus};

    fn sample() -> Report {
        Report {
            schema_version: "1.0".to_owned(),
            example_note: None,
            scanner: Scanner {
                name: "certscan".to_owned(),
                version: "0.2.0".to_owned(),
                commit: None,
            },
            scan: crate::ScanMeta {
                id: "t".to_owned(),
                started_at: "2026-12-23T00:00:00Z".to_owned(),
                finished_at: "2026-12-23T00:00:01Z".to_owned(),
                duration_ms: 1000,
                evaluated_at: None,
                args: Vec::new(),
                preset: None,
                profile: None,
                config_hash: None,
            },
            targets: vec![TargetResult {
                target: Target {
                    input: "example.test".to_owned(),
                    host: "example.test".to_owned(),
                    ip: "192.0.2.1".to_owned(),
                    ip_version: Some(4),
                    port: 443,
                    sni: None,
                    starttls: None,
                    proxy: None,
                    rdns: None,
                    service: "https".to_owned(),
                },
                source: None,
                certificate: None,
                status: TargetStatus::Completed,
                started_at: "2026-12-23T00:00:00Z".to_owned(),
                duration_ms: 10,
                connections: None,
                results: vec![crate::CheckResult {
                    id: "dns.records.caa".to_owned(),
                    testssl_id: Some("DNS_CAArecord".to_owned()),
                    group: "serverDefaults".to_owned(),
                    title: "CAA".to_owned(),
                    status: Status::Ok,
                    severity: Some(Severity::Low),
                    finding: Finding("a, \"b\"".to_owned()),
                    cve: Vec::new(),
                    cwe: Vec::new(),
                    hint: None,
                    raw: serde_json::Value::Null,
                    duration_ms: None,
                    connections: None,
                    error: None,
                }],
                errors: Vec::new(),
            }],
            summary: crate::Summary::empty(false),
        }
    }

    #[test]
    fn csv_quotes_commas_and_uses_testssl_columns() {
        let mut out = Vec::new();
        csv(&mut out, &sample()).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(
                "\"id\",\"fqdn/ip\",\"port\",\"severity\",\"finding\",\"cve\",\"cwe\"\n"
            )
        );
        assert!(text.contains(
            "\"DNS_CAArecord\",\"example.test/192.0.2.1\",\"443\",\"LOW\",\"a, \"\"b\"\"\""
        ));
    }
}
