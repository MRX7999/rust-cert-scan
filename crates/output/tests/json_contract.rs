//! Тесты контракта одного отчёта во всех пяти представлениях.

#![cfg(test)]

use std::io::{self, Write};

use output::{Format, Report, Severity};
use serde_json::{Value, json};

const FORMATS: [Format; 5] = [
    Format::Json,
    Format::TestsslFlat,
    Format::TestsslPretty,
    Format::NdjsonHost,
    Format::NdjsonFinding,
];

fn fixture(count: usize) -> Value {
    let timestamp = "2026-01-01T01:30:00+01:30";
    let target = json!({
        "target": {
            "input": "fixture.pem", "host": "fixture.test", "ip": "2001:db8::27",
            "ip_version": 6, "port": 443, "service": "file"
        },
        "status": "completed", "started_at": timestamp, "duration_ms": 0, "connections": 0,
        "results": [{
            "id": "cert.serial", "testssl_id": "cert_serialNumber", "group": "cert",
            "title": "Serial", "status": "ok", "severity": "INFO", "finding": "0012",
            "duration_ms": 0, "connections": 0, "raw": {}, "error": null
        }]
    });
    json!({
        "schema_version": "1.0",
        "scanner": {"name": "certscan", "version": "0.2.0", "commit": null},
        "scan": {
            "id": "test", "started_at": timestamp, "finished_at": "2026-01-01T00:00:02Z",
            "duration_ms": 1250
        },
        "targets": vec![target; count],
        "summary": {
            "targets_total": 42, "targets_completed": 42, "targets_failed": 0,
            "connections_total": 999, "by_severity": {"CRITICAL": 42}, "interrupted": false
        }
    })
}

fn read(value: &Value) -> Report {
    Report::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn write(report: &Report, format: Format, pretty: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    report.write(&mut buf, format, pretty).unwrap();
    assert!(buf.is_empty() || buf.ends_with(b"\n"));
    buf
}

fn json_doc(report: &Report, format: Format) -> Value {
    serde_json::from_slice(&write(report, format, false)).unwrap()
}

fn lines(report: &Report, format: Format) -> Vec<Value> {
    let bytes = write(report, format, true);
    assert_eq!(bytes, write(report, format, false));
    std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}

#[test]
fn public_samples_are_reproducible_from_one_report() {
    let report =
        Report::from_json(include_bytes!("../../../docs/samples/certscan-1.0.json")).unwrap();
    for (format, sample) in [
        (
            Format::Json,
            include_str!("../../../docs/samples/certscan-1.0.json"),
        ),
        (
            Format::TestsslFlat,
            include_str!("../../../docs/samples/testssl-flat.json"),
        ),
        (
            Format::TestsslPretty,
            include_str!("../../../docs/samples/testssl-pretty.json"),
        ),
        (
            Format::NdjsonHost,
            include_str!("../../../docs/samples/hosts.ndjson"),
        ),
        (
            Format::NdjsonFinding,
            include_str!("../../../docs/samples/findings.ndjson"),
        ),
    ] {
        let rendered = String::from_utf8(write(&report, format, true)).unwrap();
        assert_eq!(rendered.trim_end(), sample.trim_end(), "{format:?}");
    }
}

#[test]
fn valid_documents_and_independent_lines_for_zero_one_and_many_targets() {
    for n in [0, 1, 1000] {
        let report = read(&fixture(n));
        let doc = json_doc(&report, Format::Json);
        assert_eq!(doc["schema_version"], "1.0");
        assert_eq!(doc["targets"].as_array().unwrap().len(), n);
        assert_eq!(
            doc["summary"],
            json!({
                "targets_total": n, "targets_completed": n, "targets_failed": 0,
                "connections_total": 0, "interrupted": false, "by_severity": {
                    "OK": 0, "INFO": n, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0
                }
            })
        );
        let pretty: Value = serde_json::from_slice(&write(&report, Format::Json, true)).unwrap();
        assert_eq!(pretty, doc);
        let groups = json_doc(&report, Format::TestsslPretty);
        assert_eq!(groups["scanResult"].as_array().unwrap().len(), n);
        assert_eq!(groups["scanTime"], 2);
        assert_eq!(groups["startTime"], "1767225600");
        let flat = json_doc(&report, Format::TestsslFlat);
        assert_eq!(flat.as_array().unwrap().len(), 2 * n + usize::from(n > 0));
        let hosts = lines(&report, Format::NdjsonHost);
        assert_eq!(hosts.len(), n);
        let events = lines(&report, Format::NdjsonFinding);
        assert_eq!(events.len(), 2 * n + 2);
        assert_eq!(events[0]["type"], "scan_start");
        let last = events.last().unwrap();
        assert_eq!(last["type"], "scan_end");
        assert_eq!(last["summary"], doc["summary"]);
        if n > 0 {
            assert_eq!(hosts[0]["type"], "host");
            assert_eq!(hosts[0]["results"], doc["targets"][0]["results"]);
            assert_eq!(events[1]["type"], "host");
            assert_eq!(events[2]["type"], "finding");
            assert_eq!(events[2]["target"], "fixture.pem");
            assert_eq!(events[2]["finding"], "0012");
            assert_eq!(events[2]["connections"], 0);
            assert_eq!(events[2]["duration_ms"], 0);
            assert_eq!(flat[1]["ip"], "fixture.test/2001:db8::27");
            assert_eq!(flat[1]["port"], "443");
            assert_eq!(flat[2 * n]["finding"], "2");
        }
    }
}

#[test]
fn absence_of_an_assessment_is_explicit_null_and_not_a_pass() {
    for (status, level) in [
        ("not_tested", json!("OK")),
        ("error", json!("CRITICAL")),
        ("skipped_budget", json!("INFO")),
        ("not_applicable", json!(null)),
        ("ok", json!(null)),
    ] {
        let mut input = fixture(1);
        let row = &mut input["targets"][0]["results"][0];
        row["status"] = json!(status);
        row["severity"] = level;
        let report = read(&input);
        assert!(!report.reaches(Severity::Ok));
        assert_eq!(report.summary.by_severity.values().sum::<usize>(), 0);
        let native = json_doc(&report, Format::Json);
        assert_eq!(
            native["targets"][0]["results"][0].get("severity"),
            Some(&Value::Null)
        );
        let events = lines(&report, Format::NdjsonFinding);
        assert_eq!(events[2].get("severity"), Some(&Value::Null));
        let flat = json_doc(&report, Format::TestsslFlat);
        assert_eq!(flat[1]["severity"], "WARN");
        let groups = json_doc(&report, Format::TestsslPretty);
        assert_eq!(
            groups["scanResult"][0]["serverDefaults"][0]["severity"],
            "WARN"
        );
    }
}

#[test]
fn optional_metadata_and_control_characters_stay_in_one_finding() {
    let mut input = fixture(1);
    let check = &mut input["targets"][0]["results"][0];
    let text = "line one\nsecond\tline\\quoted \"JSON\"\r\u{0} Пример";
    check["finding"] = json!(text);
    check["cve"] = json!(["A", "B"]);
    check["cwe"] = json!(["C"]);
    check["hint"] = json!("multi\nline");
    check["testssl_id"] = Value::Null;
    check["group"] = json!("custom");
    let report = read(&input);
    let flat = json_doc(&report, Format::TestsslFlat);
    assert_eq!(
        flat[1],
        json!({
            "id":"cert.serial", "ip":"fixture.test/2001:db8::27", "port":"443",
            "cve":"A B", "cwe":"C", "hint":"multi\nline", "severity":"INFO", "finding":text
        })
    );
    let grouped = json_doc(&report, Format::TestsslPretty);
    let row = &grouped["scanResult"][0]["pretest"][0];
    assert_eq!(row["finding"], text);
    assert_eq!(row["cve"], "A B");
    assert!(row.get("ip").is_none() && row.get("port").is_none());
    let events = lines(&report, Format::NdjsonFinding);
    assert_eq!(events.len(), 4);
    assert_eq!(events[2]["finding"], text);
    assert_eq!(events[2]["cve"], json!(["A", "B"]));
}

#[test]
fn empty_strings_and_unknown_import_fields_are_not_invented() {
    let mut input = fixture(1);
    input["future_field"] = json!(true);
    let row = &mut input["targets"][0]["results"][0];
    row["finding"] = json!("");
    row["hint"] = json!("");
    row["cwe"] = json!([]);
    let flat = json_doc(&read(&input), Format::TestsslFlat);
    assert_eq!(flat[1]["finding"], "");
    assert_eq!(flat[1].as_object().unwrap().len(), 5);
    assert!(flat[1].get("hint").is_none());
}

#[test]
fn only_an_explicit_interruption_changes_the_footer() {
    let mut input = fixture(2);
    input["scan"]["duration_ms"] = json!(0);
    let completed = read(&input);
    assert_eq!(json_doc(&completed, Format::TestsslFlat)[4]["finding"], "1");
    assert_eq!(json_doc(&completed, Format::TestsslPretty)["scanTime"], 1);
    input["summary"]["interrupted"] = json!(true);
    let interrupted = read(&input);
    let flat = json_doc(&interrupted, Format::TestsslFlat);
    assert_eq!(flat[4]["id"], "scanTime");
    assert_eq!(flat[4]["severity"], "WARN");
    assert_eq!(flat[4]["finding"], "Scan interrupted");
    assert_eq!(
        json_doc(&interrupted, Format::TestsslPretty)["scanTime"],
        "Scan interrupted"
    );
    assert_eq!(
        lines(&interrupted, Format::NdjsonFinding)[5]["summary"]["interrupted"],
        true
    );
}

#[test]
fn malformed_or_incompatible_documents_do_not_reveal_data() {
    for (pointer, invalid) in [
        ("/schema_version", "2.0"),
        ("/scan/started_at", "not a date"),
        ("/targets/0/target/service", ""),
        ("/targets/0/started_at", "invalid"),
        ("/targets/0/results/0/id", ""),
        ("/targets/0/results/0/severity", "secret"),
    ] {
        let mut doc = fixture(1);
        *doc.pointer_mut(pointer).unwrap() = json!(invalid);
        let err = Report::from_json(doc.to_string().as_bytes()).err().unwrap();
        assert!(!err.contains("secret"));
    }
    assert!(Report::from_json(b"[]").is_err());
}

struct FailingSink {
    on_flush: bool,
}

impl Write for FailingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.on_flush {
            Ok(buf.len())
        } else {
            Err(io::Error::other("write failed"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush failed"))
    }
}

#[test]
fn write_and_flush_errors_propagate_in_all_formats() {
    let report = read(&fixture(1));
    for format in FORMATS {
        for on_flush in [false, true] {
            let err = report
                .write(FailingSink { on_flush }, format, false)
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains(if on_flush { "flush" } else { "write" })
            );
        }
    }
}
