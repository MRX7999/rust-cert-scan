//! Потоковая запись: объекты по одному, без накопления полного Report.

#![cfg(test)]

use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;

use output::{Format, Report, StreamHeader, StreamWriter, Summary};
use serde_json::{Value, json};

const STREAMED: [Format; 3] = [Format::Json, Format::NdjsonHost, Format::NdjsonFinding];

fn target(input: &str) -> Value {
    json!({
        "target": {
            "input": input, "host": "fixture.test", "ip": "2001:db8::27",
            "ip_version": 6, "port": 443, "service": "file"
        },
        "status": "completed", "started_at": "2026-01-01T01:30:00+01:30",
        "duration_ms": 0, "connections": 0,
        "results": [{
            "id": "cert.serial", "testssl_id": "cert_serialNumber", "group": "cert",
            "title": "Serial", "status": "ok", "severity": "INFO", "finding": "0012",
            "duration_ms": 0, "connections": 0, "raw": {"k": "v"}, "error": null
        }]
    })
}

fn fixture(inputs: &[&str]) -> Report {
    let doc = json!({
        "schema_version": "1.0",
        "scanner": {"name": "certscan", "version": "0.2.0", "commit": null},
        "scan": {
            "id": "test", "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:02Z", "duration_ms": 1250
        },
        "targets": inputs.iter().map(|i| target(i)).collect::<Vec<_>>(),
        "summary": {
            "targets_total": 0, "targets_completed": 0, "targets_failed": 0,
            "by_severity": {}, "interrupted": false
        }
    });
    Report::from_json(&serde_json::to_vec(&doc).unwrap()).unwrap()
}

fn batch(report: &Report, format: Format, pretty: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    report.write(&mut buf, format, pretty).unwrap();
    buf
}

fn stream(report: Report, format: Format, pretty: bool, interrupted: bool) -> (Vec<u8>, Summary) {
    let Report {
        schema_version,
        example_note,
        scanner,
        scan,
        targets,
        ..
    } = report;
    let header = StreamHeader {
        schema_version: &schema_version,
        example_note: example_note.as_deref(),
        scanner: &scanner,
    };
    let mut writer = StreamWriter::new(Vec::new(), format, pretty, &header, scan).unwrap();
    for t in &targets {
        writer.target(t).unwrap();
    }
    writer.finish(interrupted).unwrap()
}

#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Vec<u8>>>);

impl Shared {
    fn snapshot(&self) -> Vec<u8> {
        self.0.borrow().clone()
    }
}

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn streamed_bytes_match_report_write() {
    let sample = include_bytes!("../../../docs/samples/certscan-1.0.json");
    for format in STREAMED {
        for pretty in [false, true] {
            for inputs in [&[][..], &["a.pem"][..], &["a.pem", "b.pem"][..]] {
                let expected = batch(&fixture(inputs), format, pretty);
                let (actual, summary) = stream(fixture(inputs), format, pretty, false);
                assert_eq!(
                    String::from_utf8(actual).unwrap(),
                    String::from_utf8(expected).unwrap(),
                    "{format:?} pretty={pretty} n={}",
                    inputs.len()
                );
                assert_eq!(
                    serde_json::to_value(&summary).unwrap(),
                    serde_json::to_value(&fixture(inputs).summary).unwrap()
                );
            }
            let expected = batch(&Report::from_json(sample).unwrap(), format, pretty);
            let (actual, _) = stream(Report::from_json(sample).unwrap(), format, pretty, false);
            assert_eq!(actual, expected, "sample {format:?} pretty={pretty}");
        }
    }
}

#[test]
fn empty_stream_is_a_closed_document() {
    let (json_doc, summary) = stream(fixture(&[]), Format::Json, false, false);
    let doc: Value = serde_json::from_slice(&json_doc).unwrap();
    assert_eq!(doc["schema_version"], "1.0");
    assert_eq!(doc["targets"], json!([]));
    assert_eq!(doc["summary"]["targets_total"], 0);
    assert_eq!(summary.targets_total, 0);
    let (pretty, _) = stream(fixture(&[]), Format::Json, true, false);
    assert_eq!(serde_json::from_slice::<Value>(&pretty).unwrap(), doc);
    assert!(
        stream(fixture(&[]), Format::NdjsonHost, false, false)
            .0
            .is_empty()
    );
    let (events, _) = stream(fixture(&[]), Format::NdjsonFinding, false, false);
    let types: Vec<Value> = std::str::from_utf8(&events)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["type"].clone())
        .collect();
    assert_eq!(types, [json!("scan_start"), json!("scan_end")]);
}

#[test]
fn first_target_is_written_before_the_second_arrives() {
    for format in STREAMED {
        for pretty in [false, true] {
            let expected = batch(&fixture(&["first.pem", "second.pem"]), format, pretty);
            let Report {
                schema_version,
                example_note,
                scanner,
                scan,
                mut targets,
                ..
            } = fixture(&["first.pem", "second.pem"]);
            let second = targets.pop().unwrap();
            let first = targets.pop().unwrap();
            let sink = Shared::default();
            let header = StreamHeader {
                schema_version: &schema_version,
                example_note: example_note.as_deref(),
                scanner: &scanner,
            };
            let mut writer =
                StreamWriter::new(sink.clone(), format, pretty, &header, scan).unwrap();
            let before = sink.snapshot().len();
            writer.target(&first).unwrap();
            let after_first = sink.snapshot();
            assert!(after_first.len() > before, "{format:?}");
            assert!(
                expected.starts_with(&after_first),
                "{format:?} pretty={pretty}"
            );
            let text = String::from_utf8(after_first).unwrap();
            assert!(text.contains("first.pem") && !text.contains("second.pem"));
            if format != Format::Json {
                assert!(text.ends_with('\n'));
                for line in text.lines() {
                    serde_json::from_str::<Value>(line).unwrap();
                }
            }
            writer.target(&second).unwrap();
            writer.finish(false).unwrap();
            assert_eq!(sink.snapshot(), expected);
        }
    }
}

#[test]
fn interruption_closes_the_document_and_marks_the_summary() {
    let (bytes, summary) = stream(fixture(&["a.pem"]), Format::Json, true, true);
    assert!(summary.interrupted);
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["summary"]["interrupted"], true);
    assert_eq!(doc["targets"].as_array().unwrap().len(), 1);
    let (events, _) = stream(fixture(&["a.pem"]), Format::NdjsonFinding, false, true);
    let last: Value = serde_json::from_str(
        std::str::from_utf8(&events)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["type"], "scan_end");
    assert_eq!(last["summary"]["interrupted"], true);
}

struct Limited {
    left: usize,
    fail_flush: bool,
}

impl Write for Limited {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.left {
            return Err(io::Error::other("write failed"));
        }
        self.left -= buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_flush {
            Err(io::Error::other("flush failed"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn write_and_flush_errors_reach_the_caller() {
    let report = fixture(&["a.pem"]);
    let header = StreamHeader {
        schema_version: &report.schema_version,
        example_note: None,
        scanner: &report.scanner,
    };
    for format in STREAMED {
        let header_len = {
            let w =
                StreamWriter::new(Vec::new(), format, false, &header, fixture(&[]).scan).unwrap();
            w.finish(false).unwrap().0.len()
        };
        let sink = Limited {
            left: header_len,
            fail_flush: false,
        };
        let mut w = StreamWriter::new(sink, format, false, &header, fixture(&[]).scan).unwrap();
        let err = w.target(report.targets.first().unwrap()).unwrap_err();
        assert!(err.to_string().contains("write"), "{format:?}");

        let sink = Limited {
            left: usize::MAX,
            fail_flush: true,
        };
        let err = StreamWriter::new(sink, format, false, &header, fixture(&[]).scan)
            .err()
            .unwrap();
        assert!(err.to_string().contains("flush"), "{format:?}");
    }
    let sink = Limited {
        left: 0,
        fail_flush: false,
    };
    let err = StreamWriter::new(sink, Format::Json, false, &header, fixture(&[]).scan)
        .err()
        .unwrap();
    assert!(err.to_string().contains("write"));
    for format in [Format::TestsslFlat, Format::TestsslPretty] {
        let err = StreamWriter::new(Vec::new(), format, false, &header, fixture(&[]).scan)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
mod live {
    use std::cell::Cell;

    use super::*;
    use output::{ScanEnd, ScanStart};

    fn start() -> ScanStart {
        ScanStart {
            id: "live-1".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            evaluated_at: Some("2026-01-01T00:00:00Z".into()),
            args: vec!["--format".into(), "json".into()],
            preset: Some("default".into()),
            ..ScanStart::default()
        }
    }

    fn end(interrupted: bool) -> ScanEnd {
        ScanEnd {
            finished_at: "2026-01-01T00:09:59Z".into(),
            duration_ms: 599_123,
            interrupted,
        }
    }

    fn parts(inputs: &[&str]) -> (Report, Vec<output::TargetResult>) {
        let mut report = fixture(inputs);
        let targets = std::mem::take(&mut report.targets);
        (report, targets)
    }

    fn lines(bytes: &[u8]) -> Vec<Value> {
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn json_value_matches_report_write_with_scan_after_targets() {
        for pretty in [false, true] {
            for interrupted in [false, true] {
                let (base, targets) = parts(&["first.pem", "second.pem"]);
                let header = StreamHeader {
                    schema_version: &base.schema_version,
                    example_note: None,
                    scanner: &base.scanner,
                };
                let sink = Shared::default();
                let mut w =
                    StreamWriter::open(sink.clone(), Format::Json, pretty, &header, start())
                        .unwrap();
                w.target(targets.first().unwrap()).unwrap();
                let early = String::from_utf8(sink.snapshot()).unwrap();
                assert!(early.contains("first.pem") && !early.contains("second.pem"));
                assert!(!early.contains("finished_at") && !early.contains("\"scan\""));
                w.target(targets.get(1).unwrap()).unwrap();
                let (_, scan, summary) = w.finish_with(end(interrupted)).unwrap();
                assert_eq!(scan.finished_at, "2026-01-01T00:09:59Z");
                assert_eq!(scan.duration_ms, 599_123);
                assert_eq!(summary.interrupted, interrupted);

                let text = String::from_utf8(sink.snapshot()).unwrap();
                let at = |k: &str| text.find(&format!("\"{k}\"")).unwrap();
                assert!(at("targets") < at("scan") && at("scan") < at("summary"));

                let mut expected = fixture(&["first.pem", "second.pem"]);
                expected.scan = scan;
                expected.summary.interrupted = interrupted;
                let reference = batch(&expected, Format::Json, pretty);
                assert_eq!(
                    serde_json::from_str::<Value>(&text).unwrap(),
                    serde_json::from_slice::<Value>(&reference).unwrap(),
                    "pretty={pretty} interrupted={interrupted}"
                );
                let reread = Report::from_json(text.as_bytes()).unwrap();
                assert_eq!(reread.scan.finished_at, "2026-01-01T00:09:59Z");
                assert_eq!(reread.summary.interrupted, interrupted);
            }
        }
    }

    #[test]
    fn json_without_targets_is_closed() {
        let (base, _) = parts(&[]);
        let header = StreamHeader {
            schema_version: &base.schema_version,
            example_note: None,
            scanner: &base.scanner,
        };
        let w = StreamWriter::open(Vec::new(), Format::Json, true, &header, start()).unwrap();
        let (bytes, _, _) = w.finish_with(end(true)).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["targets"], json!([]));
        assert_eq!(doc["scan"]["duration_ms"], 599_123);
        assert_eq!(doc["summary"]["interrupted"], true);
    }

    #[test]
    fn ndjson_finding_start_is_independent_of_the_end() {
        let (base, targets) = parts(&["first.pem", "second.pem"]);
        let header = StreamHeader {
            schema_version: &base.schema_version,
            example_note: None,
            scanner: &base.scanner,
        };
        let sink = Shared::default();
        let mut w =
            StreamWriter::open(sink.clone(), Format::NdjsonFinding, false, &header, start())
                .unwrap();
        let opened = lines(&sink.snapshot());
        assert_eq!(opened.len(), 1);
        let first = opened.first().unwrap();
        assert_eq!(first["type"], "scan_start");
        assert_eq!(first["scan_id"], "live-1");
        assert_eq!(first["started_at"], "2026-01-01T00:00:00Z");
        assert!(first.get("finished_at").is_none());

        w.target(targets.first().unwrap()).unwrap();
        let early = lines(&sink.snapshot());
        let types: Vec<&Value> = early.iter().map(|e| &e["type"]).collect();
        assert_eq!(
            types,
            [&json!("scan_start"), &json!("host"), &json!("finding")]
        );
        assert_eq!(early.get(1).unwrap()["target"]["input"], "first.pem");
        assert_eq!(early.get(2).unwrap()["target"], "first.pem");

        let (_, _, summary) = w.finish_with(end(true)).unwrap();
        let events = lines(&sink.snapshot());
        let types: Vec<&Value> = events.iter().map(|e| &e["type"]).collect();
        assert_eq!(
            types,
            [
                &json!("scan_start"),
                &json!("host"),
                &json!("finding"),
                &json!("scan_end")
            ]
        );
        let last = events.last().unwrap();
        assert_eq!(last["scan_id"], "live-1");
        assert_eq!(last["finished_at"], "2026-01-01T00:09:59Z");
        assert_eq!(last["summary"]["interrupted"], true);
        assert_eq!(last["summary"]["targets_total"], 1);
        assert!(summary.interrupted);
    }

    #[test]
    fn ndjson_host_streams_without_scan_metadata() {
        let (base, targets) = parts(&["first.pem"]);
        let header = StreamHeader {
            schema_version: &base.schema_version,
            example_note: None,
            scanner: &base.scanner,
        };
        let sink = Shared::default();
        let mut w =
            StreamWriter::open(sink.clone(), Format::NdjsonHost, false, &header, start()).unwrap();
        assert!(sink.snapshot().is_empty());
        w.target(targets.first().unwrap()).unwrap();
        let rows = lines(&sink.snapshot());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.first().unwrap()["scan_id"], "live-1");
        w.finish_with(end(false)).unwrap();
        assert_eq!(lines(&sink.snapshot()).len(), 1);
    }

    #[derive(Clone, Default)]
    struct Gate {
        inner: Shared,
        fail_write: Rc<Cell<bool>>,
        fail_flush: Rc<Cell<bool>>,
    }

    impl Write for Gate {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_write.get() {
                return Err(io::Error::other("write failed"));
            }
            self.inner.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush.get() {
                return Err(io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn finish_with_reports_last_write_and_flush_errors() {
        let (base, targets) = parts(&["first.pem"]);
        let header = StreamHeader {
            schema_version: &base.schema_version,
            example_note: None,
            scanner: &base.scanner,
        };
        for format in STREAMED {
            for (write, flush, needle) in [(true, false, "write"), (false, true, "flush")] {
                let gate = Gate::default();
                let mut w =
                    StreamWriter::open(gate.clone(), format, false, &header, start()).unwrap();
                w.target(targets.first().unwrap()).unwrap();
                gate.fail_write.set(write);
                gate.fail_flush.set(flush);
                if format == Format::NdjsonHost && write {
                    w.finish_with(end(false)).unwrap();
                    continue;
                }
                let err = w.finish_with(end(false)).err().unwrap();
                assert!(
                    err.to_string().contains(needle),
                    "{format:?} {needle}: {err}"
                );
            }
        }
    }

    #[test]
    fn mismatched_lifecycle_is_rejected_without_output() {
        let (base, _) = parts(&[]);
        let header = StreamHeader {
            schema_version: &base.schema_version,
            example_note: None,
            scanner: &base.scanner,
        };
        let sink = Shared::default();
        let w = StreamWriter::open(sink.clone(), Format::Json, false, &header, start()).unwrap();
        let before = sink.snapshot();
        let err = w.finish(false).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(sink.snapshot(), before);

        let w =
            StreamWriter::new(Vec::new(), Format::Json, false, &header, fixture(&[]).scan).unwrap();
        let err = w.finish_with(end(false)).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        for format in [Format::TestsslFlat, Format::TestsslPretty] {
            let err = StreamWriter::open(Vec::new(), format, false, &header, start())
                .err()
                .unwrap();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
    }
}

/// Прямое покрытие живого писателя (`open` + `finish_with`) и сверка с публичными
/// образцами без участия `Report::write`.
mod live_scale {
    use super::*;
    use output::{ScanEnd, ScanStart};

    const JSON_SAMPLE: &str = include_str!("../../../docs/samples/certscan-1.0.json");
    const HOSTS_SAMPLE: &str = include_str!("../../../docs/samples/hosts.ndjson");
    const FINDINGS_SAMPLE: &str = include_str!("../../../docs/samples/findings.ndjson");

    fn start() -> ScanStart {
        ScanStart {
            id: "live".to_owned(),
            started_at: "2026-01-01T00:00:00Z".to_owned(),
            evaluated_at: Some("2026-01-01T00:00:00Z".to_owned()),
            ..ScanStart::default()
        }
    }

    fn end(interrupted: bool) -> ScanEnd {
        ScanEnd {
            finished_at: "2026-01-01T00:00:05Z".to_owned(),
            duration_ms: 5000,
            interrupted,
        }
    }

    fn live(n: usize, format: Format, pretty: bool, interrupted: bool) -> Vec<u8> {
        let report = fixture(&["proto"]);
        let header = StreamHeader {
            schema_version: &report.schema_version,
            example_note: None,
            scanner: &report.scanner,
        };
        let mut writer = StreamWriter::open(Vec::new(), format, pretty, &header, start()).unwrap();
        for i in 0..n {
            let input = format!("host-{i}");
            let t = fixture(&[input.as_str()])
                .targets
                .into_iter()
                .next()
                .unwrap();
            writer.target(&t).unwrap();
        }
        let (out, scan, summary) = writer.finish_with(end(interrupted)).unwrap();
        assert_eq!(summary.targets_total, n);
        assert_eq!(summary.interrupted, interrupted);
        assert_eq!(scan.id, "live");
        out
    }

    fn ndjson(bytes: &[u8]) -> Vec<Value> {
        assert!(bytes.is_empty() || bytes.ends_with(b"\n"));
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn live_writer_closes_documents_for_zero_one_and_thousand_targets() {
        for n in [0_usize, 1, 1000] {
            for pretty in [false, true] {
                for interrupted in [false, true] {
                    let case = format!("n={n} pretty={pretty} interrupted={interrupted}");

                    let doc: Value =
                        serde_json::from_slice(&live(n, Format::Json, pretty, interrupted))
                            .unwrap();
                    assert_eq!(doc["schema_version"], "1.0", "{case}");
                    let targets = doc["targets"].as_array().unwrap();
                    assert_eq!(targets.len(), n, "{case}");
                    for (i, t) in targets.iter().enumerate() {
                        assert_eq!(t["target"]["input"], format!("host-{i}"), "{case}");
                    }
                    assert_eq!(doc["scan"]["id"], "live", "{case}");
                    assert_eq!(doc["scan"]["finished_at"], "2026-01-01T00:00:05Z");
                    assert_eq!(doc["scan"]["duration_ms"], 5000);
                    assert_eq!(doc["summary"]["targets_total"], n, "{case}");
                    assert_eq!(doc["summary"]["targets_completed"], n, "{case}");
                    assert_eq!(doc["summary"]["interrupted"], interrupted, "{case}");

                    let hosts = ndjson(&live(n, Format::NdjsonHost, pretty, interrupted));
                    assert_eq!(hosts.len(), n, "{case}");
                    for (i, h) in hosts.iter().enumerate() {
                        assert_eq!(h["type"], "host", "{case}");
                        assert_eq!(h["scan_id"], "live", "{case}");
                        assert_eq!(h["target"]["input"], format!("host-{i}"), "{case}");
                        assert!(h["results"].is_array(), "{case}");
                    }

                    let events = ndjson(&live(n, Format::NdjsonFinding, pretty, interrupted));
                    assert_eq!(events.len(), 2 * n + 2, "{case}");
                    let mut it = events.iter();
                    let first = it.next().unwrap();
                    assert_eq!(first["type"], "scan_start", "{case}");
                    assert_eq!(first["schema_version"], "1.0", "{case}");
                    assert_eq!(first["scan_id"], "live", "{case}");
                    for i in 0..n {
                        let host = it.next().unwrap();
                        assert_eq!(host["type"], "host", "{case}");
                        assert_eq!(host["target"]["input"], format!("host-{i}"), "{case}");
                        let finding = it.next().unwrap();
                        assert_eq!(finding["type"], "finding", "{case}");
                        assert_eq!(finding["target"], format!("host-{i}"), "{case}");
                        assert_eq!(finding["id"], "cert.serial", "{case}");
                    }
                    let last = it.next().unwrap();
                    assert_eq!(last["type"], "scan_end", "{case}");
                    assert_eq!(last["finished_at"], "2026-01-01T00:00:05Z", "{case}");
                    assert_eq!(last["summary"]["targets_total"], n, "{case}");
                    assert_eq!(last["summary"]["interrupted"], interrupted, "{case}");
                    assert!(it.next().is_none(), "{case}");
                }
            }
        }
    }

    fn sample() -> Report {
        Report::from_json(JSON_SAMPLE.as_bytes()).unwrap()
    }

    /// Живой запуск по данным образца: стартовые поля при открытии, итог при закрытии.
    fn live_from(report: Report, format: Format, pretty: bool) -> Vec<u8> {
        let Report {
            schema_version,
            example_note,
            scanner,
            scan,
            targets,
            summary,
        } = report;
        let header = StreamHeader {
            schema_version: &schema_version,
            example_note: example_note.as_deref(),
            scanner: &scanner,
        };
        let start = ScanStart {
            id: scan.id,
            started_at: scan.started_at,
            evaluated_at: scan.evaluated_at,
            args: scan.args,
            preset: scan.preset,
            profile: scan.profile,
            config_hash: scan.config_hash,
        };
        let mut writer = StreamWriter::open(Vec::new(), format, pretty, &header, start).unwrap();
        for t in &targets {
            writer.target(t).unwrap();
        }
        writer
            .finish_with(ScanEnd {
                finished_at: scan.finished_at,
                duration_ms: scan.duration_ms,
                interrupted: summary.interrupted,
            })
            .unwrap()
            .0
    }

    fn sample_lines(text: &str) -> Vec<Value> {
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn public_samples_match_both_stream_lifecycles_without_report_write() {
        let doc: Value = serde_json::from_str(JSON_SAMPLE).unwrap();
        let hosts = sample_lines(HOSTS_SAMPLE);
        let findings = sample_lines(FINDINGS_SAMPLE);
        assert!(!hosts.is_empty() && findings.len() > hosts.len());
        for pretty in [false, true] {
            let report = sample();
            let interrupted = report.summary.interrupted;
            let known: Value =
                serde_json::from_slice(&stream(report, Format::Json, pretty, interrupted).0)
                    .unwrap();
            assert_eq!(known, doc, "new pretty={pretty}");
            let opened: Value =
                serde_json::from_slice(&live_from(sample(), Format::Json, pretty)).unwrap();
            assert_eq!(opened, doc, "open pretty={pretty}");

            for (format, expected) in [
                (Format::NdjsonHost, &hosts),
                (Format::NdjsonFinding, &findings),
            ] {
                let report = sample();
                let interrupted = report.summary.interrupted;
                let known = ndjson(&stream(report, format, pretty, interrupted).0);
                assert_eq!(&known, expected, "new {format:?} pretty={pretty}");
                let opened = ndjson(&live_from(sample(), format, pretty));
                assert_eq!(&opened, expected, "open {format:?} pretty={pretty}");
            }
        }
    }
}
