//! Сквозные проверки поставляемого бинарника на синтетических сертификатах.

#![cfg(test)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

const LEAF: &str = "tests/certs/leaf.pem";
const EXPIRED: &str = "tests/certs/expired.pem";
const PEM: &[u8] = include_bytes!("../../../tests/certs/leaf.pem");
const RSA_PEM: &[u8] = include_bytes!("../../../tests/certs/rsa.pem");
const EXPIRED_PEM: &[u8] = include_bytes!("../../../tests/certs/expired.pem");
const AT: &str = "2026-12-22T00:00:00Z";
const REFERENCE: &[&str] = &[
    "--cert",
    LEAF,
    "--host",
    "api.example.test",
    "--ip",
    "192.0.2.27",
    "--port",
    "443",
    "--only",
    "cert_serialNumber,cert_fingerprintSHA1,cert_fingerprintSHA256",
];

fn invoke(args: &[&str], input: &[u8], exit: i32) -> Output {
    // Файловая команда может завершиться до записи в канал. Открываем его
    // только для сценариев с явным вводом через stdin.
    let stdin = if input.is_empty() {
        Stdio::null()
    } else {
        assert!(
            args.windows(2)
                .any(|pair| matches!(pair, ["--cert" | "--from-json", "-"])),
            "unexpected stdin for {args:?}"
        );
        Stdio::piped()
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_certscan"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(input).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(exit), "{args:?}: {out:?}");
    if matches!(exit, 0 | 1 | 3 | 130) {
        assert!(out.stderr.is_empty(), "{out:?}");
    } else if matches!(exit, 2 | 5) {
        assert!(out.stdout.is_empty(), "{out:?}");
        assert!(!out.stderr.is_empty(), "{out:?}");
    }
    out
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn report(args: &[&str], input: &[u8], exit: i32) -> Value {
    parse(&invoke(args, input, exit).stdout)
}

#[test]
fn default_array_matches_the_original_offline_writer() {
    let golden = parse(include_bytes!("../../../tests/compat/golden/flat.json"));
    for flags in [
        &[][..],
        &["--json"],
        &["--format", "testssl-flat", "--pretty"],
    ] {
        let mut actual = report(&[REFERENCE, flags].concat(), &[], 0);
        let last = actual.as_array_mut().unwrap().last_mut().unwrap();
        assert!(last["finding"].as_str().unwrap().parse::<u64>().unwrap() > 0);
        last["finding"] = json!("1");
        assert_eq!(actual, golden);
    }
}

#[test]
fn grouped_output_matches_all_original_sections_and_types() {
    let golden = parse(include_bytes!("../../../tests/compat/golden/pretty.json"));
    for flags in [
        &["--json-pretty"][..],
        &["--format", "testssl-pretty", "--compact"],
    ] {
        let out = invoke(&[REFERENCE, flags].concat(), &[], 0);
        assert_eq!(
            out.stdout.starts_with(b"{\n"),
            !flags.contains(&"--compact")
        );
        let mut actual = parse(&out.stdout);
        assert_eq!(actual["Invocation"], "certscan (offline)");
        assert_eq!(actual["openssl"], "not used");
        assert_eq!(
            actual["version"],
            concat!("certscan ", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(actual["at"], "local:offline");
        assert!(actual["startTime"].as_str().unwrap().parse::<u64>().is_ok());
        assert!(actual["scanTime"].as_u64().unwrap() > 0);
        for key in [
            "Invocation",
            "at",
            "version",
            "openssl",
            "startTime",
            "scanTime",
        ] {
            actual[key] = golden[key].clone();
        }
        assert_eq!(actual, golden);
    }
}

#[test]
fn name_check_is_explicit_and_separate_from_trust_and_labels() {
    let args = [
        "--cert",
        "-",
        "--check-name",
        "foo.svc.example.test",
        "--host",
        "inventory",
        "--ip",
        "2001:db8::27",
        "--at",
        "2026-12-22T03:00:00+03:00",
        "--format",
        "json",
        "--only",
        "cert.name,cert_expirationStatus",
        "--fail-on",
        "high",
    ];
    let value = report(&args, PEM, 0);
    assert_eq!(value["scan"]["evaluated_at"], AT);
    assert_eq!(value["scan"]["args"], json!([]));
    assert_eq!(value["summary"]["connections_total"], 0);
    let first = &value["targets"][0];
    assert_eq!(first["target"]["input"], "stdin");
    assert_eq!(first["target"]["host"], "inventory");
    assert_eq!(first["target"]["ip_version"], 6);
    assert_eq!(first["target"]["port"], 0);
    assert_eq!(first["connections"], 0);
    assert_eq!(
        first["results"][0]["raw"],
        json!({
            "name": "foo.svc.example.test", "matches": true, "chain_verified": null
        })
    );
    assert_eq!(first["results"][1]["finding"], "1106 >= 60 days");
    let replay = report(
        &["--from-json", "-", "--format", "json"],
        &serde_json::to_vec(&value).unwrap(),
        0,
    );
    assert_eq!(value, replay);

    let mismatch = report(
        &[
            "--cert",
            LEAF,
            "--check-name",
            "other.example.test",
            "--only",
            "cert_trust",
            "--fail-on",
            "HIGH",
        ],
        &[],
        1,
    );
    assert_eq!(mismatch[1]["severity"], "HIGH");
    assert!(
        mismatch[1]["finding"]
            .as_str()
            .unwrap()
            .contains("does not match SAN")
    );
}

#[test]
fn validity_threshold_applies_only_to_returned_assessments() {
    let args = ["--cert", EXPIRED, "--at", AT, "--only", "cert.validity"];
    let expired = report(&args, &[], 0);
    assert_eq!(expired[1]["finding"], "expired");
    assert_eq!(expired[1]["severity"], "CRITICAL");
    assert_eq!(expired[1]["ip"], "expired.pem/");
    assert_eq!(expired[1]["port"], "0");
    let fail = report(&[&args[..], &["--fail-on", "CRITICAL"]].concat(), &[], 1);
    assert_eq!(fail[1], expired[1]);
    let selected = report(
        &[
            "--cert",
            EXPIRED,
            "--at",
            AT,
            "--only",
            "cert.sha256",
            "--fail-on",
            "HIGH",
        ],
        &[],
        0,
    );
    assert_eq!(selected.as_array().unwrap().len(), 3);
    let future = report(
        &[
            "--cert",
            LEAF,
            "--at",
            "2025-12-31T23:59:59Z",
            "--only",
            "cert.validity",
            "--fail-on",
            "MEDIUM",
        ],
        &[],
        1,
    );
    assert_eq!(future[1]["finding"], "not yet valid");
}

#[test]
fn one_chain_is_one_target_with_numbered_additional_certificates() {
    let bytes = [PEM, RSA_PEM, EXPIRED_PEM].concat();
    let args = [
        "--cert",
        "-",
        "--at",
        AT,
        "--no-pem",
        "--json-pretty",
        "--fail-on",
        "HIGH",
    ];
    let grouped = report(&args, &bytes, 1);
    let targets = grouped["scanResult"].as_array().unwrap();
    assert_eq!(targets.len(), 1);
    let rows = targets[0]["serverDefaults"].as_array().unwrap();
    assert!(!grouped.to_string().contains("BEGIN CERTIFICATE"));
    let find = |id: &str| rows.iter().find(|r| r["id"] == id).unwrap();
    assert_eq!(find("intermediate_cert_expiration <#1>")["severity"], "OK");
    assert_eq!(
        find("intermediate_cert_chain <#1>")["finding"],
        "Root Example <-- Root Example"
    );
    assert_eq!(
        find("intermediate_cert_expiration <#2>")["finding"],
        "expired!"
    );
    assert_eq!(
        find("intermediate_cert_notAfter <#2>")["severity"],
        "CRITICAL"
    );
    assert!(rows.iter().all(|r| r["id"] != "cert_trust"));
}

#[test]
fn catalog_matches_emitted_fields_and_allows_both_spellings() {
    let catalog = report(&["--list-checks"], &[], 0);
    let bytes = [PEM, RSA_PEM].concat();
    let args = [
        "--cert",
        "-",
        "--at",
        AT,
        "--check-name",
        "192.0.2.27",
        "--format",
        "json",
    ];
    let native = report(&args, &bytes, 0);
    let rows = native["targets"][0]["results"].as_array().unwrap();
    assert_eq!(rows.len(), catalog.as_array().unwrap().len());
    for (row, meta) in rows.iter().zip(catalog.as_array().unwrap()) {
        assert_eq!(row["id"], meta["id"]);
        assert_eq!(row["title"], meta["title"]);
        assert_eq!(
            row["testssl_id"]
                .as_str()
                .unwrap()
                .trim_end_matches(" <#1>"),
            meta["testssl_id"].as_str().unwrap()
        );
    }
    let one = report(
        &[&args[..], &["--only", "cert.chain.pem,intermediate_cert"]].concat(),
        &bytes,
        0,
    );
    assert_eq!(one["targets"][0]["results"].as_array().unwrap().len(), 1);
    let row = &one["targets"][0]["results"][0];
    assert_eq!(row["raw"]["index"], 1);
    let pem = row["finding"].as_str().unwrap();
    assert_eq!(pem.lines().count(), 3);
    assert_eq!(
        x509_check::parse(pem.as_bytes()).unwrap()[0].sha256,
        x509_check::parse(RSA_PEM).unwrap()[0].sha256
    );
}

#[test]
fn repeated_inputs_keep_order_and_a_single_footer_in_both_layouts() {
    let args = [
        "--cert",
        LEAF,
        "--cert",
        EXPIRED,
        "--cert",
        LEAF,
        "--only",
        "cert.serial",
    ];
    let flat = report(&args, &[], 0);
    let rows = flat.as_array().unwrap();
    assert_eq!(rows.len(), 7);
    assert_eq!(rows.iter().filter(|r| r["id"] == "service").count(), 3);
    assert_eq!(rows[6]["id"], "scanTime");
    assert_eq!(rows[1], rows[5]);
    assert_ne!(rows[1]["finding"], rows[3]["finding"]);
    let pretty = report(&[&args[..], &["--json-pretty"]].concat(), &[], 0);
    assert_eq!(pretty["scanResult"].as_array().unwrap().len(), 3);
    for (index, t) in pretty["scanResult"].as_array().unwrap().iter().enumerate() {
        assert_eq!(
            t["serverDefaults"][0]["finding"],
            rows[index * 2 + 1]["finding"]
        );
    }
}

#[test]
fn every_file_alias_creates_a_new_document_and_never_clobbers() {
    let dir = tempfile::tempdir().unwrap();
    for (flag, grouped) in [
        ("-oj", false),
        ("--jsonfile", false),
        ("-oJ", true),
        ("--jsonfile-pretty", true),
        ("-o", false),
        ("--output", false),
    ] {
        let dest = dir.path().join(format!("report {flag}.json"));
        let args = ["--cert", LEAF, flag, dest.to_str().unwrap()];
        assert!(invoke(&args, &[], 0).stdout.is_empty());
        let original = fs::read(&dest).unwrap();
        assert_eq!(parse(&original).is_object(), grouped);
        invoke(&["--cert", EXPIRED, flag, dest.to_str().unwrap()], &[], 5);
        assert_eq!(fs::read(&dest).unwrap(), original);
        fs::remove_file(&dest).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    let missing = dir.path().join("missing/report.json");
    invoke(&["--cert", LEAF, "-o", missing.to_str().unwrap()], &[], 5);
    assert!(report(&["--cert", LEAF, "-oJ", "-"], &[], 0).is_object());
}

#[test]
fn rejected_inputs_never_leave_a_partial_report_or_print_their_contents() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("report.json");
    let bad = b"-----BEGIN PRIVATE KEY-----\nnot-a-key-dont-echo\n-----END PRIVATE KEY-----\n";
    let out = invoke(
        &["--cert", LEAF, "--cert", "-", "-o", dest.to_str().unwrap()],
        bad,
        4,
    );
    assert!(!dest.exists());
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("dont-echo"));
    for out in [
        invoke(&["--cert", "missing-file-for-test.pem"], &[], 4),
        invoke(&["--cert", LEAF, "--only", "cert.chain.names"], &[], 4),
        invoke(&["--from-json", "-"], b"not-a-document", 4),
    ] {
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    for args in [
        vec!["--active", "bad host"],
        vec!["--active", "example.com:99999"],
        vec!["--active", "http://example.com"],
        vec!["--active", "10.0.0.0/8"],
        vec!["--active", "пример.рф"],
        vec!["example.com", "--host", "label"],
        vec!["example.com", "--timeout", "0"],
        vec!["--cert", LEAF, "--only", "cert.name"],
        vec!["--cert", LEAF, "--only", "cert.pem", "--no-pem"],
        vec!["--cert", LEAF, "--host", "bad/name"],
        vec!["--cert", LEAF, "--format", "xml"],
        vec!["--cert", LEAF, "--only", "cert.sha256,unknown"],
        vec!["--from-json", "-", "--no-pem"],
        vec!["--from-json", "-", "--only", "cert.serial"],
        vec!["--from-json", "-", "--check-name", "api.example.test"],
        vec!["--from-json", "-", "--at", AT],
        vec!["--from-json", "-", "--host", "label"],
        vec!["--from-json", "-", "--ip", "192.0.2.27"],
        vec!["--port", "443", "--from-json", "-"],
        vec!["--cert", "-", "--cert", "-"],
    ] {
        invoke(&args, &[], 2);
    }
    let too_many = ["--cert", LEAF].repeat(257);
    invoke(&too_many, &[], 2);
}

#[test]
fn unreachable_live_targets_report_status_and_exit_code() {
    // Порт 1 на loopback: отказ в соединении без выхода в сеть.
    let live = report(&["--active", "127.0.0.1:1", "--format", "json"], &[], 3);
    let target = &live["targets"][0];
    assert_eq!(target["status"], "unreachable");
    assert_eq!(target["target"]["host"], "127.0.0.1");
    assert_eq!(target["target"]["port"], 1);
    assert_eq!(target["target"]["service"], "https");
    assert_eq!(target["target"]["sni"], json!(null));
    assert!(target["errors"].as_array().is_some_and(|e| !e.is_empty()));
    assert_eq!(target["results"].as_array(), Some(&vec![]));
    assert_eq!(live["summary"]["targets_failed"], 1);
    let flat = report(&["--active", "127.0.0.1:1"], &[], 3);
    let ids: Vec<&str> = flat
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["service", "scanTime"]);
}

#[test]
#[ignore = "requires openssl on PATH; run with cargo test -- --ignored"]
fn live_capture_reports_a_local_tls_server() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let issued = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=local.test",
            "-addext",
            "subjectAltName = IP:127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(
        issued.status.success(),
        "{}",
        String::from_utf8_lossy(&issued.stderr)
    );
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    // stdin остаётся открытым: s_server завершается по EOF на stdin.
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &port.to_string(),
            "-cert",
            cert.to_str().unwrap(),
            "-key",
            key.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut ready = false;
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(ready, "openssl s_server did not listen on {port}");
    let live_target = format!("127.0.0.1:{port}");
    let live = report(
        &[
            "--active",
            &live_target,
            "--format",
            "json",
            "--pretty",
            "--no-pem",
            "--timeout",
            "15",
        ],
        &[],
        0,
    );
    server.kill().unwrap();
    server.wait().unwrap();
    let target = &live["targets"][0];
    assert_eq!(target["status"], "completed");
    assert_eq!(target["target"]["host"], "127.0.0.1");
    assert_eq!(target["target"]["ip"], "127.0.0.1");
    assert_eq!(target["target"]["port"], port);
    assert_eq!(target["target"]["sni"], json!(null));
    assert_eq!(target["target"]["service"], "https");
    assert_eq!(target["target"]["input"], live_target);
    assert_eq!(target["connections"], 1);
    let trust = target["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "cert.name")
        .unwrap();
    assert_eq!(trust["raw"]["matches"], true);
    assert_eq!(trust["raw"]["name"], "127.0.0.1");
}

#[test]
fn saved_reports_keep_partial_and_interruption_status() {
    let mut saved = report(&[REFERENCE, &["--format", "json"]].concat(), &[], 0);
    let args = ["--from-json", "-", "--fail-on", "INFO"];
    saved["targets"][0]["results"][0]["status"] = json!("not_tested");
    let partial = report(&args, saved.to_string().as_bytes(), 3);
    assert_eq!(partial[1]["severity"], "WARN");
    saved["summary"]["interrupted"] = json!(true);
    let interrupted = report(&args, saved.to_string().as_bytes(), 130);
    assert_eq!(
        interrupted.as_array().unwrap().last().unwrap()["finding"],
        "Scan interrupted"
    );
}

#[test]
fn legacy_native_report_retains_provenance_and_unknown_connection_count() {
    let input = "docs/examples/certscan-1.0.json";
    let native = report(
        &[
            "--from-json",
            input,
            "--format",
            "json",
            "--fail-on",
            "HIGH",
        ],
        &[],
        1,
    );
    assert_eq!(native["summary"]["targets_completed"], 6);
    assert_eq!(native["targets"][0]["source"]["tool"], "sslyze");
    assert!(native["summary"].get("connections_total").is_none());
    assert!(native["targets"][0].get("connections").is_none());
    assert!(native["example_note"].is_string());
    for (format, lines) in [("ndjson-host", 6), ("ndjson-finding", 62), ("ndjson", 62)] {
        let out = invoke(
            &["--from-json", input, "--format", format, "--pretty"],
            &[],
            0,
        );
        let items = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|line| parse(line.as_bytes()))
            .collect::<Vec<_>>();
        assert_eq!(items.len(), lines);
        assert!(items.iter().all(|v| v["scan_id"] == native["scan"]["id"]));
        if format == "ndjson-host" {
            assert!(
                items
                    .iter()
                    .all(|v| v["type"] == "host" && v["results"].is_array())
            );
        } else {
            assert_eq!(items[0]["type"], "scan_start");
            assert_eq!(items.last().unwrap()["summary"], native["summary"]);
        }
    }
}

#[test]
fn host_without_active_is_the_analyzer_and_legacy_flags_stay_put() {
    let help = invoke(&["--help"], &[], 0);
    let text = String::from_utf8(help.stdout).unwrap();
    assert!(text.contains("testssl.sh"), "{text}");
    assert!(text.contains("--active"), "{text}");

    let missing = invoke(&["-p"], &[], 254);
    let err = String::from_utf8(missing.stderr).unwrap();
    assert!(err.contains("URI"), "{err}");
    assert!(missing.stdout.is_empty());

    let legacy = invoke(&["example.com", "--format", "json"], &[], 2);
    let note = String::from_utf8(legacy.stderr).unwrap();
    assert!(note.contains("--active"), "{note}");
}
