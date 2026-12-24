//! Потоковый путь CLI: цель видна в stdout сразу после обработки, SIGINT
//! закрывает документ, файл публикуется только завершённым и без перезаписи.
//!
//! Сеть не нужна: первая цель — отказ на 127.0.0.1:1, вторая — слушатель
//! теста на loopback, который принимает соединение и молчит до команды.

#![cfg(test)]

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const LEAF: &str = "tests/certs/leaf.pem";
const REFUSED: &str = "127.0.0.1:1";
const WAIT: Duration = Duration::from_secs(20);
const FORMATS: [&str; 3] = ["ndjson-host", "ndjson-finding", "json"];

/// Дочерний процесс, который убивается при выходе из теста.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(args: &[&str]) -> Guard {
    Guard(
        Command::new(env!("CARGO_BIN_EXE_certscan"))
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

/// Цель, которая принимает TCP-соединение и молчит, пока тест её не отпустит.
struct Held {
    port: u16,
    accepted: Receiver<()>,
    release: Sender<()>,
}

fn held() -> Held {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = accepted_tx.send(());
            let _ = release_rx.recv_timeout(WAIT);
            drop(stream);
        }
    });
    Held {
        port,
        accepted,
        release,
    }
}

fn reader(child: &mut Guard) -> Receiver<Vec<u8>> {
    let mut out = child.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0_u8; 4096];
        loop {
            match out.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

fn read_until(rx: &Receiver<Vec<u8>>, buf: &mut Vec<u8>, done: impl Fn(&[u8]) -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done(buf) {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(chunk) => buf.extend(chunk),
            Err(e) => panic!(
                "first target not on stdout within {WAIT:?} ({e}); got {:?}",
                String::from_utf8_lossy(buf)
            ),
        }
    }
}

fn read_rest(rx: &Receiver<Vec<u8>>, buf: &mut Vec<u8>) {
    while let Ok(chunk) = rx.recv_timeout(WAIT) {
        buf.extend(chunk);
    }
}

fn wait(child: &mut Guard) -> ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "certscan did not exit");
        thread::sleep(Duration::from_millis(10));
    }
}

fn stderr(child: &mut Guard) -> String {
    let mut text = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

/// Завершённые строки NDJSON; хвост без перевода строки ещё пишется.
fn complete_lines(buf: &[u8]) -> Vec<Value> {
    let end = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    std::str::from_utf8(&buf[..end])
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn hosts(buf: &[u8]) -> Vec<Value> {
    complete_lines(buf)
        .into_iter()
        .filter(|v| v["type"] == "host")
        .collect()
}

/// Первый объект массива `targets` компактного документа уже записан целиком.
fn first_json_target(buf: &[u8]) -> bool {
    const KEY: &[u8] = b"\"targets\":[";
    let Some(at) = buf.windows(KEY.len()).position(|w| w == KEY) else {
        return false;
    };
    matches!(
        serde_json::Deserializer::from_slice(&buf[at + KEY.len()..])
            .into_iter::<Value>()
            .next(),
        Some(Ok(_))
    )
}

fn first_target(format: &str, buf: &[u8]) -> bool {
    if format == "json" {
        first_json_target(buf)
    } else {
        !hosts(buf).is_empty()
    }
}

fn statuses(format: &str, buf: &[u8]) -> Vec<String> {
    let items = if format == "json" {
        serde_json::from_slice::<Value>(buf).unwrap()["targets"]
            .as_array()
            .unwrap()
            .clone()
    } else {
        hosts(buf)
    };
    items
        .iter()
        .map(|t| t["status"].as_str().unwrap().to_owned())
        .collect()
}

/// Отличает потоковый путь от прежнего пакетного: при пакетной записи
/// stdout пуст, пока вторая цель удерживается, и `read_until` падает по таймауту.
#[test]
fn first_target_reaches_the_pipe_while_the_second_is_held() {
    for format in FORMATS {
        let server = held();
        let second = format!("127.0.0.1:{}", server.port);
        let mut child = spawn(&[
            "--active",
            REFUSED,
            &second,
            "--format",
            format,
            "--timeout",
            "60",
        ]);
        let rx = reader(&mut child);
        let mut buf = Vec::new();
        read_until(&rx, &mut buf, |b| first_target(format, b));
        server
            .accepted
            .recv_timeout(WAIT)
            .expect("second target connects");
        // Сервер ещё держит вторую цель: в выводе ровно одна.
        if format == "json" {
            assert!(!String::from_utf8_lossy(&buf).contains("\"summary\""));
        } else {
            assert_eq!(hosts(&buf).len(), 1, "{format}");
        }
        server.release.send(()).unwrap();
        let status = wait(&mut child);
        read_rest(&rx, &mut buf);
        assert_eq!(status.code(), Some(3), "{format}");
        assert_eq!(stderr(&mut child), "", "{format}");
        assert_eq!(
            statuses(format, &buf),
            ["unreachable", "not_tls"],
            "{format}"
        );
        if format == "ndjson-finding" {
            let lines = complete_lines(&buf);
            assert_eq!(lines.first().unwrap()["type"], "scan_start");
            assert_eq!(lines.last().unwrap()["type"], "scan_end");
            assert_eq!(lines.last().unwrap()["summary"]["interrupted"], false);
        }
    }
}

#[cfg(unix)]
fn interrupt(child: &Guard) {
    let sent = Command::new("kill")
        .args(["-INT", &child.0.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

#[cfg(unix)]
#[test]
fn sigint_after_the_first_target_closes_the_stream_with_exit_130() {
    for format in FORMATS {
        let server = held();
        let second = format!("127.0.0.1:{}", server.port);
        let mut child = spawn(&[
            "--active",
            REFUSED,
            &second,
            "--format",
            format,
            "--timeout",
            "60",
        ]);
        let rx = reader(&mut child);
        let mut buf = Vec::new();
        read_until(&rx, &mut buf, |b| first_target(format, b));
        server
            .accepted
            .recv_timeout(WAIT)
            .expect("second target connects");
        interrupt(&child);
        let status = wait(&mut child);
        read_rest(&rx, &mut buf);
        assert_eq!(status.code(), Some(130), "{format}");
        assert_eq!(stderr(&mut child), "", "{format}");
        assert_eq!(statuses(format, &buf), ["unreachable"], "{format}");
        match format {
            "json" => {
                let doc: Value = serde_json::from_slice(&buf).unwrap();
                assert_eq!(doc["schema_version"], "1.0");
                assert_eq!(doc["summary"]["targets_total"], 1);
                assert_eq!(doc["summary"]["interrupted"], true);
                assert!(doc["scan"]["finished_at"].is_string());
            }
            "ndjson-finding" => {
                let lines = complete_lines(&buf);
                assert!(buf.ends_with(b"\n"));
                assert_eq!(lines.first().unwrap()["type"], "scan_start");
                let last = lines.last().unwrap();
                assert_eq!(last["type"], "scan_end");
                assert_eq!(last["summary"]["interrupted"], true);
                assert_eq!(last["summary"]["targets_total"], 1);
            }
            _ => assert_eq!(complete_lines(&buf).len(), 1),
        }
        drop(server);
    }
}

fn check_file(format: &str, bytes: &[u8], targets: usize, interrupted: bool) {
    if format == "json" {
        let doc: Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(doc["targets"].as_array().unwrap().len(), targets);
        assert_eq!(doc["summary"]["targets_total"], targets);
        assert_eq!(doc["summary"]["interrupted"], interrupted);
        return;
    }
    assert!(bytes.ends_with(b"\n"));
    let lines = complete_lines(bytes);
    assert_eq!(hosts(bytes).len(), targets, "{format}");
    if format == "ndjson-finding" {
        assert_eq!(lines.first().unwrap()["type"], "scan_start");
        let last = lines.last().unwrap();
        assert_eq!(last["type"], "scan_end");
        assert_eq!(last["summary"]["targets_total"], targets);
        assert_eq!(last["summary"]["interrupted"], interrupted);
    }
}

#[test]
fn streamed_file_is_published_complete_and_never_clobbers() {
    let dir = tempfile::tempdir().unwrap();
    for (index, format) in FORMATS.into_iter().enumerate() {
        let dest = dir.path().join(format!("report.{format}"));
        let path = dest.to_str().unwrap();
        let args = [
            "--cert", LEAF, "--cert", LEAF, "--format", format, "-o", path,
        ];
        let mut child = spawn(&args);
        let rx = reader(&mut child);
        assert_eq!(wait(&mut child).code(), Some(0), "{format}");
        let mut out = Vec::new();
        read_rest(&rx, &mut out);
        assert!(out.is_empty());
        let original = fs::read(&dest).unwrap();
        check_file(format, &original, 2, false);
        let mut again = spawn(&args);
        assert_eq!(wait(&mut again).code(), Some(5), "{format}");
        assert!(!stderr(&mut again).is_empty());
        assert_eq!(fs::read(&dest).unwrap(), original);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), index + 1);
    }
}

#[cfg(unix)]
#[test]
fn sigint_publishes_a_closed_file_with_the_emitted_targets() {
    let dir = tempfile::tempdir().unwrap();
    for format in FORMATS {
        let dest = dir.path().join(format!("interrupted.{format}"));
        let server = held();
        let second = format!("127.0.0.1:{}", server.port);
        let mut child = spawn(&[
            "--active",
            REFUSED,
            &second,
            "--format",
            format,
            "--timeout",
            "60",
            "-o",
            dest.to_str().unwrap(),
        ]);
        // Соединение со второй целью означает, что первая уже записана.
        server
            .accepted
            .recv_timeout(WAIT)
            .expect("second target connects");
        assert!(!dest.exists());
        interrupt(&child);
        assert_eq!(wait(&mut child).code(), Some(130), "{format}");
        assert_eq!(stderr(&mut child), "");
        check_file(format, &fs::read(&dest).unwrap(), 1, true);
        drop(server);
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), FORMATS.len());
}
