//! Командная строка certscan. Ввод только локальный, stdout только для результата.

#![forbid(unsafe_code)]

mod args;
mod certificate;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::time::Instant;

pub use args::{Command, Options, UsageError, classify};
use clap::CommandFactory;
use output::{
    Report, SCHEMA_VERSION, ScanMeta, Scanner, Summary, Target, TargetResult, TargetStatus,
};
use uuid::Uuid;

const INPUT_BUDGET: usize = 16 * 1024 * 1024;
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn read_input(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    fn read(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }
    let bytes = if path == Path::new("-") {
        read(io::stdin().lock(), limit)
    } else {
        File::open(path).and_then(|f| read(f, limit))
    }
    .map_err(|e| format!("cannot read {path:?}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!(
            "input {path:?} exceeds the remaining limit of {limit} bytes"
        ));
    }
    Ok(bytes)
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn local_report(options: &Options) -> Result<Report, String> {
    let clock = Instant::now();
    let started = output::now();
    let evaluation = options.at.unwrap_or(started);
    let mut targets = Vec::with_capacity(options.cert.len());
    let mut remaining = INPUT_BUDGET;
    for path in &options.cert {
        let target_clock = Instant::now();
        let started_at = output::timestamp(output::now())?;
        let data = read_input(path, remaining.min(x509_check::MAX_INPUT))?;
        remaining -= data.len();
        let certs = x509_check::parse(&data).map_err(|e| format!("{path:?}: {e}"))?;
        let results = certificate::results(&certs, evaluation, options)
            .map_err(|e| format!("{path:?}: {e}"))?;
        let input = if path == Path::new("-") {
            "stdin".to_owned()
        } else {
            path.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        };
        let host = options
            .host
            .as_ref()
            .or(options.check_name.as_ref())
            .unwrap_or(&input)
            .clone();
        let target = Target {
            input,
            host,
            ip: options.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            ip_version: options.ip.map(|ip| if ip.is_ipv4() { 4 } else { 6 }),
            port: options.port.unwrap_or(0),
            sni: None,
            starttls: None,
            proxy: None,
            rdns: None,
            service: "file".to_owned(),
        };
        targets.push(TargetResult {
            target,
            source: None,
            certificate: None,
            status: TargetStatus::Completed,
            started_at,
            duration_ms: elapsed_ms(target_clock),
            connections: Some(0),
            results,
            errors: vec![],
        });
    }
    let summary = Summary::from_targets(&targets, false);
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
        targets,
        summary,
    })
}

fn load(options: &Options) -> Result<Report, String> {
    if let Some(path) = &options.from_json {
        Report::from_json(&read_input(path, INPUT_BUDGET)?)
    } else {
        local_report(options)
    }
}

fn save(options: &Options, report: &Report) -> io::Result<()> {
    let (format, pretty, dest) = options.destination();
    let Some(dest) = dest.filter(|p| *p != Path::new("-")) else {
        return report.write(BufWriter::new(io::stdout().lock()), format, pretty);
    };
    // Не обнуляем существующий файл и не публикуем незавершённый документ.
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    report.write(BufWriter::new(tmp.as_file_mut()), format, pretty)?;
    tmp.persist_noclobber(dest).map_err(|e| e.error)?;
    Ok(())
}

fn execute(options: &Options) -> io::Result<u8> {
    let report = match load(options) {
        Ok(report) => report,
        Err(message) => {
            eprintln!("certscan: {message}");
            return Ok(4);
        }
    };
    save(options, &report)?;
    if report.summary.interrupted {
        Ok(130)
    } else if report.targets.is_empty()
        || report.targets.iter().all(|t| {
            t.results.is_empty()
                && !matches!(t.status, TargetStatus::Completed | TargetStatus::Partial)
        })
    {
        Ok(4)
    } else if report.summary.targets_failed > 0
        || report.targets.iter().any(|t| !t.errors.is_empty())
        || report.targets.iter().flat_map(|t| &t.results).any(|r| {
            matches!(
                r.status,
                output::Status::NotTested | output::Status::SkippedBudget | output::Status::Error
            )
        })
    {
        Ok(3)
    } else if options.fail_on.is_some_and(|s| report.reaches(s)) {
        Ok(1)
    } else {
        Ok(0)
    }
}

/// Исполнение команды после разбора аргументов. Ошибки записи не маскируются кодом 0.
pub fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let result = match classify(args) {
        Ok(Command::Version) => writeln!(io::stdout().lock(), "certscan {VERSION}").map(|_| 0),
        Ok(Command::Help) => {
            let mut out = io::stdout().lock();
            Options::command()
                .write_long_help(&mut out)
                .and_then(|_| writeln!(out))
                .map(|_| 0)
        }
        Ok(Command::List) => writeln!(io::stdout().lock(), "{}", certificate::catalog()).map(|_| 0),
        Ok(Command::Report(options)) => execute(&options),
        Err(error) => {
            eprintln!("certscan: {error}");
            return 2;
        }
    };
    result.unwrap_or_else(|e| {
        eprintln!("certscan: output error: {e}");
        5
    })
}
