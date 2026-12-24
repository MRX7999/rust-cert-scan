//! Командная строка certscan. Ввод только локальный, stdout только для результата.

#![forbid(unsafe_code)]

mod args;
mod certificate;
mod live;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::time::Instant;

pub use args::{Command, Options, UsageError, classify};
use clap::CommandFactory;
use engine::run::{Cancel, cancel_on_ctrl_c};
use output::{
    CheckResult, Format, Report, SCHEMA_VERSION, ScanEnd, ScanStart, Scanner, Severity,
    StreamHeader, StreamWriter, Summary, Target, TargetResult, TargetStatus,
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

/// Остановка обработки целей: ошибка входа (код 4) или записи (код 5).
pub(crate) enum Failure {
    Input(String),
    Output(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Output(error)
    }
}

/// Приёмник каждой готовой цели в порядке входа.
pub(crate) type Emit<'a> = dyn FnMut(TargetResult) -> io::Result<()> + 'a;

fn scanner() -> Scanner {
    Scanner {
        name: "certscan".to_owned(),
        version: VERSION.to_owned(),
        commit: None,
    }
}

/// Данные запуска, известные до первой цели.
struct Started {
    start: ScanStart,
    clock: Instant,
    evaluation: i64,
}

/// Файловый разбор остаётся `certificate`, чтобы не путать его с живым пресетом.
fn preset_label(options: &Options) -> String {
    if options.targets.is_empty() {
        return "certificate".to_owned();
    }
    match options.preset {
        checks::Preset::Fast => "fast",
        checks::Preset::Default => "default",
        checks::Preset::Full => "full",
    }
    .to_owned()
}

fn begin(options: &Options) -> Result<Started, String> {
    let clock = Instant::now();
    let started = output::now();
    let evaluation = options.at.unwrap_or(started);
    Ok(Started {
        start: ScanStart {
            id: Uuid::new_v4().to_string(),
            started_at: output::timestamp(started)?,
            evaluated_at: Some(output::timestamp(evaluation)?),
            args: vec![],
            preset: Some(preset_label(options)),
            profile: None,
            config_hash: None,
        },
        clock,
        evaluation,
    })
}

fn end(clock: Instant, interrupted: bool) -> Result<ScanEnd, String> {
    Ok(ScanEnd {
        finished_at: output::timestamp(output::now())?,
        duration_ms: elapsed_ms(clock),
        interrupted,
    })
}

fn local_target(
    path: &Path,
    options: &Options,
    evaluation: i64,
    remaining: &mut usize,
) -> Result<TargetResult, String> {
    let target_clock = Instant::now();
    let started_at = output::timestamp(output::now())?;
    let data = read_input(path, (*remaining).min(x509_check::MAX_INPUT))?;
    *remaining -= data.len();
    let certs = x509_check::parse(&data).map_err(|e| format!("{path:?}: {e}"))?;
    let results =
        certificate::results(&certs, evaluation, options).map_err(|e| format!("{path:?}: {e}"))?;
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
    Ok(TargetResult {
        target,
        source: None,
        certificate: None,
        status: TargetStatus::Completed,
        started_at,
        duration_ms: elapsed_ms(target_clock),
        connections: Some(0),
        results,
        errors: vec![],
    })
}

fn local_targets(
    options: &Options,
    evaluation: i64,
    cancel: &Cancel,
    emit: &mut Emit<'_>,
) -> Result<(), Failure> {
    let mut remaining = INPUT_BUDGET;
    for path in &options.cert {
        if cancel.is_cancelled() {
            break;
        }
        let target =
            local_target(path, options, evaluation, &mut remaining).map_err(Failure::Input)?;
        emit(target)?;
    }
    Ok(())
}

/// Обрабатывает цели по порядку и отдаёт каждую в `emit`, не накапливая их.
/// SIGINT выставляет `Cancel`: новые цели не начинаются, текущая живая
/// цель бросается. Возвращает признак прерывания.
fn drive(options: &Options, evaluation: i64, emit: &mut Emit<'_>) -> Result<bool, Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| Failure::Input(format!("cannot start the async runtime: {error}")))?;
    runtime.block_on(async {
        let cancel = Cancel::new();
        let handler = cancel_on_ctrl_c(cancel.clone());
        // Обработчик регистрируется при первом опросе задачи: до первой цели.
        tokio::task::yield_now().await;
        let result = if options.cert.is_empty() {
            live::targets(options, evaluation, &cancel, emit).await
        } else {
            local_targets(options, evaluation, &cancel, emit)
        };
        handler.abort();
        result.map(|()| cancel.is_cancelled())
    })
}

/// Признаки для кода выхода, собранные по мере записи целей.
#[derive(Default)]
struct Verdict {
    problem: bool,
    reached: bool,
}

impl Verdict {
    fn add(&mut self, t: &TargetResult, fail_on: Option<Severity>) {
        self.problem |= !t.errors.is_empty()
            || t.results.iter().any(|r| {
                matches!(
                    r.status,
                    output::Status::NotTested
                        | output::Status::SkippedBudget
                        | output::Status::Error
                )
            });
        if let Some(level) = fail_on {
            self.reached |= t
                .results
                .iter()
                .filter_map(CheckResult::assessed)
                .any(|s| s >= level);
        }
    }

    fn code(&self, summary: &Summary) -> u8 {
        if summary.interrupted {
            130
        } else if summary.targets_total == 0 {
            4
        } else if summary.targets_failed > 0 || self.problem {
            3
        } else if self.reached {
            1
        } else {
            0
        }
    }
}

fn load(options: &Options) -> Result<Report, String> {
    if let Some(path) = &options.from_json {
        return Report::from_json(&read_input(path, INPUT_BUDGET)?);
    }
    let started = begin(options)?;
    let mut targets = Vec::new();
    let interrupted = drive(options, started.evaluation, &mut |t| {
        targets.push(t);
        Ok(())
    })
    .map_err(|failure| match failure {
        Failure::Input(message) => message,
        Failure::Output(error) => error.to_string(),
    })?;
    let end = end(started.clock, interrupted)?;
    let summary = Summary::from_targets(&targets, interrupted);
    Ok(Report {
        schema_version: SCHEMA_VERSION.to_owned(),
        example_note: None,
        scanner: scanner(),
        scan: started.start.into_meta(&end),
        targets,
        summary,
    })
}

fn temp_for(dest: &Path) -> io::Result<tempfile::NamedTempFile> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    tempfile::NamedTempFile::new_in(parent)
}

fn save(options: &Options, report: &Report) -> io::Result<()> {
    let (format, pretty, dest) = options.destination();
    let Some(dest) = dest.filter(|p| *p != Path::new("-")) else {
        return report.write(BufWriter::new(io::stdout().lock()), format, pretty);
    };
    // Не обнуляем существующий файл и не публикуем незавершённый документ.
    let mut tmp = temp_for(dest)?;
    report.write(BufWriter::new(tmp.as_file_mut()), format, pretty)?;
    tmp.persist_noclobber(dest).map_err(|e| e.error)?;
    Ok(())
}

fn batch(options: &Options) -> io::Result<u8> {
    let report = match load(options) {
        Ok(report) => report,
        Err(message) => {
            eprintln!("certscan: {message}");
            return Ok(4);
        }
    };
    save(options, &report)?;
    let mut verdict = Verdict::default();
    for t in &report.targets {
        verdict.add(t, options.fail_on);
    }
    Ok(verdict.code(&report.summary))
}

/// Писатель открывается при первой готовой цели: ошибка первого входа,
/// как и в пакетном пути, оставляет stdout пустым.
enum Lazy<W: Write> {
    Pending(W, ScanStart),
    Open(StreamWriter<W>),
    Failed,
}

impl<W: Write> Lazy<W> {
    fn open(
        &mut self,
        format: Format,
        pretty: bool,
        header: &StreamHeader<'_>,
    ) -> io::Result<&mut StreamWriter<W>> {
        if let Self::Pending(..) = self {
            let Self::Pending(out, start) = std::mem::replace(self, Self::Failed) else {
                unreachable!()
            };
            *self = Self::Open(StreamWriter::open(out, format, pretty, header, start)?);
        }
        match self {
            Self::Open(writer) => Ok(writer),
            _ => Err(io::Error::other("stream writer failed to open")),
        }
    }
}

/// Потоковый отчёт: каждая цель пишется и сбрасывается сразу после
/// обработки, в памяти остаётся только сводка.
fn stream<W: Write>(
    out: W,
    format: Format,
    pretty: bool,
    options: &Options,
    started: Started,
) -> Result<(W, Summary, Verdict), Failure> {
    let scanner = scanner();
    let header = StreamHeader {
        schema_version: SCHEMA_VERSION,
        example_note: None,
        scanner: &scanner,
    };
    let Started {
        start,
        clock,
        evaluation,
    } = started;
    let mut lazy = Lazy::Pending(out, start);
    let mut verdict = Verdict::default();
    let interrupted = drive(options, evaluation, &mut |t| {
        verdict.add(&t, options.fail_on);
        lazy.open(format, pretty, &header)?.target(&t)
    })?;
    lazy.open(format, pretty, &header)?;
    let Lazy::Open(writer) = lazy else {
        return Err(Failure::Output(io::Error::other(
            "stream writer failed to open",
        )));
    };
    let end = end(clock, interrupted).map_err(Failure::Input)?;
    let (out, _, summary) = writer.finish_with(end)?;
    Ok((out, summary, verdict))
}

fn streamed(
    options: &Options,
    format: Format,
    pretty: bool,
    dest: Option<&Path>,
) -> io::Result<u8> {
    let started = match begin(options) {
        Ok(started) => started,
        Err(message) => {
            eprintln!("certscan: {message}");
            return Ok(4);
        }
    };
    let result = match dest.filter(|p| *p != Path::new("-")) {
        None => stream(
            BufWriter::new(io::stdout().lock()),
            format,
            pretty,
            options,
            started,
        )
        .map(|(_, summary, verdict)| (summary, verdict)),
        Some(dest) => {
            // Публикуем только закрытый и сброшенный документ, без перезаписи.
            let mut tmp = temp_for(dest)?;
            let written = stream(
                BufWriter::new(tmp.as_file_mut()),
                format,
                pretty,
                options,
                started,
            )
            .and_then(|(out, summary, verdict)| {
                out.into_inner().map_err(io::IntoInnerError::into_error)?;
                Ok((summary, verdict))
            });
            match written {
                Ok(done) => {
                    tmp.persist_noclobber(dest).map_err(|e| e.error)?;
                    Ok(done)
                }
                Err(failure) => Err(failure),
            }
        }
    };
    match result {
        Ok((summary, verdict)) => Ok(verdict.code(&summary)),
        Err(Failure::Input(message)) => {
            eprintln!("certscan: {message}");
            Ok(4)
        }
        Err(Failure::Output(error)) => Err(error),
    }
}

fn execute(options: &Options) -> io::Result<u8> {
    let (format, pretty, dest) = options.destination();
    let streamable = matches!(
        format,
        Format::Json | Format::NdjsonHost | Format::NdjsonFinding
    );
    if options.from_json.is_some() || !streamable {
        return batch(options);
    }
    streamed(options, format, pretty, dest)
}

/// Исполнение команды после разбора аргументов. Ошибки записи не маскируются кодом 0.
///
/// Хост без `--active` идёт в анализатор testssl.sh. `--active` оставляет
/// прежний отчёт по сертификату. `--cert`, `--from-json` и `--list-checks`
/// тоже остаются на нём: им сеть анализатора не нужна.
pub fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.iter().any(|arg| arg == "--active") {
        let rest = args
            .into_iter()
            .filter(|arg| arg != "--active")
            .collect::<Vec<_>>();
        return run_legacy(rest);
    }
    if is_help_only(&args) {
        println!("{}", parity::run::help());
        return 0;
    }
    if is_certificate_mode(&args) || is_version_only(&args) {
        return run_legacy(args);
    }
    if let Some(flag) = legacy_only_flag(&args) {
        eprintln!(
            "certscan: {flag} belongs to the certificate report. Add --active to keep that report."
        );
        return 2;
    }
    let mut strings = Vec::with_capacity(args.len());
    for arg in &args {
        match arg.to_str() {
            Some(text) => strings.push(text.to_owned()),
            None => {
                eprintln!("certscan: arguments must be UTF-8");
                return 2;
            }
        }
    }
    parity::run::execute(&strings, VERSION)
}

fn is_help_only(args: &[OsString]) -> bool {
    matches!(
        args.first().and_then(|arg| arg.to_str()),
        Some("-h" | "--help" | "help")
    ) && args.len() == 1
}

fn is_version_only(args: &[OsString]) -> bool {
    matches!(
        args.first().and_then(|arg| arg.to_str()),
        Some("-V" | "--version" | "version")
    ) && args.len() == 1
}

fn is_certificate_mode(args: &[OsString]) -> bool {
    args.iter().any(|arg| {
        matches!(
            arg.to_str(),
            Some("--cert" | "--from-json" | "--list-checks")
        )
    })
}

fn legacy_only_flag(args: &[OsString]) -> Option<&str> {
    const FLAGS: &[&str] = &[
        "--format",
        "--preset",
        "--only",
        "--fail-on",
        "--no-pem",
        "--check-name",
        "--at",
        "--timeout",
        "--pretty",
        "--compact",
        "--host",
        "--port",
        "--output",
        "-o",
    ];
    for arg in args {
        let text = arg.to_str()?;
        let name = text.split('=').next().unwrap_or(text);
        if FLAGS.contains(&name) {
            return Some(name);
        }
    }
    None
}

fn run_legacy(args: impl IntoIterator<Item = OsString>) -> u8 {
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
