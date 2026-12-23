//! Пишем сразу в Write: без промежуточной копии всего сериализованного документа.

use std::io::{self, Write};
use std::str::FromStr;

use serde::Serialize;
use serde_json::json;

use crate::{CheckResult, Report, ScanMeta, Scanner, Summary, TargetResult, compat};

/// Выбор схемы не зависит от выбора отступов.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Format {
    /// Плоский массив testssl.sh.
    #[default]
    TestsslFlat,
    /// Метаданные и секции testssl.sh.
    TestsslPretty,
    /// Документ certscan 1.0.
    Json,
    /// Один объект на входной файл.
    NdjsonHost,
    /// События запуска, объекта, находки и завершения.
    NdjsonFinding,
    /// Колонки testssl.sh без подсказок. Пишется только целиком, не потоком.
    Csv,
    /// Таблица certscan. Это не HTML-шаблон testssl.sh.
    Html,
}

impl FromStr for Format {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "testssl-flat" => Ok(Self::TestsslFlat),
            "testssl-pretty" => Ok(Self::TestsslPretty),
            "json" => Ok(Self::Json),
            "ndjson-host" => Ok(Self::NdjsonHost),
            "ndjson" | "ndjson-finding" => Ok(Self::NdjsonFinding),
            "csv" => Ok(Self::Csv),
            "html" => Ok(Self::Html),
            _ => Err(
                "expected testssl-flat, testssl-pretty, json, ndjson-host, ndjson-finding, csv or html",
            ),
        }
    }
}

fn document<W: Write>(out: &mut W, value: &impl Serialize, pretty: bool) -> io::Result<()> {
    if pretty {
        serde_json::to_writer_pretty(&mut *out, value)?;
    } else {
        serde_json::to_writer(&mut *out, value)?;
    }
    out.write_all(b"\n")
}

#[derive(Serialize)]
struct Event<'a, T> {
    #[serde(rename = "type")]
    kind: &'static str,
    scan_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(flatten)]
    body: &'a T,
}

fn host_line<W: Write>(out: &mut W, scan_id: &str, t: &TargetResult) -> io::Result<()> {
    let event = Event::<TargetResult> {
        kind: "host",
        scan_id,
        target: None,
        body: t,
    };
    document(out, &event, false)
}

fn scan_start<W: Write>(
    out: &mut W,
    schema_version: &str,
    id: &str,
    started_at: &str,
    evaluated_at: Option<&str>,
) -> io::Result<()> {
    document(
        out,
        &json!({
            "type": "scan_start", "scan_id": id, "schema_version": schema_version,
            "started_at": started_at, "evaluated_at": evaluated_at,
        }),
        false,
    )
}

fn target_events<W: Write>(out: &mut W, scan_id: &str, t: &TargetResult) -> io::Result<()> {
    document(
        out,
        &json!({
            "type": "host", "scan_id": scan_id, "target": t.target,
            "status": t.status, "duration_ms": t.duration_ms, "errors": t.errors,
        }),
        false,
    )?;
    for check in &t.results {
        let event = Event::<CheckResult> {
            kind: "finding",
            scan_id,
            target: Some(&t.target.input),
            body: check,
        };
        document(out, &event, false)?;
    }
    Ok(())
}

fn scan_end<W: Write>(
    out: &mut W,
    id: &str,
    finished_at: &str,
    summary: &Summary,
) -> io::Result<()> {
    document(
        out,
        &json!({
            "type": "scan_end", "scan_id": id, "finished_at": finished_at,
            "summary": summary,
        }),
        false,
    )
}

impl Report {
    /// Пишет один документ или последовательность независимых строк.
    /// Любая ошибка записи, в том числе при flush, возвращается вызывающему.
    pub fn write<W: Write>(&self, mut out: W, format: Format, pretty: bool) -> io::Result<()> {
        match format {
            Format::TestsslFlat => document(&mut out, &compat::Flat(self), pretty)?,
            Format::TestsslPretty => document(&mut out, &compat::Pretty::new(self)?, pretty)?,
            Format::Json => document(&mut out, self, pretty)?,
            Format::NdjsonHost => {
                for t in &self.targets {
                    host_line(&mut out, &self.scan.id, t)?;
                }
            }
            Format::NdjsonFinding => {
                let scan = &self.scan;
                scan_start(
                    &mut out,
                    &self.schema_version,
                    &scan.id,
                    &scan.started_at,
                    scan.evaluated_at.as_deref(),
                )?;
                for t in &self.targets {
                    target_events(&mut out, &scan.id, t)?;
                }
                scan_end(&mut out, &scan.id, &scan.finished_at, &self.summary)?;
            }
            Format::Csv => crate::render::csv(&mut out, self)?,
            Format::Html => crate::render::html(&mut out, self)?,
        }
        out.flush()
    }
}

/// Значение внутри документа с отступом `depth` уровней, как у `to_writer_pretty`.
/// Переводы строк внутри JSON-строк экранированы, поэтому сдвиг строк безопасен.
fn nested<W: Write>(
    out: &mut W,
    value: &impl Serialize,
    pretty: bool,
    depth: usize,
) -> io::Result<()> {
    if !pretty {
        serde_json::to_writer(&mut *out, value)?;
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    let indent = "  ".repeat(depth);
    let mut lines = bytes.split(|&b| b == b'\n');
    if let Some(first) = lines.next() {
        out.write_all(first)?;
    }
    for line in lines {
        out.write_all(b"\n")?;
        out.write_all(indent.as_bytes())?;
        out.write_all(line)?;
    }
    Ok(())
}

fn key<W: Write>(out: &mut W, first: bool, name: &str, pretty: bool) -> io::Result<()> {
    out.write_all(if first { b"{" } else { b"," })?;
    if pretty {
        out.write_all(b"\n  ")?;
    }
    serde_json::to_writer(&mut *out, name)?;
    out.write_all(if pretty { b": " } else { b":" })
}

/// Заголовок собственного документа: поля `Report` до массива `targets`.
pub struct StreamHeader<'a> {
    /// Версия формата certscan.
    pub schema_version: &'a str,
    /// Пометка иллюстративного документа.
    pub example_note: Option<&'a str>,
    /// Автор отчёта.
    pub scanner: &'a Scanner,
}

/// Метаданные живого запуска, известные до первой цели.
#[derive(Clone, Debug, Default)]
pub struct ScanStart {
    /// Идентификатор запуска.
    pub id: String,
    /// Фактическое начало, RFC 3339.
    pub started_at: String,
    /// На какой момент оценены сроки действия сертификатов.
    pub evaluated_at: Option<String>,
    /// Очищенные аргументы.
    pub args: Vec<String>,
    /// Набор проверок.
    pub preset: Option<String>,
    /// Профиль.
    pub profile: Option<String>,
    /// Отпечаток конфигурации при наличии.
    pub config_hash: Option<String>,
}

/// Итог живого запуска, известный только после последней цели.
#[derive(Clone, Debug)]
pub struct ScanEnd {
    /// Фактическое завершение, RFC 3339.
    pub finished_at: String,
    /// Время по монотонным часам.
    pub duration_ms: u64,
    /// Запуск прерван; попадает в `summary.interrupted`.
    pub interrupted: bool,
}

impl ScanStart {
    /// Полные метаданные: стартовые поля плюс фактическое завершение.
    #[must_use]
    pub fn into_meta(self, end: &ScanEnd) -> ScanMeta {
        ScanMeta {
            id: self.id,
            started_at: self.started_at,
            finished_at: end.finished_at.clone(),
            duration_ms: end.duration_ms,
            evaluated_at: self.evaluated_at,
            args: self.args,
            preset: self.preset,
            profile: self.profile,
            config_hash: self.config_hash,
        }
    }
}

enum Meta {
    Known(ScanMeta),
    Live(ScanStart),
}

impl Meta {
    fn id(&self) -> &str {
        match self {
            Self::Known(m) => &m.id,
            Self::Live(s) => &s.id,
        }
    }
}

fn close<W: Write>(
    out: &mut W,
    format: Format,
    pretty: bool,
    summary: &Summary,
    scan: &ScanMeta,
    scan_in_tail: bool,
) -> io::Result<()> {
    match format {
        Format::Json => {
            if pretty && summary.targets_total > 0 {
                out.write_all(b"\n  ")?;
            }
            out.write_all(b"]")?;
            if scan_in_tail {
                key(out, false, "scan", pretty)?;
                nested(out, scan, pretty, 1)?;
            }
            key(out, false, "summary", pretty)?;
            nested(out, summary, pretty, 1)?;
            out.write_all(if pretty { b"\n}\n" } else { b"}\n" })?;
        }
        Format::NdjsonFinding => scan_end(out, &scan.id, &scan.finished_at, summary)?,
        Format::NdjsonHost
        | Format::TestsslFlat
        | Format::TestsslPretty
        | Format::Csv
        | Format::Html => {}
    }
    out.flush()
}

/// Потоковая запись `json`, `ndjson-host` и `ndjson-finding`: заголовок при создании,
/// объекты по одному в `target`, сводка при завершении. Полный `Report` не накапливается,
/// в памяти остаётся только сводка; seek и временные файлы не нужны, приёмник может быть stdout.
///
/// Два жизненных цикла:
/// - `new` + `finish`: `ScanMeta` известна заранее и пишется в заголовке `json`; байты
///   совпадают с `Report::write`, если сводка посчитана `Summary::from_targets`;
/// - `open` + `finish_with` (живой запуск): при открытии известен только `ScanStart`,
///   фактические `finished_at`, `duration_ms` и `interrupted` передаются в `ScanEnd`.
///   В `json` поле `scan` пишется после `targets` и перед `summary` (D-26): значение
///   документа совпадает с `Report::write`, порядок ключей — нет.
///
/// Без завершения документ `json` остаётся незакрытым, а у `ndjson-finding` нет `scan_end`.
pub struct StreamWriter<W: Write> {
    out: W,
    format: Format,
    pretty: bool,
    meta: Meta,
    summary: Summary,
}

impl<W: Write> StreamWriter<W> {
    /// Пишет заголовок с заранее известной `ScanMeta`. Форматы testssl.sh группируют
    /// весь отчёт и поддерживаются только через `Report::write`: `ErrorKind::Unsupported`.
    pub fn new(
        out: W,
        format: Format,
        pretty: bool,
        header: &StreamHeader<'_>,
        scan: ScanMeta,
    ) -> io::Result<Self> {
        Self::start(out, format, pretty, header, Meta::Known(scan))
    }

    /// Живой запуск: пишет заголовок только из стартовых данных. Завершать `finish_with`.
    /// Форматы testssl.sh — `ErrorKind::Unsupported`.
    pub fn open(
        out: W,
        format: Format,
        pretty: bool,
        header: &StreamHeader<'_>,
        start: ScanStart,
    ) -> io::Result<Self> {
        Self::start(out, format, pretty, header, Meta::Live(start))
    }

    fn start(
        mut out: W,
        format: Format,
        pretty: bool,
        header: &StreamHeader<'_>,
        meta: Meta,
    ) -> io::Result<Self> {
        match format {
            Format::TestsslFlat | Format::TestsslPretty | Format::Csv | Format::Html => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "streaming is supported for json, ndjson-host and ndjson-finding",
                ));
            }
            Format::Json => {
                key(&mut out, true, "schema_version", pretty)?;
                nested(&mut out, &header.schema_version, pretty, 1)?;
                if let Some(note) = header.example_note {
                    key(&mut out, false, "example_note", pretty)?;
                    nested(&mut out, &note, pretty, 1)?;
                }
                key(&mut out, false, "scanner", pretty)?;
                nested(&mut out, header.scanner, pretty, 1)?;
                if let Meta::Known(scan) = &meta {
                    key(&mut out, false, "scan", pretty)?;
                    nested(&mut out, scan, pretty, 1)?;
                }
                key(&mut out, false, "targets", pretty)?;
                out.write_all(b"[")?;
            }
            Format::NdjsonHost => {}
            Format::NdjsonFinding => {
                let (id, started_at, evaluated_at) = match &meta {
                    Meta::Known(m) => (&m.id, &m.started_at, m.evaluated_at.as_deref()),
                    Meta::Live(s) => (&s.id, &s.started_at, s.evaluated_at.as_deref()),
                };
                scan_start(
                    &mut out,
                    header.schema_version,
                    id,
                    started_at,
                    evaluated_at,
                )?;
            }
        }
        out.flush()?;
        Ok(Self {
            out,
            format,
            pretty,
            meta,
            summary: Summary::empty(false),
        })
    }

    /// Пишет готовый объект и сбрасывает буфер, чтобы строка была видна сразу.
    pub fn target(&mut self, t: &TargetResult) -> io::Result<()> {
        match self.format {
            Format::Json => {
                if self.summary.targets_total > 0 {
                    self.out.write_all(b",")?;
                }
                if self.pretty {
                    self.out.write_all(b"\n    ")?;
                }
                nested(&mut self.out, t, self.pretty, 2)?;
            }
            Format::NdjsonHost => host_line(&mut self.out, self.meta.id(), t)?,
            Format::NdjsonFinding => target_events(&mut self.out, self.meta.id(), t)?,
            Format::TestsslFlat | Format::TestsslPretty | Format::Csv | Format::Html => {}
        }
        self.summary.add(t);
        self.out.flush()
    }

    /// Сводка по записанным объектам.
    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Закрывает документ, открытый `new`; при прерывании `interrupted` попадает в сводку.
    /// Возвращает поток и итоговую сводку. Для писателя из `open` — `ErrorKind::InvalidInput`
    /// без записи: используйте `finish_with`.
    pub fn finish(mut self, interrupted: bool) -> io::Result<(W, Summary)> {
        let Meta::Known(scan) = &self.meta else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "live stream must be closed with finish_with",
            ));
        };
        self.summary.interrupted = interrupted;
        close(
            &mut self.out,
            self.format,
            self.pretty,
            &self.summary,
            scan,
            false,
        )?;
        Ok((self.out, self.summary))
    }

    /// Закрывает живой документ, открытый `open`, с фактическим завершением.
    /// Ошибки последней записи и flush возвращаются вызывающему. Возвращает поток,
    /// итоговую `ScanMeta` и сводку. Для писателя из `new` — `ErrorKind::InvalidInput` без записи.
    pub fn finish_with(mut self, end: ScanEnd) -> io::Result<(W, ScanMeta, Summary)> {
        let Meta::Live(start) = self.meta else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stream opened with new must be closed with finish",
            ));
        };
        self.summary.interrupted = end.interrupted;
        let scan = start.into_meta(&end);
        close(
            &mut self.out,
            self.format,
            self.pretty,
            &self.summary,
            &scan,
            true,
        )?;
        Ok((self.out, scan, self.summary))
    }
}
