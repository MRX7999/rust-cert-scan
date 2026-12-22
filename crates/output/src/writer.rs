//! Пишем сразу в Write: без промежуточной копии всего сериализованного документа.

use std::io::{self, Write};
use std::str::FromStr;

use serde::Serialize;
use serde_json::json;

use crate::{CheckResult, Report, TargetResult, compat};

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
            _ => Err("expected testssl-flat, testssl-pretty, json, ndjson-host or ndjson-finding"),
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
                    let event = Event::<TargetResult> {
                        kind: "host",
                        scan_id: &self.scan.id,
                        target: None,
                        body: t,
                    };
                    document(&mut out, &event, false)?;
                }
            }
            Format::NdjsonFinding => self.events(&mut out)?,
        }
        out.flush()
    }

    fn events<W: Write>(&self, out: &mut W) -> io::Result<()> {
        let scan_id = &self.scan.id;
        document(
            out,
            &json!({
                "type": "scan_start", "scan_id": scan_id, "schema_version": self.schema_version,
                "started_at": self.scan.started_at, "evaluated_at": self.scan.evaluated_at,
            }),
            false,
        )?;
        for t in &self.targets {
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
        }
        document(
            out,
            &json!({
                "type": "scan_end", "scan_id": scan_id, "finished_at": self.scan.finished_at,
                "summary": self.summary,
            }),
            false,
        )
    }
}
