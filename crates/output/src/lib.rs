//! Типы отчёта certscan 1.0, JSON, NDJSON и два представления testssl.sh.
//! Здесь нет файловой политики, сетевых обращений или оценки сертификатов.

#![forbid(unsafe_code)]

mod compat;
mod model;
mod render;
mod writer;

pub use model::*;
pub use writer::{Format, ScanEnd, ScanStart, StreamHeader, StreamWriter};

use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

/// Преобразование RFC 3339 в секунды Unix с учётом часового пояса.
pub fn parse_time(value: &str) -> Result<i64, &'static str> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map(|date| date.unix_timestamp())
        .map_err(|_| "expected an RFC 3339 timestamp, e.g. 2026-12-22T12:00:00Z")
}

/// Текущее время UTC, без использования локальной зоны.
#[must_use]
pub fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

/// Время для собственного формата, с точностью до секунды.
pub fn timestamp(seconds: i64) -> Result<String, &'static str> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| "timestamp outside the supported range")?
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| "timestamp is not representable in RFC 3339")
}

/// Даты действия сертификата в testssl.sh: UTC, без секунд и суффикса Z.
pub fn certificate_date(seconds: i64) -> Result<String, &'static str> {
    let d = OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| "invalid certificate time")?;
    Ok(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        d.year(),
        u8::from(d.month()),
        d.day(),
        d.hour(),
        d.minute()
    ))
}
