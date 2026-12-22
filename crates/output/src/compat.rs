//! Контракт обычного отчёта testssl.sh 3.2.5 (4f17be93).
//! Не выдаём себя за testssl.sh и не заполняем неисполненные секции.

use std::borrow::Cow;

use serde::{Serialize, Serializer, ser::SerializeSeq};

use crate::{CheckResult, Report, Severity, Target, TargetResult, parse_time};

#[derive(Serialize)]
struct Row<'a> {
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<&'a str>,
    severity: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'a str>,
    finding: Cow<'a, str>,
}

impl<'a> Row<'a> {
    fn meta(id: &'a str, severity: &'static str, finding: impl Into<Cow<'a, str>>) -> Self {
        Self {
            id,
            ip: None,
            port: None,
            severity,
            finding: finding.into(),
            cve: None,
            cwe: None,
            hint: None,
        }
    }

    fn check(r: &'a CheckResult) -> Self {
        fn list(values: &[String]) -> Option<String> {
            let joined = values.join(" ");
            (!joined.trim().is_empty()).then_some(joined)
        }
        Self {
            id: r.testssl_id.as_deref().unwrap_or(&r.id),
            ip: None,
            port: None,
            severity: r.assessed().map_or("WARN", Severity::as_str),
            cve: list(&r.cve),
            cwe: list(&r.cwe),
            hint: r.hint.as_deref().filter(|s| !s.is_empty()),
            finding: Cow::Borrowed(&r.finding.0),
        }
    }
}

const INTERRUPTED: &str = "Scan interrupted";

// Нулевое значение имеет особый смысл в fileout_json_footer.
// В родном JSON длительность остаётся в миллисекундах.
fn seconds(report: &Report) -> u64 {
    report.scan.duration_ms.div_ceil(1000).max(1)
}

pub(crate) struct Flat<'a>(pub &'a Report);

impl Serialize for Flat<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut rows = serializer.serialize_seq(None)?;
        let mut targets = self.0.targets.iter().peekable();
        while let Some(t) = targets.next() {
            let ip = format!("{}/{}", t.target.host, t.target.ip);
            let port = t.target.port.to_string();
            let mut write = |row: Row<'_>| {
                rows.serialize_element(&Row {
                    ip: Some(&ip),
                    port: Some(&port),
                    ..row
                })
            };
            write(Row::meta("service", "INFO", t.target.service.as_str()))?;
            for check in &t.results {
                write(Row::check(check))?;
            }
            if targets.peek().is_none() {
                let footer = if self.0.summary.interrupted {
                    Row::meta("scanTime", "WARN", INTERRUPTED)
                } else {
                    Row::meta("scanTime", "INFO", seconds(self.0).to_string())
                };
                write(footer)?;
            }
        }
        rows.end()
    }
}

// Секция singleCipher у оригинала относится к другому, взаимоисключающему режиму.
const SECTIONS: [&str; 12] = [
    "pretest",
    "protocols",
    "grease",
    "ciphers",
    "serverPreferences",
    "fs",
    "serverDefaults",
    "headerResponse",
    "vulnerabilities",
    "cipherTests",
    "browserSimulations",
    "rating",
];

fn section(group: &str) -> &'static str {
    match group {
        "cert" | "server_defaults" => "serverDefaults",
        "headers" => "headerResponse",
        "vulns" => "vulnerabilities",
        "preferences" => "serverPreferences",
        "clients" => "browserSimulations",
        _ => SECTIONS
            .into_iter()
            .find(|&s| s == group)
            .unwrap_or("pretest"),
    }
}

struct Sections<'a>([Vec<Row<'a>>; SECTIONS.len()]);

impl Serialize for Sections<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(SECTIONS.into_iter().zip(&self.0))
    }
}

#[derive(Serialize)]
struct GroupedTarget<'a> {
    #[serde(rename = "targetHost")]
    host: &'a str,
    ip: &'a str,
    port: String,
    #[serde(rename = "rDNS")]
    rdns: &'a str,
    service: &'a str,
    #[serde(flatten)]
    sections: Sections<'a>,
}

impl<'a> From<&'a TargetResult> for GroupedTarget<'a> {
    fn from(t: &'a TargetResult) -> Self {
        let Target {
            host,
            ip,
            port,
            rdns,
            service,
            ..
        } = &t.target;
        let mut sections = Sections(std::array::from_fn(|_| Vec::new()));
        for check in &t.results {
            let name = section(&check.group);
            if let Some((_, rows)) = SECTIONS
                .into_iter()
                .zip(&mut sections.0)
                .find(|(s, _)| *s == name)
            {
                rows.push(Row::check(check));
            }
        }
        Self {
            host,
            ip,
            port: port.to_string(),
            rdns: rdns.as_deref().unwrap_or(""),
            service,
            sections,
        }
    }
}

struct GroupedTargets<'a>(&'a [TargetResult]);

impl Serialize for GroupedTargets<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(GroupedTarget::from))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Pretty<'a> {
    #[serde(rename = "Invocation")]
    invocation: &'static str,
    at: &'static str,
    version: String,
    openssl: &'static str,
    start_time: String,
    scan_result: GroupedTargets<'a>,
    scan_time: serde_json::Value,
}

impl<'a> Pretty<'a> {
    pub(crate) fn new(report: &'a Report) -> std::io::Result<Self> {
        let start_time = parse_time(&report.scan.started_at)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        Ok(Self {
            invocation: "certscan (offline)",
            at: "local:offline",
            version: format!("{} {}", report.scanner.name, report.scanner.version),
            openssl: "not used",
            start_time: start_time.to_string(),
            scan_result: GroupedTargets(&report.targets),
            scan_time: if report.summary.interrupted {
                INTERRUPTED.into()
            } else {
                seconds(report).into()
            },
        })
    }
}
