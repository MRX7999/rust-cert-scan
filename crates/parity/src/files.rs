//! Файлы отчёта в раскладке testssl.sh 3.2.5: плоский JSON, красивый JSON,
//! CSV, HTML и шапка журнала.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::opts::{Check, Dest, ERR_FCREATE, Files, Options, VULNERABILITIES};
use crate::report::{Finding, Section, Sev};

/// Ошибка записи файла: текст и код выхода.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileError {
    /// Текст для stderr.
    pub text: String,
    /// Код выхода.
    pub code: u8,
}

/// Шапка документа, общая для всех целей одного запуска.
#[derive(Clone, Debug)]
pub struct Meta {
    /// Поле `Invocation`.
    pub invocation: String,
    /// Поле `at`.
    pub at: String,
    /// Поле `version`.
    pub version: String,
    /// Поле `openssl`.
    pub openssl: String,
    /// Unix-время старта, строка.
    pub start_time: String,
    /// Длительность в секундах. `0` — «Scan interrupted».
    pub scan_secs: u64,
    /// `--hints`.
    pub hints: bool,
    /// `--severity`.
    pub severity: Sev,
    /// Разделы, которые открывает «красивый» JSON, включая пустые.
    pub sections: Vec<Section>,
}

/// Одна цель в файле отчёта.
#[derive(Clone, Debug)]
pub struct HostOut {
    /// Имя из командной строки.
    pub node: String,
    /// Адрес, на который открывалось соединение.
    pub ip: String,
    /// Порт.
    pub port: u16,
    /// Обратная запись или пояснение, почему её нет.
    pub rdns: String,
    /// Находки этой цели, без предупреждений командной строки.
    pub findings: Vec<Finding>,
}

/// Предупреждения командной строки и цели.
#[derive(Clone, Debug, Default)]
pub struct Bundle {
    /// `clientProblem`, один раз на запуск.
    pub problems: Vec<Finding>,
    /// Цели по порядку.
    pub hosts: Vec<HostOut>,
}

/// Разделы «красивого» JSON для этого набора проверок.
#[must_use]
pub fn sections_for(opts: &Options) -> Vec<Section> {
    if opts.single_cipher.is_some() {
        return vec![Section::SingleCipher];
    }
    let mut out = vec![Section::Pretest];
    let on = |check| opts.runs(check);
    if on(Check::Protocols) {
        out.push(Section::Protocols);
    }
    if on(Check::Grease) {
        out.push(Section::Grease);
    }
    if on(Check::CipherLists) {
        out.push(Section::Ciphers);
    }
    if on(Check::ServerPreference) {
        out.push(Section::ServerPreferences);
    }
    if on(Check::Fs) {
        out.push(Section::Fs);
    }
    if on(Check::ServerDefaults) {
        out.push(Section::ServerDefaults);
    }
    if on(Check::Header) {
        out.push(Section::HeaderResponse);
    }
    if on(Check::Vulnerabilities) || VULNERABILITIES.into_iter().any(on) {
        out.push(Section::Vulnerabilities);
    }
    if on(Check::AllCiphers) || on(Check::CipherPerProto) {
        out.push(Section::CipherTests);
    }
    if on(Check::ClientSimulation) {
        out.push(Section::BrowserSimulations);
    }
    if on(Check::Rating) {
        out.push(Section::Rating);
    }
    out
}

/// Плоский массив testssl.sh.
#[must_use]
pub fn flat_json(meta: &Meta, bundle: &Bundle) -> String {
    let mut out = String::from("[\n");
    let mut first = true;
    for problem in &bundle.problems {
        flat_item(&mut out, &mut first, meta, problem, "/", "443");
    }
    for host in &bundle.hosts {
        let ip = format!("{}/{}", host.node, host.ip);
        let port = host.port.to_string();
        for finding in host.findings.iter().filter(|finding| shown(finding, meta)) {
            flat_item(&mut out, &mut first, meta, finding, &ip, &port);
        }
    }
    if let Some((severity, finding)) = scan_time(meta) {
        let last = Finding {
            id: "scanTime".to_owned(),
            severity,
            finding,
            cve: String::new(),
            cwe: String::new(),
            hint: String::new(),
            section: Section::ClientProblem,
        };
        let (ip, port) = bundle
            .hosts
            .last()
            .map_or((String::from("/"), String::from("443")), |host| {
                (format!("{}/{}", host.node, host.ip), host.port.to_string())
            });
        flat_item(&mut out, &mut first, meta, &last, &ip, &port);
    }
    out.push_str("]\n");
    out
}

/// «Красивый» JSON testssl.sh.
#[must_use]
pub fn pretty_json(meta: &Meta, bundle: &Bundle) -> String {
    let mut out = String::from("{\n");
    for (index, problem) in bundle.problems.iter().enumerate() {
        let _ = writeln!(out, "          \"clientProblem{}\" : [", index + 1);
        pretty_item(&mut out, true, meta, problem);
        out.push_str("\n          ],\n");
    }
    let _ = writeln!(
        out,
        "          \"Invocation\"  : \"{}\",",
        escape(&meta.invocation)
    );
    let _ = writeln!(out, "          \"at\"          : \"{}\",", escape(&meta.at));
    let _ = writeln!(
        out,
        "          \"version\"     : \"{}\",",
        escape(&meta.version)
    );
    let _ = writeln!(
        out,
        "          \"openssl\"     : \"{}\",",
        escape(&meta.openssl)
    );
    let _ = writeln!(
        out,
        "          \"startTime\"   : \"{}\",",
        escape(&meta.start_time)
    );
    out.push_str("          \"scanResult\"  : [\n");
    for (index, host) in bundle.hosts.iter().enumerate() {
        if index > 0 {
            out.push_str("          ,\n");
        }
        let _ = writeln!(out, "          {{");
        let _ = writeln!(
            out,
            "                    \"targetHost\"      : \"{}\",",
            escape(&host.node)
        );
        let _ = writeln!(
            out,
            "                    \"ip\"              : \"{}\",",
            escape(&host.ip)
        );
        let _ = writeln!(
            out,
            "                    \"port\"            : \"{}\",",
            host.port
        );
        let _ = writeln!(
            out,
            "                    \"rDNS\"            : \"{}\",",
            escape(&host.rdns)
        );
        let service = host
            .findings
            .iter()
            .find(|finding| finding.id == "service")
            .map_or("", |finding| finding.finding.as_str());
        let _ = writeln!(
            out,
            "                    \"service\"         : \"{}\",",
            escape(service)
        );
        let mut opened = false;
        for section in &meta.sections {
            if opened {
                out.push_str(",\n");
            }
            opened = true;
            out.push_str(section.pretty_header());
            out.push('\n');
            let mut first = true;
            for finding in host.findings.iter().filter(|finding| {
                finding.section == *section && finding.id != "service" && shown(finding, meta)
            }) {
                pretty_item(&mut out, first, meta, finding);
                first = false;
            }
            if first {
                out.push_str("                    ]");
            } else {
                out.push_str("\n                    ]");
            }
        }
        out.push_str("\n          }");
        if index + 1 != bundle.hosts.len() {
            out.push('\n');
        }
    }
    out.push_str("\n          ],\n");
    match scan_time(meta) {
        Some((Sev::Warn, text)) => {
            let _ = writeln!(out, "                    \"scanTime\"  : \"{text}\"");
        }
        Some((_, text)) => {
            let _ = writeln!(out, "                    \"scanTime\"  : {text}");
        }
        None => out.push_str("                    \"scanTime\"  : 0\n"),
    }
    out.push_str("}\n");
    out
}

/// CSV testssl.sh, с заголовком.
#[must_use]
pub fn csv(meta: &Meta, bundle: &Bundle) -> String {
    let mut out = String::new();
    csv_row(
        &mut out, meta.hints, "id", "fqdn/ip", "port", "severity", "finding", "cve", "cwe", "hint",
    );
    for problem in &bundle.problems {
        csv_finding(&mut out, meta, problem, "/", "443");
    }
    for host in &bundle.hosts {
        let ip = format!("{}/{}", host.node, host.ip);
        let port = host.port.to_string();
        for finding in host.findings.iter().filter(|finding| shown(finding, meta)) {
            csv_finding(&mut out, meta, finding, &ip, &port);
        }
    }
    out
}

/// Документ HTML: шапка testssl.sh, тело как `<pre>`, подвал.
#[must_use]
pub fn html_document(body: &str) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n");
    out.push_str("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n");
    out.push_str("<!-- This file was created with certscan, testssl.sh 3.2.5 layout. https://testssl.sh -->\n");
    out.push_str("<html xmlns=\"http://www.w3.org/1999/xhtml\">\n");
    out.push_str("<head>\n");
    out.push_str(
        "<meta http-equiv=\"Content-Type\" content=\"application/xhtml+xml; charset=UTF-8\" />\n",
    );
    out.push_str("<title>testssl.sh</title>\n");
    out.push_str("</head>\n");
    out.push_str("<body>\n");
    out.push_str("<pre>\n");
    out.push_str(body);
    if !body.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("</pre>\n");
    out.push_str("</body>\n");
    out.push_str("</html>\n");
    out
}

/// Четыре строки шапки журнала и пустая строка.
#[must_use]
pub fn log_header(meta: &Meta) -> String {
    format!(
        "## Scan started as: \"certscan {}\"\n## at {}\n## version testssl layout: {}\n## version openssl: \"{}\"\n\n",
        meta.invocation, meta.at, meta.version, meta.openssl
    )
}

/// Имя файла по умолчанию: `<prefix><node>_p<port>-<YYYYMMDD-HHMM>.<ext>`.
#[must_use]
pub fn auto_name(prefix: &str, node: &str, port: u16, stamp: &str, extension: &str) -> String {
    let node = node.replace(['/', '\\', ':'], "_");
    format!("{prefix}{node}_p{port}-{stamp}.{extension}")
}

/// Куда писать один файл. `None` — этот формат не запрошен.
///
/// # Errors
///
/// Непустой файл без `--overwrite` или каталог не читается.
pub fn destination(
    dest: &Option<Dest>,
    auto: &str,
    files: &Files,
) -> Result<Option<PathBuf>, FileError> {
    let Some(dest) = dest else {
        return Ok(None);
    };
    let path = match dest {
        Dest::Auto => PathBuf::from(auto),
        Dest::Path(path) if path.is_dir() => path.join(auto),
        Dest::Path(path) => path.clone(),
    };
    if path.is_dir() {
        return Err(FileError {
            text: format!("\"{}\" is a directory", path.display()),
            code: ERR_FCREATE,
        });
    }
    if !files.overwrite && !files.append && file_nonempty(&path) {
        return Err(FileError {
            text: format!(
                "non-empty \"{}\" exists. Either use \"--append\" or (re)move it",
                path.display()
            ),
            code: ERR_FCREATE,
        });
    }
    Ok(Some(path))
}

/// Пишет текст. При `--append` и уже непустом файле шапка не добавляется.
///
/// # Errors
///
/// Файл не создан или не записан.
pub fn write_text(path: &Path, text: &str, append: bool, header: &str) -> Result<(), FileError> {
    let exists = file_nonempty(path);
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(!append || !exists)
        .append(append && exists)
        .open(path)
        .map_err(|error| FileError {
            text: format!("cannot write \"{}\": {error}", path.display()),
            code: ERR_FCREATE,
        })?;
    if !(append && exists) {
        file.write_all(header.as_bytes()).map_err(io_err(path))?;
    }
    file.write_all(text.as_bytes()).map_err(io_err(path))?;
    Ok(())
}

fn io_err(path: &Path) -> impl Fn(std::io::Error) -> FileError + '_ {
    move |error| FileError {
        text: format!("cannot write \"{}\": {error}", path.display()),
        code: ERR_FCREATE,
    }
}

fn file_nonempty(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.len() > 0)
}

fn shown(finding: &Finding, meta: &Meta) -> bool {
    finding.id == "service" || finding.severity.shown(meta.severity)
}

fn scan_time(meta: &Meta) -> Option<(Sev, String)> {
    if meta.scan_secs == 0 {
        Some((Sev::Warn, "Scan interrupted".to_owned()))
    } else if meta.severity.shown(Sev::Low) || matches!(meta.severity, Sev::Debug | Sev::Info) {
        // `--severity LOW` и выше время не пишут. Info и Debug — пишут.
        if matches!(
            meta.severity,
            Sev::Low | Sev::Medium | Sev::High | Sev::Critical
        ) {
            None
        } else {
            Some((Sev::Info, meta.scan_secs.to_string()))
        }
    } else {
        None
    }
}

fn flat_item(
    out: &mut String,
    first: &mut bool,
    meta: &Meta,
    finding: &Finding,
    ip: &str,
    port: &str,
) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push_str("         {\n");
    json_field(out, "              ", "id", &finding.id, true);
    json_field(out, "              ", "ip", ip, true);
    json_field(out, "              ", "port", port, true);
    json_field(
        out,
        "              ",
        "severity",
        finding.severity.as_str(),
        true,
    );
    if !finding.cve.is_empty() {
        json_field(out, "              ", "cve", &finding.cve, true);
    }
    if !finding.cwe.is_empty() {
        json_field(out, "              ", "cwe", &finding.cwe, true);
    }
    if meta.hints {
        json_field(out, "              ", "hint", &finding.hint, true);
    }
    json_field(out, "              ", "finding", &finding.finding, false);
    out.push_str("\n          }");
}

fn pretty_item(out: &mut String, first: bool, meta: &Meta, finding: &Finding) {
    if first {
        out.push_str("                            {\n");
    } else {
        out.push_str(",{\n");
    }
    json_field(
        out,
        "                                ",
        "id",
        &finding.id,
        true,
    );
    json_field(
        out,
        "                                ",
        "severity",
        finding.severity.as_str(),
        true,
    );
    if !finding.cve.is_empty() {
        json_field(
            out,
            "                                ",
            "cve",
            &finding.cve,
            true,
        );
    }
    if !finding.cwe.is_empty() {
        json_field(
            out,
            "                                ",
            "cwe",
            &finding.cwe,
            true,
        );
    }
    if meta.hints {
        json_field(
            out,
            "                                ",
            "hint",
            &finding.hint,
            true,
        );
    }
    json_field(
        out,
        "                                ",
        "finding",
        &finding.finding,
        false,
    );
    out.push_str("\n                           }");
}

fn json_field(out: &mut String, indent: &str, key: &str, value: &str, more: bool) {
    let quoted = format!("\"{key}\"");
    let pad = 15usize.saturating_sub(quoted.len());
    let _ = write!(
        out,
        "{indent}{quoted}{:>pad$}: \"{}\"",
        "",
        escape(value),
        pad = pad
    );
    if more {
        out.push_str(",\n");
    }
}

fn csv_finding(out: &mut String, meta: &Meta, finding: &Finding, ip: &str, port: &str) {
    csv_row(
        out,
        meta.hints,
        &finding.id,
        ip,
        port,
        finding.severity.as_str(),
        &finding.finding,
        &finding.cve,
        &finding.cwe,
        &finding.hint,
    );
}

#[allow(clippy::too_many_arguments)]
fn csv_row(
    out: &mut String,
    hints: bool,
    id: &str,
    ip: &str,
    port: &str,
    severity: &str,
    finding: &str,
    cve: &str,
    cwe: &str,
    hint: &str,
) {
    let _ = write!(
        out,
        "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"",
        csv_escape(id),
        csv_escape(ip),
        csv_escape(port),
        csv_escape(severity),
        csv_escape(finding),
        csv_escape(cve),
        csv_escape(cwe)
    );
    if hints {
        let _ = write!(out, ",\"{}\"", csv_escape(hint));
    }
    out.push('\n');
}

/// Строка JSON. В PEM переводы строк записаны как `\n` ещё в находке, testssl.sh
/// отдаёт их в JSON без второго экранирования.
fn escape(text: &str) -> String {
    if text.starts_with("-----BEGIN ") {
        return text.replace('"', "\\\"");
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn csv_escape(text: &str) -> String {
    text.replace('"', "\"\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, severity: Sev, text: &str, section: Section) -> Finding {
        Finding {
            id: id.to_owned(),
            severity,
            finding: text.to_owned(),
            cve: String::new(),
            cwe: String::new(),
            hint: String::new(),
            section,
        }
    }

    fn sample() -> (Meta, Bundle) {
        let meta = Meta {
            invocation: "example.com".to_owned(),
            at: "host:builtin".to_owned(),
            version: "3.2.5 layout".to_owned(),
            openssl: "none".to_owned(),
            start_time: "1700000000".to_owned(),
            scan_secs: 3,
            hints: false,
            severity: Sev::Debug,
            sections: vec![Section::Protocols, Section::Rating],
        };
        let bundle = Bundle {
            problems: vec![finding(
                "cmdline_ip-target",
                Sev::Warn,
                "Target is not a server name",
                Section::ClientProblem,
            )],
            hosts: vec![HostOut {
                node: "127.0.0.1".to_owned(),
                ip: "127.0.0.1".to_owned(),
                port: 443,
                rdns: "-".to_owned(),
                findings: vec![
                    finding("service", Sev::Info, "HTTP", Section::Pretest),
                    finding("TLS1_2", Sev::Ok, "offered", Section::Protocols),
                    finding("overall_grade", Sev::Ok, "A", Section::Rating),
                ],
            }],
        };
        (meta, bundle)
    }

    #[test]
    fn flat_json_matches_the_testssl_shape() {
        let (meta, bundle) = sample();
        let text = flat_json(&meta, &bundle);
        assert!(text.starts_with("[\n         {\n"));
        assert!(text.contains("\"id\"           : \"TLS1_2\""));
        assert!(text.contains("\"ip\"           : \"127.0.0.1/127.0.0.1\""));
        assert!(text.contains("\"port\"         : \"443\""));
        assert!(text.contains("\"id\"           : \"scanTime\""));
        assert!(text.contains("\"finding\"      : \"3\""));
        assert!(text.ends_with("]\n"));
        assert!(!text.contains("\"cve\""));
    }

    #[test]
    fn pem_line_breaks_are_not_escaped_twice() {
        let pem = "-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----";
        assert_eq!(escape(pem), pem);
        assert_eq!(escape("a\\nb"), "a\\\\nb");
        let (meta, mut bundle) = sample();
        let cert = finding("cert", Sev::Info, pem, Section::ServerDefaults);
        bundle.problems.push(cert);
        assert!(flat_json(&meta, &bundle).contains(pem));
    }

    #[test]
    fn zero_seconds_is_an_interrupted_scan() {
        let (mut meta, bundle) = sample();
        meta.scan_secs = 0;
        let text = flat_json(&meta, &bundle);
        assert!(text.contains("\"severity\"     : \"WARN\""));
        assert!(text.contains("\"finding\"      : \"Scan interrupted\""));
        let pretty = pretty_json(&meta, &bundle);
        assert!(pretty.contains("\"scanTime\"  : \"Scan interrupted\""));
    }

    #[test]
    fn pretty_json_keeps_empty_sections_and_the_banner() {
        let (meta, bundle) = sample();
        let text = pretty_json(&meta, &bundle);
        assert!(text.contains("\"clientProblem1\""));
        assert!(text.contains("\"Invocation\"  : \"example.com\""));
        assert!(text.contains("\"protocols\"         : ["));
        assert!(text.contains("\"rating\"            : ["));
        assert!(text.contains("\"service\"         : \"HTTP\""));
        assert!(text.contains("\"scanTime\"  : 3"));
        assert!(text.trim_end().ends_with('}'));
    }

    #[test]
    fn csv_header_and_rows_follow_testssl() {
        let (meta, bundle) = sample();
        let text = csv(&meta, &bundle);
        assert!(
            text.starts_with(
                "\"id\",\"fqdn/ip\",\"port\",\"severity\",\"finding\",\"cve\",\"cwe\"\n"
            )
        );
        assert!(
            text.contains(
                "\"TLS1_2\",\"127.0.0.1/127.0.0.1\",\"443\",\"OK\",\"offered\",\"\",\"\"\n"
            )
        );
    }

    #[test]
    fn high_severity_drops_info_but_keeps_warnings() {
        let (mut meta, bundle) = sample();
        meta.severity = Sev::High;
        let text = flat_json(&meta, &bundle);
        assert!(text.contains("cmdline_ip-target"));
        assert!(!text.contains("TLS1_2"));
        assert!(!text.contains("scanTime"));
    }

    #[test]
    fn html_wraps_the_preformatted_body() {
        let text = html_document("line\n");
        assert!(text.contains("<pre>\nline\n</pre>"));
        assert!(text.contains("https://testssl.sh"));
    }
}
