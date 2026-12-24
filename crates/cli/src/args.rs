//! Разбор аргументов: локальные файлы или живые цели.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use checks::Preset;
use clap::{ArgGroup, Parser};
use output::{Format, Severity};

/// Аргументы одного отчёта. Метки цели сами по себе не являются источником.
#[derive(Debug, Clone, Eq, PartialEq, Parser)]
#[command(
    name = "certscan", version,
    about = "Certificate report (--active, --cert). A host without --active is the testssl.sh analyzer.",
    override_usage = "certscan TARGET [TARGET ...] [OPTIONS]\n       certscan --cert FILE [--cert FILE ...] [OPTIONS]\n       certscan --from-json FILE [OPTIONS]\n       certscan --list-checks",
    group = ArgGroup::new("layout").args(["format", "jsonfile", "jsonfile_pretty", "json", "json_pretty", "csv", "html"]),
    after_help = "Examples:\n  certscan --active example.com\n  certscan --active example.com:8443 --json-pretty\n  certscan --active https://example.com --timeout 20 --no-pem\n  certscan --cert leaf.pem --check-name api.example.test\n  certscan --cert - --jsonfile-pretty report.json\n  certscan --from-json saved.json --format testssl-flat\n\nWithout --active, certscan HOST runs the testssl.sh analyzer. --cert, --from-json and --list-checks do not need --active. The aliases -oj FILE and -oJ FILE select flat and grouped JSON. Existing files are never overwritten."
)]
pub struct Options {
    #[arg(
        value_name = "TARGET",
        conflicts_with_all = ["cert", "from_json"],
        help = "Live endpoint: domain, IP, host:port or https://URL; port 443 unless stated"
    )]
    pub(super) targets: Vec<String>,
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["from_json", "targets"],
        help = "PEM chain (leaf first) or one DER certificate. Repeat for separate inputs; - reads stdin"
    )]
    pub(super) cert: Vec<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["cert", "targets", "host", "ip", "port", "check_name", "at", "only", "no_pem"],
        help = "Reformat a saved certscan 1.0 document; - reads stdin"
    )]
    pub(super) from_json: Option<PathBuf>,
    #[arg(
        long,
        exclusive = true,
        help = "Print the certificate field catalog as JSON"
    )]
    list_checks: bool,
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 10,
        value_parser = clap::value_parser!(u64).range(1..=300),
        requires = "targets",
        help = "Connect and TLS handshake timeout per live target (1-300)"
    )]
    pub(super) timeout: u64,
    #[arg(
        long,
        value_name = "PROTO",
        requires = "targets",
        value_parser = net::Starttls::parse,
        help = "Speak this protocol before TLS: smtp, lmtp, pop3, imap, ftp, xmpp, xmpp-server, telnet, ldap, irc, nntp, sieve, postgres or mysql"
    )]
    pub(super) starttls: Option<net::Starttls>,
    #[arg(
        long,
        value_name = "PRESET",
        default_value = "default",
        value_parser = parse_preset,
        help = "fast, default or full; each-cipher and client simulation run only with full"
    )]
    pub(super) preset: Preset,
    #[arg(
        long,
        value_name = "NAME",
        help = "Check the leaf SAN against a DNS name or IP, not the chain of trust; live targets default to their own host"
    )]
    pub(super) check_name: Option<String>,
    #[arg(long, value_name = "RFC3339", value_parser = output::parse_time,
        help = "Evaluate validity at this instant instead of now")]
    pub(super) at: Option<i64>,
    #[arg(long, help = "Report label only (default: checked name or file name)")]
    pub(super) host: Option<String>,
    #[arg(long, help = "Report IP label only (default: empty)")]
    pub(super) ip: Option<IpAddr>,
    #[arg(long, help = "Report port label only (default: 0)")]
    pub(super) port: Option<u16>,
    #[arg(
        long,
        value_name = "ID,...",
        value_delimiter = ',',
        help = "Select certificate fields by native or testssl.sh ID"
    )]
    pub(super) only: Vec<String>,
    #[arg(long, help = "Omit the public PEM bodies")]
    pub(super) no_pem: bool,
    #[arg(
        long,
        value_name = "LEVEL",
        help = "Exit 1 for any emitted assessment at or above OK, INFO, LOW, MEDIUM, HIGH or CRITICAL"
    )]
    pub(super) fail_on: Option<Severity>,
    #[arg(
        long,
        value_name = "FORMAT",
        help = "testssl-flat (default), testssl-pretty, json, ndjson-host, ndjson-finding, csv or html"
    )]
    format: Option<Format>,
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["jsonfile", "jsonfile_pretty"],
        help = "Create a new file (default: stdout; - also means stdout)"
    )]
    output: Option<PathBuf>,
    #[arg(long, help = "Select the testssl.sh flat array")]
    json: bool,
    #[arg(long, help = "Select the testssl.sh grouped document")]
    json_pretty: bool,
    #[arg(
        long,
        value_name = "FILE",
        help = "Write a flat testssl.sh array (-oj FILE)"
    )]
    jsonfile: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Write grouped testssl.sh JSON (-oJ FILE)"
    )]
    jsonfile_pretty: Option<PathBuf>,
    #[arg(long, help = "Write CSV with the testssl.sh columns and no hints")]
    csv: bool,
    #[arg(
        long,
        help = "Write an HTML table; this is not the testssl.sh HTML template"
    )]
    html: bool,
    #[arg(
        long,
        conflicts_with = "compact",
        help = "Indent JSON without changing its schema; NDJSON stays compact"
    )]
    pretty: bool,
    #[arg(long, help = "Disable indentation even in grouped JSON")]
    compact: bool,
}

fn parse_preset(value: &str) -> Result<Preset, &'static str> {
    match value {
        "fast" => Ok(Preset::Fast),
        "default" => Ok(Preset::Default),
        "full" => Ok(Preset::Full),
        _ => Err("expected fast, default or full"),
    }
}

impl Options {
    pub(super) fn destination(&self) -> (Format, bool, Option<&Path>) {
        let format = if self.csv {
            Format::Csv
        } else if self.html {
            Format::Html
        } else if self.jsonfile_pretty.is_some() || self.json_pretty {
            Format::TestsslPretty
        } else {
            self.format.unwrap_or_default()
        };
        let pretty = self.pretty || (format == Format::TestsslPretty && !self.compact);
        let dest = self
            .output
            .as_deref()
            .or(self.jsonfile.as_deref())
            .or(self.jsonfile_pretty.as_deref());
        (format, pretty, dest)
    }

    fn validate(&self) -> Result<(), UsageError> {
        if self.cert.is_empty() && self.from_json.is_none() && self.targets.is_empty() {
            return Err(UsageError(
                "supply a TARGET, --cert FILE or --from-json FILE; see --help".into(),
            ));
        }
        if self.cert.len() > 256 || self.cert.iter().filter(|p| *p == Path::new("-")).count() > 1 {
            return Err(UsageError(
                "use at most 256 --cert inputs and read stdin only once".into(),
            ));
        }
        // Метки файлов не действуют на живые цели и документы: там они
        // выводятся из самого источника. Проверяем вручную: clap не
        // вычисляет requires, если требуемый аргумент конфликтует с
        // присутствующим (cert конфликтует с позиционными целями).
        if (self.host.is_some() || self.ip.is_some() || self.port.is_some()) && self.cert.is_empty()
        {
            return Err(UsageError(
                "--host, --ip and --port labels apply to --cert FILE inputs".into(),
            ));
        }
        if !self.targets.is_empty() {
            crate::live::parse_all(&self.targets).map_err(UsageError)?;
        }
        if self
            .host
            .as_deref()
            .is_some_and(|s| s.is_empty() || s.contains('/') || s.chars().any(char::is_control))
        {
            return Err(UsageError("invalid --host label".into()));
        }
        if self
            .check_name
            .as_deref()
            .is_some_and(|name| !x509_check::valid_name(name))
        {
            return Err(UsageError(
                "--check-name requires a DNS name or IP address".into(),
            ));
        }
        crate::certificate::validate_filter(self).map_err(UsageError)
    }
}

/// Действие после разбора командной строки.
#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    /// Номер версии.
    Version,
    /// Справка.
    Help,
    /// Каталог полей.
    List,
    /// Построение или преобразование отчёта.
    Report(Box<Options>),
}

/// Ошибка аргументов, код 2.
#[derive(Debug)]
pub struct UsageError(String);

impl UsageError {
    /// Сообщение не попадает в stdout.
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Аргументы после имени программы. Сохраняет поведение версии 0.1 без аргументов.
pub fn classify<I, T>(args: I) -> Result<Command, UsageError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let Some(first) = args.first() else {
        return Ok(Command::Version);
    };
    let special = match first.to_str() {
        Some("-h" | "--help" | "help") => Some(Command::Help),
        Some("-V" | "--version" | "version") => Some(Command::Version),
        _ => None,
    };
    if let Some(command) = special {
        if args.len() > 1 {
            return Err(UsageError("too many arguments".into()));
        }
        return Ok(command);
    }
    for arg in &mut args {
        if arg == "-oj" {
            *arg = "--jsonfile".into();
        } else if arg == "-oJ" {
            *arg = "--jsonfile-pretty".into();
        }
    }
    let options = Options::try_parse_from(std::iter::once(OsString::from("certscan")).chain(args))
        .map_err(|e| UsageError(e.to_string().trim_end().to_owned()))?;
    if options.list_checks {
        return Ok(Command::List);
    }
    options.validate()?;
    Ok(Command::Report(Box::new(options)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_version_and_help_aliases() {
        assert_eq!(
            classify(std::iter::empty::<&str>()).unwrap(),
            Command::Version
        );
        for arg in ["-V", "--version", "version"] {
            assert_eq!(classify([arg]).unwrap(), Command::Version);
        }
        for arg in ["-h", "--help", "help"] {
            assert_eq!(classify([arg]).unwrap(), Command::Help);
        }
    }

    #[test]
    fn accepts_live_targets() {
        for args in [
            vec!["example.com"],
            vec!["example.com", "--json-pretty"],
            vec!["example.com:8443", "192.0.2.1", "--no-pem"],
            vec!["https://example.com/path?q=1"],
            vec!["[2001:db8::1]:8443"],
            vec!["example.com", "--timeout", "20"],
            vec![
                "example.com",
                "--starttls",
                "smtp",
                "--preset",
                "full",
                "--format",
                "csv",
            ],
        ] {
            let command = classify(args.clone()).unwrap();
            let Command::Report(options) = command else {
                panic!("{args:?}");
            };
            assert!(options.cert.is_empty(), "{args:?}");
            assert!(!options.targets.is_empty(), "{args:?}");
        }
    }

    #[test]
    fn rejects_ambiguous_invocations() {
        for args in [
            vec!["--version", "1"],
            vec!["--help", "more"],
            vec!["--cert", "-", "--cert", "-"],
            vec!["--cert", "file", "--from-json", "report"],
            vec!["--cert", "file", "--format", "json", "-oj", "out"],
            vec!["--cert", "file", "-oj", "out", "-oJ", "other"],
            vec!["--cert", "file", "--only", "cert", "--no-pem"],
            vec!["--cert", "file", "--check-name", "invalid/name"],
            vec!["--cert", "file", "--at", "yesterday"],
            vec!["--cert", "file", "--only", "unknown"],
            vec!["example.com", "--cert", "file"],
            vec!["example.com", "--from-json", "report"],
            vec!["example.com", "--host", "label"],
            vec!["example.com", "--timeout", "0"],
            vec!["example.com", "--timeout", "301"],
            vec!["--timeout", "10"],
            vec!["bad host"],
            vec!["example.com:99999"],
            vec!["http://example.com"],
            vec!["10.0.0.0/8"],
            vec!["пример.рф"],
            vec!["example.com", "--starttls", "acap"],
            vec!["example.com", "--preset", "slow"],
        ] {
            assert!(classify(args.clone()).is_err(), "{args:?}");
        }
    }
}
