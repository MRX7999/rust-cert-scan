//! Параметры сканирования и разбор командной строки testssl.sh 3.2.5.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::report::Sev;

/// Ошибка командной строки (`ERR_CMDLINE`).
pub const ERR_CMDLINE: u8 = 254;
/// Файл вывода не создан (`ERR_FCREATE`).
pub const ERR_FCREATE: u8 = 253;
/// Файл со списком целей не разобран (`ERR_FNAMEPARSE`).
pub const ERR_FNAMEPARSE: u8 = 252;
/// Имя не разрешилось (`ERR_DNSLOOKUP`).
pub const ERR_DNSLOOKUP: u8 = 247;
/// Нет соединения с целью (`ERR_CONNECT`).
pub const ERR_CONNECT: u8 = 246;
/// Продолжать бессмысленно (`ERR_CLUELESS`).
pub const ERR_CLUELESS: u8 = 245;
/// Не прочитан нужный файл (`ERR_RESOURCE`).
pub const ERR_RESOURCE: u8 = 244;

/// Проверка, которую можно включить отдельным флагом (`do_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Check {
    Protocols,
    Grease,
    CipherLists,
    ServerPreference,
    Fs,
    ServerDefaults,
    Header,
    /// Заголовок раздела уязвимостей (`do_vulnerabilities`).
    Vulnerabilities,
    Renego,
    Crime,
    Breach,
    Poodle,
    Fallback,
    Sweet32,
    Freak,
    Drown,
    Logjam,
    Beast,
    Lucky13,
    Winshock,
    Rc4,
    StarttlsInjection,
    AllCiphers,
    CipherPerProto,
    ClientSimulation,
    Rating,
}

/// Проверки раздела уязвимостей в порядке запуска.
pub const VULNERABILITIES: [Check; 14] = [
    Check::Renego,
    Check::Crime,
    Check::Breach,
    Check::Poodle,
    Check::Fallback,
    Check::Sweet32,
    Check::Freak,
    Check::Drown,
    Check::Logjam,
    Check::Beast,
    Check::Lucky13,
    Check::Winshock,
    Check::Rc4,
    Check::StarttlsInjection,
];

/// Наступательные проверки: в этом режиме не отправляются.
pub const OFFENSIVE: [&str; 4] = ["Heartbleed", "CCS", "Ticketbleed", "ROBOT"];

/// Как выбирать адрес (`--ip`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpChoice {
    /// Только первый адрес из DNS.
    One,
    /// Имя разрешает прокси.
    Proxy,
    /// Заданный адрес.
    Addr(IpAddr),
}

/// Насколько пользоваться DNS (`--nodns`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Dns {
    #[default]
    Full,
    Min,
    None,
}

/// Какие имена шифров показывать (`--mapping`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Mapping {
    #[default]
    OpenSsl,
    Rfc,
    OpenSslOnly,
    RfcOnly,
}

impl Mapping {
    /// Имена RFC идут первыми.
    #[must_use]
    pub const fn prefers_rfc(self) -> bool {
        matches!(self, Self::Rfc | Self::RfcOnly)
    }
}

/// Куда писать файл отчёта.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dest {
    /// Имя собирается из цели и времени, текущий каталог.
    Auto,
    /// Файл или каталог.
    Path(PathBuf),
}

/// Файлы отчёта.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Files {
    /// `--log`, `--logfile`.
    pub log: Option<Dest>,
    /// `--json`, `--jsonfile`.
    pub json: Option<Dest>,
    /// `--json-pretty`, `--jsonfile-pretty`.
    pub pretty: Option<Dest>,
    /// `--csv`, `--csvfile`.
    pub csv: Option<Dest>,
    /// `--html`, `--htmlfile`.
    pub html: Option<Dest>,
    /// `--append`.
    pub append: bool,
    /// `--overwrite`.
    pub overwrite: bool,
    /// `--outprefix`.
    pub prefix: String,
}

impl Files {
    fn any(&self) -> bool {
        [&self.log, &self.json, &self.pretty, &self.csv, &self.html]
            .iter()
            .any(|d| d.is_some())
    }

    fn all(&mut self, arg: &str, pretty: bool) {
        let make = |extension: &str| {
            if arg == "auto" {
                Some(Dest::Auto)
            } else if Path::new(arg).is_dir() {
                Some(Dest::Path(arg.into()))
            } else {
                Some(Dest::Path(format!("{arg}.{extension}").into()))
            }
        };
        self.html = make("html");
        self.csv = make("csv");
        self.log = make("log");
        if pretty {
            self.pretty = make("json");
        } else {
            self.json = make("json");
        }
    }
}

/// Параметры сканирования.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct Options {
    /// Цель, как её ввели.
    pub uri: String,
    /// Командная строка для поля `Invocation`.
    pub cmdline: String,
    /// Включённые проверки.
    pub checks: BTreeSet<Check>,
    /// `--mx`, `--mx465`, `--mx587`: порт.
    pub mx: Option<u16>,
    /// `--ip`.
    pub ip: Option<IpChoice>,
    /// `--nodns`.
    pub dns: Dns,
    /// `-x`.
    pub single_cipher: Option<String>,
    /// `-V`: показать таблицу шифров и выйти.
    pub local: Option<String>,
    /// `-t`.
    pub starttls: Option<net::Starttls>,
    /// `--xmpphost`.
    pub xmpp_host: Option<String>,
    /// `--ids-friendly`.
    pub ids_friendly: bool,
    /// `--add-ca`: дополнительные корни в DER.
    pub extra_roots: Vec<Vec<u8>>,
    /// `--wide`.
    pub wide: bool,
    /// `--show-each`.
    pub show_each: bool,
    /// `--assume-http`.
    pub assume_http: bool,
    /// Симулировать и устаревших клиентов (переменная `ALL_CLIENTS`).
    pub all_clients: bool,
    /// `--sneaky`.
    pub sneaky: bool,
    /// `--user-agent`.
    pub user_agent: Option<String>,
    /// `--quiet`.
    pub quiet: bool,
    /// `--file`.
    pub file: Option<PathBuf>,
    /// `--parallel`.
    pub parallel: bool,
    /// `--warnings batch`: не продолжать, если цель ведёт себя странно.
    pub batch: bool,
    /// `--fast`.
    pub fast: bool,
    /// `--color`.
    pub color: u8,
    /// `--color` задан явно.
    pub color_set: bool,
    /// `--colorblind`.
    pub colorblind: bool,
    /// Файлы отчёта.
    pub files: Files,
    /// `--severity`.
    pub severity: Sev,
    /// `--hints`.
    pub hints: bool,
    /// `--mtls`: сертификат и ключ клиента.
    pub mtls: Option<PathBuf>,
    /// `--connect-timeout`.
    pub connect_timeout: Option<Duration>,
    /// `--openssl-timeout`: сколько ждать ответа на рукопожатие.
    pub read_timeout: Option<Duration>,
    /// `--mapping`.
    pub mapping: Mapping,
    /// `--proxy`.
    pub proxy: Option<String>,
    /// `--phone-out`.
    pub phone_out: bool,
    /// `-6`.
    pub ipv6: bool,
    /// `--basicauth`.
    pub basic_auth: Option<String>,
    /// `--reqheader`.
    pub headers: Vec<String>,
    /// Замечания о флагах, которые принимаются, но ни на что не влияют.
    pub notes: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            uri: String::new(),
            cmdline: String::new(),
            checks: BTreeSet::new(),
            mx: None,
            ip: None,
            dns: Dns::Full,
            single_cipher: None,
            local: None,
            starttls: None,
            xmpp_host: None,
            ids_friendly: false,
            extra_roots: Vec::new(),
            wide: false,
            show_each: false,
            assume_http: false,
            all_clients: false,
            sneaky: false,
            user_agent: None,
            quiet: false,
            file: None,
            parallel: false,
            batch: false,
            fast: false,
            color: 2,
            color_set: false,
            colorblind: false,
            files: Files::default(),
            severity: Sev::Debug,
            hints: false,
            mtls: None,
            connect_timeout: None,
            read_timeout: None,
            mapping: Mapping::default(),
            proxy: None,
            phone_out: false,
            ipv6: false,
            basic_auth: None,
            headers: Vec::new(),
            notes: Vec::new(),
        }
    }
}

impl Options {
    /// Параметры для одной цели с набором проверок по умолчанию.
    #[must_use]
    pub fn for_target(uri: &str) -> Self {
        let mut options = Self {
            uri: uri.to_owned(),
            cmdline: uri.to_owned(),
            ..Self::default()
        };
        options.defaults();
        options
    }

    /// Включена ли проверка.
    #[must_use]
    pub fn runs(&self, check: Check) -> bool {
        self.checks.contains(&check)
    }

    /// Набор проверок по умолчанию (`set_scanning_defaults`).
    fn defaults(&mut self) {
        self.checks.extend([
            Check::Protocols,
            Check::CipherLists,
            Check::ServerPreference,
            Check::Fs,
            Check::ServerDefaults,
            Check::Header,
            Check::Vulnerabilities,
            Check::ClientSimulation,
            Check::Rating,
        ]);
        self.checks.extend(VULNERABILITIES);
    }

    /// Печатать общий заголовок раздела уязвимостей.
    #[must_use]
    pub fn vulnerability_headline(&self) -> bool {
        self.runs(Check::Vulnerabilities)
            || VULNERABILITIES
                .iter()
                .filter(|check| self.runs(**check))
                .count()
                > 1
    }

    /// Оценка нужна только полному набору (`set_rating_state`). Без
    /// `--ids-friendly` четыре наступательные проверки считаются включёнными
    /// для порога: certscan их не отправляет, оценку показывает и пишет,
    /// что эти пробы в расчёт не входили.
    fn rating_state(&mut self) {
        const NEEDED: [Check; 13] = [
            Check::Protocols,
            Check::CipherLists,
            Check::Fs,
            Check::ServerDefaults,
            Check::Header,
            Check::Renego,
            Check::Crime,
            Check::Poodle,
            Check::Fallback,
            Check::Drown,
            Check::Beast,
            Check::Rc4,
            Check::Logjam,
        ];
        if self.ids_friendly || !NEEDED.iter().all(|check| self.runs(*check)) {
            self.checks.remove(&Check::Rating);
        } else {
            self.checks.insert(Check::Rating);
        }
    }
}

/// Что делать после разбора командной строки.
#[derive(Clone, Debug)]
pub enum Action {
    /// Показать справку.
    Help,
    /// Показать версию.
    Banner,
    /// Сканировать.
    Scan(Box<Options>),
}

/// Ошибка командной строки: текст, код выхода и признак, что нужна справка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Текст для stderr.
    pub text: String,
    /// Код выхода.
    pub code: u8,
    /// Печатать справку следом.
    pub help: bool,
}

fn fatal(text: impl Into<String>, code: u8) -> Usage {
    Usage {
        text: format!("Fatal error: {}", text.into()),
        code,
        help: false,
    }
}

fn unknown(text: impl Into<String>) -> Usage {
    Usage {
        text: text.into(),
        code: 1,
        help: true,
    }
}

/// Разбирает командную строку testssl.sh без имени программы.
///
/// # Errors
///
/// Флаг неизвестен, противоречит другому или его значение неверно.
pub fn parse(args: &[String]) -> Result<Action, Usage> {
    match args.first().map(String::as_str) {
        None | Some("--help" | "") => return Ok(Action::Help),
        Some("-b" | "--banner" | "-v" | "--version") => return Ok(Action::Banner),
        _ => {}
    }
    let mut o = Options {
        cmdline: join(args),
        ..Options::default()
    };
    let ids = args.iter().any(|arg| arg == "--ids-friendly");
    let mut skip_rating = false;
    let mut rest = args.iter().peekable();
    let mut uri: Option<String> = None;
    while let Some(arg) = rest.next() {
        if !arg.starts_with('-') {
            uri = Some(arg.clone());
            break;
        }
        if arg == "--" {
            uri = rest.next().cloned();
            break;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        let next_is = |extensions: &[&str]| {
            args.iter()
                .skip_while(|a| *a != arg)
                .nth(1)
                .is_some_and(|next| extensions.iter().any(|e| next.to_lowercase().ends_with(e)))
        };
        let mut value = || match &inline {
            Some(value) => value.clone(),
            None => rest.next().cloned().unwrap_or_default(),
        };
        let mut on = |check: Check| {
            o.checks.insert(check);
        };
        match name {
            "--help" | "-b" | "--banner" | "-v" | "--version" => {
                return Err(fatal(
                    format!("{arg} is a standalone command line option"),
                    ERR_CMDLINE,
                ));
            }
            "--mx" => o.mx = Some(25),
            "--mx465" => o.mx = Some(465),
            "--mx587" => o.mx = Some(587),
            "--ip" => {
                let text = value().replace(['[', ']'], "");
                o.ip = Some(match text.as_str() {
                    "one" => IpChoice::One,
                    "proxy" => IpChoice::Proxy,
                    _ => IpChoice::Addr(text.parse().map_err(|_| {
                        fatal("couldn't identify supplied \"CMDLINE_IP\"", ERR_DNSLOOKUP)
                    })?),
                });
            }
            "-n" | "--nodns" => {
                o.dns = match value().as_str() {
                    "none" => Dns::None,
                    "min" => Dns::Min,
                    _ => {
                        return Err(fatal(
                            "Value for nodns switch can be either \"min\" or \"none\"",
                            ERR_CMDLINE,
                        ));
                    }
                }
            }
            "-V" | "--local" => {
                let pattern = match &inline {
                    Some(value) => value.clone(),
                    None => match rest.peek() {
                        Some(next) if !next.starts_with('-') => {
                            rest.next().cloned().unwrap_or_default()
                        }
                        _ => String::new(),
                    },
                };
                o.local = Some(pattern);
            }
            "-x" | "--single-cipher" | "--single_cipher" => o.single_cipher = Some(value()),
            "-t" | "--starttls" => {
                let text = value();
                let plain = text
                    .strip_suffix('s')
                    .filter(|t| *t != "postgre")
                    .unwrap_or(&text);
                // testssl.sh принимает irc в командной строке, но диалога для него
                // не знает и останавливается.
                let known = (plain != "irc")
                    .then(|| net::Starttls::parse(plain).ok())
                    .flatten();
                o.starttls = Some(known.ok_or_else(|| {
                    if plain == "irc" {
                        fatal(
                            "momentarily only ftp, smtp, lmtp, pop3, imap, xmpp, xmpp-server, \
                             telnet, ldap, nntp, sieve, postgres and mysql allowed",
                            ERR_CMDLINE,
                        )
                    } else {
                        unknown(format!(
                            "unrecognized STARTTLS protocol \"{text}\", see help"
                        ))
                    }
                })?);
            }
            "--xmpphost" => o.xmpp_host = Some(value()),
            "-e" | "--each-cipher" => on(Check::AllCiphers),
            "-E" | "--cipher-per-proto" | "--cipher_per_proto" => on(Check::CipherPerProto),
            "-p" | "--protocols" => on(Check::Protocols),
            "-s" | "--std" | "--standard" | "--categories" => on(Check::CipherLists),
            "-S" | "--server-defaults" | "--server_defaults" => on(Check::ServerDefaults),
            "-P" | "--server-preference" | "--server_preference" | "--preference" => {
                on(Check::ServerPreference);
            }
            "-h" | "--header" | "--headers" => on(Check::Header),
            "-c" | "--client-simulation" => on(Check::ClientSimulation),
            "-U" | "--vulnerable" | "--vulnerabilities" => {
                on(Check::Vulnerabilities);
                o.checks.extend(VULNERABILITIES);
            }
            "--ids-friendly" => o.ids_friendly = true,
            "-H" | "--heartbleed" | "-I" | "--ccs" | "--ccs-injection" | "--ccs_injection"
            | "-T" | "--ticketbleed" | "-BB" | "--BB" | "--robot" => {
                return Err(fatal(
                    format!(
                        "{name} sends an exploit payload; certscan does not run intrusive checks \
                         (Heartbleed, CCS, Ticketbleed, ROBOT)"
                    ),
                    ERR_CMDLINE,
                ));
            }
            "-R" | "--renegotiation" => on(Check::Renego),
            "-C" | "--compression" | "--crime" => on(Check::Crime),
            "-B" | "--breach" => on(Check::Breach),
            "-O" | "--poodle" => {
                on(Check::Poodle);
                on(Check::Fallback);
            }
            "-Z" | "--tls-fallback" | "--tls_fallback" => on(Check::Fallback),
            "-W" | "--sweet32" => on(Check::Sweet32),
            "-F" | "--freak" => on(Check::Freak),
            "-D" | "--drown" => on(Check::Drown),
            "-J" | "--logjam" => on(Check::Logjam),
            "-A" | "--beast" => on(Check::Beast),
            "-L" | "--lucky13" => on(Check::Lucky13),
            "-WS" | "--winshock" => on(Check::Winshock),
            "-4" | "--rc4" | "--appelbaum" => on(Check::Rc4),
            "-SI" | "--SI" | "--starttls-injection" | "--starttls_injection" => {
                on(Check::StarttlsInjection);
            }
            "-f" | "--fs" | "--nsa" | "--forward-secrecy" => on(Check::Fs),
            "-g" | "--grease" => on(Check::Grease),
            "--disable-rating" | "--no-rating" => skip_rating = true,
            "-9" | "--full" => {
                o.defaults();
                o.checks.remove(&Check::AllCiphers);
                o.checks.insert(Check::Grease);
            }
            "--add-ca" | "--add-CA" => o.extra_roots = extra_roots(&value())?,
            "--wide" => o.wide = true,
            "--assuming-http" | "--assuming_http" | "--assume-http" | "--assume_http" => {
                o.assume_http = true;
            }
            "--sneaky" => o.sneaky = true,
            "--user-agent" => o.user_agent = Some(value()),
            "-q" | "--quiet" => o.quiet = true,
            "--file" | "-iL" => {
                o.file = Some(value().into());
                o.batch = true;
            }
            "--mode" => match value().as_str() {
                "serial" => o.parallel = false,
                "parallel" => o.parallel = true,
                _ => {
                    return Err(unknown(
                        "mass testing mode can be either \"serial\" or \"parallel\"",
                    ));
                }
            },
            "--serial" => o.parallel = false,
            "--parallel" => o.parallel = true,
            "--warnings" => match value().as_str() {
                "batch" => o.batch = true,
                "off" => o.batch = false,
                _ => return Err(unknown("warnings can be either \"batch\", or \"off\"")),
            },
            "--show-each" | "--show_each" => o.show_each = true,
            "--fast" => o.fast = true,
            "--debug" => {
                if !matches!(value().as_str(), "0" | "1" | "2" | "3" | "4" | "5" | "6") {
                    return Err(unknown(format!(
                        "unrecognized debug value \"{arg}\", must be between 0..6"
                    )));
                }
                o.notes.push("--debug has no effect in certscan".to_owned());
            }
            "--color" => {
                o.color = match value().as_str() {
                    "0" => 0,
                    "1" => 1,
                    "2" => 2,
                    "3" => 3,
                    _ => {
                        return Err(unknown(format!(
                            "unrecognized color: \"{arg}\", must be between 0..3"
                        )));
                    }
                };
                o.color_set = true;
            }
            "--colorblind" => o.colorblind = true,
            "--log" | "--logging" | "--logfile" | "-oL" => {
                once(o.files.log.is_some(), "two --log* arguments")?;
                let auto = matches!(name, "--log" | "--logging");
                o.files.log = Some(if auto {
                    Dest::Auto
                } else {
                    Dest::Path(value().into())
                });
            }
            "--json" | "--jsonfile" | "-oj" => {
                let both = "flat and pretty JSON output are mutually exclusive";
                once(o.files.pretty.is_some(), both)?;
                once(
                    o.files.json.is_some(),
                    "--json and --jsonfile are mutually exclusive",
                )?;
                if name == "--json" && next_is(&[".json"]) {
                    return Err(fatal(
                        "No file name allowed after \"--json\" (use \"--jsonfile\" instead)",
                        ERR_CMDLINE,
                    ));
                }
                let auto = name == "--json";
                o.files.json = Some(if auto {
                    Dest::Auto
                } else {
                    Dest::Path(value().into())
                });
            }
            "--json-pretty" | "--jsonfile-pretty" | "-oJ" => {
                once(
                    o.files.json.is_some(),
                    "flat and pretty JSON output are mutually exclusive",
                )?;
                once(
                    o.files.pretty.is_some(),
                    "--json-pretty and --jsonfile-pretty are mutually exclusive",
                )?;
                if name == "--json-pretty" && next_is(&[".json"]) {
                    return Err(fatal(
                        "No file name allowed after \"--json\" (use \"--jsonfile-pretty\" instead)",
                        ERR_CMDLINE,
                    ));
                }
                let auto = name == "--json-pretty";
                o.files.pretty = Some(if auto {
                    Dest::Auto
                } else {
                    Dest::Path(value().into())
                });
            }
            "--severity" => {
                let text = value();
                o.severity = match text.as_str() {
                    "LOW" => Sev::Low,
                    "MEDIUM" => Sev::Medium,
                    "HIGH" => Sev::High,
                    "CRITICAL" => Sev::Critical,
                    _ => {
                        return Err(unknown(format!(
                            "Supported severity levels are LOW, MEDIUM, HIGH, CRITICAL!\n \
                             Severity level \"{text}\" is unknown"
                        )));
                    }
                };
            }
            "--hints" => o.hints = true,
            "--csv" | "--csvfile" | "-oC" => {
                once(o.files.csv.is_some(), "two --csv* arguments")?;
                if name == "--csv" && next_is(&[".csv"]) {
                    return Err(fatal(
                        "No file name allowed after \"--csv\" (use \"--csvfile\" instead)",
                        ERR_CMDLINE,
                    ));
                }
                let auto = name == "--csv";
                o.files.csv = Some(if auto {
                    Dest::Auto
                } else {
                    Dest::Path(value().into())
                });
            }
            "--html" | "--htmlfile" | "-oH" => {
                once(o.files.html.is_some(), "two --html* arguments")?;
                if name == "--html" && next_is(&[".htm", ".html"]) {
                    return Err(fatal(
                        "No file name allowed after \"--html\" (use \"--htmlfile\" instead)",
                        ERR_CMDLINE,
                    ));
                }
                let auto = name == "--html";
                o.files.html = Some(if auto {
                    Dest::Auto
                } else {
                    Dest::Path(value().into())
                });
            }
            "--outfile" | "-oa" | "--outFile" | "-oA" => {
                once(
                    o.files.any(),
                    "check your arguments four multiple file output options",
                )?;
                o.files.all(&value(), matches!(name, "--outFile" | "-oA"));
            }
            "--overwrite" => {
                once(
                    o.files.append,
                    "using --overwrite and --append is contradicting",
                )?;
                o.files.overwrite = true;
            }
            "--append" => {
                once(
                    o.files.overwrite,
                    "using --append and --overwrite is contradicting",
                )?;
                o.files.append = true;
            }
            "--outprefix" => {
                let mut prefix = value();
                if inline.is_none() && !prefix.ends_with(['.', '-', '_']) {
                    prefix.push('-');
                }
                o.files.prefix = prefix;
            }
            "--openssl" => {
                value();
                o.notes
                    .push("--openssl has no effect: certscan does not use OpenSSL".to_owned());
            }
            "--ssl-native" | "--ssl_native" => {
                o.notes
                    .push("--ssl-native has no effect: certscan does not use OpenSSL".to_owned());
            }
            "--bugs" | "--has-dhbits" | "--has_dhbits" => {}
            "--openssl-timeout" => o.read_timeout = Some(seconds(&value())?),
            "--connect-timeout" => o.connect_timeout = Some(seconds(&value())?),
            "--mtls" => {
                let path = value();
                client_file(&path)?;
                o.mtls = Some(path.into());
            }
            "--mapping" => {
                o.mapping = match value().as_str() {
                    "no-openssl" => Mapping::RfcOnly,
                    "no-rfc" | "no-iana" => Mapping::OpenSslOnly,
                    "openssl" => Mapping::OpenSsl,
                    "rfc" | "iana" => Mapping::Rfc,
                    _ => {
                        return Err(unknown(
                            "mapping can only be \"no-openssl\", \"no-iana\"(\"no-rfc\"), \
                             \"openssl\" or \"iana\"(\"rfc\")",
                        ));
                    }
                }
            }
            "--proxy" => o.proxy = Some(value()),
            "--phone-out" => o.phone_out = true,
            "-6" => o.ipv6 = true,
            "--basicauth" => o.basic_auth = Some(value()),
            "--reqheader" => o.headers.push(value()),
            _ => return Err(unknown(format!("certscan: unrecognized option \"{arg}\""))),
        }
    }
    match uri {
        Some(uri) => o.uri = uri,
        None if o.file.is_none() && o.local.is_none() => {
            return Err(fatal("URI missing", ERR_CMDLINE));
        }
        None => {}
    }
    if rest.next().is_some() {
        return Err(fatal("URI comes last", ERR_CMDLINE));
    }
    if o.ip == Some(IpChoice::One) && o.dns == Dns::None {
        return Err(fatal(
            "\"--ip=one\" and \"--nodns=none\" don't work together",
            ERR_CMDLINE,
        ));
    }
    if o.ip == Some(IpChoice::One) && net::parse_ip_literal(&o.uri).is_some() {
        return Err(fatal(
            "\"--ip=one\" plus supplying an IP address doesn't work",
            ERR_CMDLINE,
        ));
    }
    if o.mx.is_some() && o.dns == Dns::None {
        return Err(fatal(
            "\"--mx\" and \"--nodns=none\" don't work together",
            ERR_CMDLINE,
        ));
    }
    if o.checks.is_empty() && o.single_cipher.is_none() {
        o.defaults();
    }
    o.ids_friendly = ids;
    if skip_rating {
        o.checks.remove(&Check::Rating);
    } else {
        o.rating_state();
    }
    Ok(Action::Scan(Box::new(o)))
}

fn once(seen: bool, text: &str) -> Result<(), Usage> {
    if seen {
        Err(fatal(text, ERR_CMDLINE))
    } else {
        Ok(())
    }
}

fn seconds(text: &str) -> Result<Duration, Usage> {
    match text.trim_end_matches('s').parse::<f64>() {
        Ok(value) if value > 0.0 && value < 86400.0 => Ok(Duration::from_secs_f64(value)),
        _ => Err(fatal(
            format!("\"{text}\" is not a valid number of seconds"),
            ERR_CMDLINE,
        )),
    }
}

/// Собирает командную строку для поля `Invocation`
/// (`create_cmd_line_string`).
fn join(args: &[String]) -> String {
    let quote = |arg: &String| {
        if arg.contains('\'') {
            format!("\"{arg}\"")
        } else if arg.contains([' ', '$', '*', '&', ';', '(', ')', '<', '>', '|', '`', '\\']) {
            format!("'{arg}'")
        } else {
            arg.clone()
        }
    };
    args.iter().map(quote).collect::<Vec<_>>().join(" ")
}

/// Читает файлы `--add-ca`: список через запятую или каталог с `*.pem`.
fn extra_roots(text: &str) -> Result<Vec<Vec<u8>>, Usage> {
    if text.contains(' ') {
        return Err(fatal(
            format!("The CA file \"{text}\" must not contain spaces"),
            ERR_RESOURCE,
        ));
    }
    let mut files: Vec<PathBuf> = Vec::new();
    if Path::new(text).is_dir() {
        let entries = std::fs::read_dir(text).map_err(|error| {
            fatal(
                format!("The CA directory \"{text}\" cannot be read: {error}"),
                ERR_RESOURCE,
            )
        })?;
        files.extend(
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|e| e == "pem")),
        );
        files.sort();
    } else {
        files.extend(
            text.split(',')
                .filter(|part| !part.is_empty())
                .map(PathBuf::from),
        );
    }
    let mut roots = Vec::new();
    for file in files {
        let shown = file.display();
        let body = std::fs::read_to_string(&file)
            .ok()
            .filter(|body| !body.is_empty())
            .ok_or_else(|| {
                fatal(
                    format!("The CA file \"{shown}\" does not exist"),
                    ERR_RESOURCE,
                )
            })?;
        let found = pem_blocks(&body, "CERTIFICATE");
        if found.is_empty() {
            return Err(fatal(
                format!("\"{shown}\" is not CA file in PEM format"),
                ERR_RESOURCE,
            ));
        }
        roots.extend(found);
    }
    Ok(roots)
}

fn client_file(path: &str) -> Result<(), Usage> {
    let body = std::fs::read_to_string(path).map_err(|_| {
        fatal(
            format!("the specified client certificate file \"{path}\" does not exist"),
            ERR_RESOURCE,
        )
    })?;
    if !body.contains("BEGIN CERTIFICATE") {
        return Err(fatal(
            format!("\"{path}\" is not a client certificate file in PEM format"),
            ERR_RESOURCE,
        ));
    }
    let keys = [
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
    ];
    if !keys.iter().any(|label| body.contains(label)) {
        return Err(fatal(
            format!(
                "\"{path}\" the not encrypted private key is missing in the specified PEM file"
            ),
            ERR_RESOURCE,
        ));
    }
    Ok(())
}

/// Содержимое всех блоков PEM с заданной меткой.
#[must_use]
pub fn pem_blocks(text: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    text.split(&begin)
        .skip(1)
        .filter_map(|part| part.split(&end).next())
        .filter_map(crate::data::unbase64)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(args: &str) -> Options {
        let list: Vec<String> = args.split(' ').map(str::to_owned).collect();
        match parse(&list) {
            Ok(Action::Scan(options)) => *options,
            other => panic!("{other:?}"),
        }
    }

    fn error(args: &str) -> String {
        let list: Vec<String> = args.split(' ').map(str::to_owned).collect();
        parse(&list).err().unwrap().text
    }

    #[test]
    fn defaults_match_testssl() {
        let o = scan("example.com");
        assert!(o.runs(Check::Rating) && o.runs(Check::Winshock) && o.vulnerability_headline());
        assert!(!o.runs(Check::AllCiphers) && !o.runs(Check::Grease));
        let o = scan("--ids-friendly example.com");
        assert!(!o.runs(Check::Rating) && o.runs(Check::Protocols));
        assert!(scan("-9 example.com").runs(Check::Grease));
        assert!(!scan("--disable-rating example.com").runs(Check::Rating));
    }

    #[test]
    fn single_checks_switch_the_rest_off() {
        let o = scan("-p -t=smtp mail.example.com:25");
        assert_eq!(o.checks.len(), 1);
        assert_eq!(o.starttls, Some(net::Starttls::Smtp));
        assert!(!scan("-R example.com").vulnerability_headline());
        assert!(scan("-R -C example.com").vulnerability_headline());
        assert!(scan("-x aes example.com").checks.is_empty());
        assert_eq!(scan("-t imaps x:143").starttls, Some(net::Starttls::Imap));
        assert_eq!(
            scan("-t postgres x:143").starttls,
            Some(net::Starttls::Postgres)
        );
    }

    #[test]
    fn files_and_conflicts() {
        let o = scan("-oA out --severity HIGH example.com");
        assert_eq!(o.files.pretty, Some(Dest::Path("out.json".into())));
        assert_eq!(o.files.log, Some(Dest::Path("out.log".into())));
        assert_eq!(o.severity, Sev::High);
        assert!(error("--json --json-pretty x").contains("mutually exclusive"));
        assert!(error("--json out.json x").contains("--jsonfile"));
        assert!(error("-H x").contains("exploit payload"));
        assert!(error("-p").contains("URI missing"));
        assert!(error("x -p").contains("URI comes last"));
        assert!(error("--bogus x").contains("unrecognized option"));
    }
}
