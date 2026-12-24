//! Запуск анализатора: разбор цели, соединение, терминал и файлы testssl.sh.
//!
//! Heartbleed, CCS, Ticketbleed и ROBOT не отправляются. `--mx` не
//! реализован: почтовые записи здесь не ищутся.

use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use net::{AddressFamily, DnsCache, DnsError, DnsMode, ResolveOptions};

use crate::ctx::Ctx;
use crate::files::{self, Bundle, HostOut, Meta};
use crate::opts::{
    self, Action, Dest, Dns, ERR_CMDLINE, ERR_DNSLOOKUP, ERR_FNAMEPARSE, IpChoice, Options,
};
use crate::report::{Paint, Report, Sev, Style, to_ansi};
use crate::scan;
use crate::tls::wire::Endpoint;

/// Справка анализатора.
#[must_use]
pub fn help() -> &'static str {
    "certscan — testssl.sh 3.2.5 layout, no OpenSSL, no exploit probes

  certscan [options] URI
  certscan --active [certificate options] TARGET
  certscan --cert FILE

URI is a name, an IP, host:port, [ipv6]:port or an https URL. It comes last.
Without --active the report is the testssl.sh analyzer. --active keeps the
previous certificate report (JSON, NDJSON, --fail-on, --preset). --cert and
--from-json always use that certificate report.

Heartbleed, CCS, Ticketbleed and ROBOT are not sent in either mode.

  -p -s -P -f -S -h -U -c -g -9    protocol, cipher, header, vuln, client, GREASE, full
  -e -E -x CIPHER                  each cipher, per protocol, one cipher
  -t PROTO                         STARTTLS: smtp, lmtp, pop3, imap, ftp, xmpp,
                                   xmpp-server, telnet, ldap, nntp, sieve, postgres, mysql
  --json --jsonfile F --json-pretty --jsonfile-pretty F
  --csv --csvfile F --html --htmlfile F --log --logfile F
  --outfile F --outFile F --append --overwrite --outprefix P
  --severity LEVEL --hints --color 0..3 --colorblind --quiet
  --ip ADDR|one --nodns min|none -6 --connect-timeout N --openssl-timeout N
  --file F --ids-friendly --disable-rating --assume-http --wide --show-each
  --add-ca FILE --basicauth USER:PASS --reqheader 'Name: value' --mapping rfc
  -b, --banner, -v                 version banner
  --version                        certscan version line
  --help                           this text

A finished scan of under a second is reported as 1s so it is not labeled
interrupted. Times in the banner are UTC. Reverse DNS uses getent when it
is installed. --mx and --ip=proxy are refused rather than scanned wrong.
"
}

/// Короткая шапка `-b`.
#[must_use]
pub fn banner(version: &str) -> String {
    format!(
        "certscan {version}\n\ntestssl.sh 3.2.5 layout. Builtin TLS, no OpenSSL.\nHeartbleed, CCS, Ticketbleed and ROBOT are not sent.\n"
    )
}

/// Разбирает командную строку анализатора и выполняет её.
pub fn execute(args: &[String], version: &str) -> u8 {
    match opts::parse(args) {
        Ok(Action::Help) => {
            println!("{}", help());
            0
        }
        Ok(Action::Banner) => {
            println!("{}", banner(version));
            0
        }
        Ok(Action::Scan(options)) => {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("certscan: cannot start the runtime: {error}");
                    return 244;
                }
            };
            runtime.block_on(drive(*options, version))
        }
        Err(error) => {
            eprintln!("{}", error.text);
            if error.help {
                eprintln!("{}", help());
            }
            error.code
        }
    }
}

struct Stop {
    text: String,
    code: u8,
}

async fn drive(mut options: Options, version: &str) -> u8 {
    if std::env::var_os("ALL_CLIENTS").is_some() {
        options.all_clients = true;
    }
    if options.mx.is_some() {
        return fail(
            "--mx is not implemented: certscan does not look up mail exchangers",
            ERR_CMDLINE,
        );
    }
    if options.ip == Some(IpChoice::Proxy) {
        return fail(
            "--ip=proxy is not supported: pass --ip=ADDRESS or let certscan resolve the name",
            ERR_CMDLINE,
        );
    }
    if options.mtls.is_some() {
        return fail(
            "--mtls is accepted by the parser but the client certificate is not loaded yet",
            ERR_CMDLINE,
        );
    }
    if !options.color_set && !io::stdout().is_terminal() {
        options.color = 0;
    }
    let targets = match targets_of(&options) {
        Ok(targets) => targets,
        Err(code) => return code,
    };
    if targets.is_empty() {
        println!("{}", banner(version));
        return 0;
    }
    let started = SystemTime::now();
    let stamp = stamp(started);
    let unix = started
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let paint = Paint {
        color: options.color,
        colorblind: options.colorblind,
    };
    let width = columns();
    let mut bundle = Bundle {
        problems: problems(
            &options,
            targets
                .first()
                .map(|target| target.node.as_str())
                .unwrap_or(""),
        ),
        ..Bundle::default()
    };
    let mut code = 0u8;
    let mut terminal = String::new();
    if !options.quiet {
        for problem in &bundle.problems {
            let mut line = Report::new(width);
            line.prln(Style::Warning, format!(" Warning: {}", problem.finding));
            let text = to_ansi(line.spans(), paint);
            print!("{text}");
            terminal.push_str(&text);
        }
    }
    for target in &targets {
        match scan_target(&options, target, width, paint, &mut terminal).await {
            Ok(hosts) => bundle.hosts.extend(hosts),
            Err(stop) => {
                eprintln!("{}", stop.text);
                code = stop.code;
            }
        }
    }
    let secs = started.elapsed().map(|d| d.as_secs().max(1)).unwrap_or(1);
    let meta = Meta {
        invocation: options.cmdline.clone(),
        at: format!("{}:builtin", hostname()),
        version: format!("3.2.5 layout, certscan {version}"),
        openssl: "none (certscan builtin TLS, no OpenSSL)".to_owned(),
        start_time: unix.to_string(),
        scan_secs: secs,
        hints: options.hints,
        severity: options.severity,
        sections: files::sections_for(&options),
    };
    if let Err(error) = write_files(&options, &meta, &bundle, &terminal, &stamp) {
        eprintln!("Fatal error: {}", error.text);
        return error.code;
    }
    let _ = io::stdout().flush();
    code
}

struct Parsed {
    node: String,
    port: u16,
    path: String,
}

fn targets_of(options: &Options) -> Result<Vec<Parsed>, u8> {
    if let Some(path) = &options.file {
        return read_file(path);
    }
    if options.uri.is_empty() {
        return Ok(Vec::new());
    }
    parse_uri(&options.uri)
        .map(|one| vec![one])
        .map_err(|error| fail(error, ERR_CMDLINE))
}

fn read_file(path: &Path) -> Result<Vec<Parsed>, u8> {
    let text = std::fs::read_to_string(path).map_err(|_| {
        fail(
            format!("Cannot read \"{}\"", path.display()),
            ERR_FNAMEPARSE,
        )
    })?;
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_uri(line) {
            Ok(target) => out.push(target),
            Err(error) => {
                return Err(fail(
                    format!("{}:{}: {error}", path.display(), index + 1),
                    ERR_FNAMEPARSE,
                ));
            }
        }
    }
    if out.is_empty() {
        return Err(fail(
            format!("\"{}\" has no targets", path.display()),
            ERR_FNAMEPARSE,
        ));
    }
    Ok(out)
}

fn parse_uri(uri: &str) -> Result<Parsed, String> {
    let mut rest = uri.trim();
    if let Some(stripped) = rest
        .strip_prefix("https://")
        .or_else(|| rest.strip_prefix("http://"))
    {
        rest = stripped;
    }
    let (hostport, path) = match rest.split_once('/') {
        Some((host, path)) => (host, format!("/{path}")),
        None => (rest, "/".to_owned()),
    };
    let hostport = hostport.split('?').next().unwrap_or(hostport);
    let path = path.split('?').next().unwrap_or(path.as_str()).to_owned();
    if hostport.is_empty() {
        return Err(format!("empty host in \"{uri}\""));
    }
    let (node, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (addr, tail) = inner
            .split_once(']')
            .ok_or_else(|| format!("unclosed '[' in \"{uri}\""))?;
        let port = match tail.strip_prefix(':') {
            Some(text) => parse_port(text)?,
            None if tail.is_empty() => 443,
            None => return Err(format!("junk after ']' in \"{uri}\"")),
        };
        (addr.to_owned(), port)
    } else if let Some((host, text)) = hostport.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
        && text.chars().all(|c| c.is_ascii_digit())
    {
        (host.to_owned(), parse_port(text)?)
    } else {
        (hostport.to_owned(), 443)
    };
    if node.is_empty() {
        return Err(format!("empty host in \"{uri}\""));
    }
    Ok(Parsed { node, port, path })
}

fn parse_port(text: &str) -> Result<u16, String> {
    text.parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| format!("\"{text}\" is not a port"))
}

fn problems(options: &Options, node: &str) -> Vec<crate::report::Finding> {
    let mut out = Vec::new();
    let push = |out: &mut Vec<_>, id: &str, text: &str| {
        out.push(crate::report::Finding {
            id: id.to_owned(),
            severity: Sev::Warn,
            finding: text.to_owned(),
            cve: String::new(),
            cwe: String::new(),
            hint: String::new(),
            section: crate::report::Section::ClientProblem,
        });
    };
    if options.fast {
        push(
            &mut out,
            "cmdline_fast_depreciation",
            "'--fast' can have some undesired side effects thus it is not recommended to use anymore",
        );
    }
    if options.notes.iter().any(|note| note.contains("ssl-native")) {
        push(
            &mut out,
            "cmdline_ssl-native",
            "Usage of '--ssl-native' is not recommended as it will return incomplete and maybe even incorrect results",
        );
    }
    let letters = node.chars().any(|c| c.is_ascii_alphabetic());
    let known = matches!(
        node,
        "1.1.1.1" | "1.0.0.1" | "8.8.8.8" | "8.8.4.4" | "9.9.9.9"
    );
    if !letters && !known && !node.is_empty() {
        push(
            &mut out,
            "cmdline_ip-target",
            "Target is not a server name: results may be completely wrong, at minimum trust may show false results.",
        );
    }
    out
}

async fn scan_target(
    options: &Options,
    target: &Parsed,
    width: usize,
    paint: Paint,
    terminal: &mut String,
) -> Result<Vec<HostOut>, Stop> {
    let ips = resolve(options, &target.node).await.map_err(|error| Stop {
        text: error,
        code: ERR_DNSLOOKUP,
    })?;
    let chosen = match &options.ip {
        Some(IpChoice::One) => ips.into_iter().take(1).collect(),
        Some(IpChoice::Addr(ip)) => vec![*ip],
        _ => ips,
    };
    if chosen.is_empty() {
        return Err(Stop {
            text: format!("no address for {}", target.node),
            code: ERR_DNSLOOKUP,
        });
    }
    if chosen.len() > 1 && !options.quiet {
        println!(
            "Testing all IP addresses (port {}): {}",
            target.port,
            chosen
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    let mut hosts = Vec::new();
    for ip in chosen {
        hosts.push(scan_ip(options, target, ip, width, paint, terminal).await?);
    }
    Ok(hosts)
}

async fn scan_ip(
    options: &Options,
    target: &Parsed,
    ip: IpAddr,
    width: usize,
    paint: Paint,
    terminal: &mut String,
) -> Result<HostOut, Stop> {
    let started = SystemTime::now();
    let addr = SocketAddr::new(ip, target.port);
    let mut ep = Endpoint::new(addr, &target.node);
    ep.starttls = options.starttls;
    ep.xmpp_host.clone_from(&options.xmpp_host);
    if let Some(timeout) = options.connect_timeout {
        ep.connect_timeout = timeout;
    }
    if let Some(timeout) = options.read_timeout {
        ep.read_timeout = timeout;
    }
    if let Some(proxy) = &options.proxy {
        ep.proxy = Some(proxy_addr(proxy).await.map_err(|text| Stop {
            text,
            code: ERR_DNSLOOKUP,
        })?);
    }
    let rdns = reverse(ip, options.dns).await;
    let when = stamp(started);
    let mut frame = Report::new(width);
    if !options.quiet {
        frame.prln(
            Style::Reverse,
            format!(
                " Start {when}        -->> {ip}:{} ({}) <<--",
                target.port, target.node
            ),
        );
        frame.out("\n");
        let label = format!(" rDNS ({ip}):");
        frame.out(format!("{label:<24}{rdns}\n"));
    }
    let mut ctx = Ctx::new(
        options.clone(),
        ep,
        target.node.clone(),
        target.path.clone(),
        None,
    )
    .await;
    ctx.rdns.clone_from(&rdns);
    let mut report = crate::sections::service::run(&mut ctx).await;
    report.append(scan::sections(&ctx).await);
    frame.append(report);
    let secs = started.elapsed().map(|d| d.as_secs()).unwrap_or(0);
    if !options.quiet {
        frame.out("\n");
        frame.prln(
            Style::Reverse,
            format!(
                " Done {when} [{secs:>4}s] -->> {ip}:{} ({}) <<--",
                target.port, target.node
            ),
        );
        frame.out("\n");
    }
    let text = to_ansi(frame.spans(), paint);
    print!("{text}");
    terminal.push_str(&text);
    Ok(HostOut {
        node: target.node.clone(),
        ip: ip.to_string(),
        port: target.port,
        rdns,
        findings: frame.findings,
    })
}

async fn resolve(options: &Options, node: &str) -> Result<Vec<IpAddr>, String> {
    if let Some(IpChoice::Addr(ip)) = options.ip {
        return Ok(vec![ip]);
    }
    let cache = DnsCache::system();
    let family = if options.ipv6 {
        AddressFamily::V6Only
    } else {
        AddressFamily::Any
    };
    let mode = if options.dns == Dns::None {
        DnsMode::Disabled
    } else {
        DnsMode::System
    };
    cache
        .resolve_target(
            node,
            &ResolveOptions {
                family,
                mode,
                ip_override: None,
            },
        )
        .await
        .map_err(|error| dns_text(&error))
}

fn dns_text(error: &DnsError) -> String {
    match error {
        DnsError::LookupFailed { host, message, .. } => format!("Cannot resolve {host}: {message}"),
        DnsError::TimedOut { host, .. } => format!("Cannot resolve {host}: timed out"),
        DnsError::NoAddresses { host } => format!("Cannot resolve {host}: no addresses"),
        DnsError::FamilyMismatch { host, .. } => {
            format!("Cannot resolve {host}: no address of the requested family")
        }
        DnsError::ResolutionDisabled { host } => {
            format!("Cannot resolve {host}: --nodns=none requires an IP address")
        }
    }
}

async fn proxy_addr(text: &str) -> Result<SocketAddr, String> {
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| format!("proxy \"{text}\" needs host:port"))?;
    let port = parse_port(port)?;
    let ip = if let Some(ip) = net::parse_ip_literal(host) {
        ip
    } else {
        let cache = DnsCache::system();
        let ips = cache
            .resolve_target(host, &ResolveOptions::default())
            .await
            .map_err(|error| dns_text(&error))?;
        ips.into_iter()
            .next()
            .ok_or_else(|| format!("proxy \"{host}\" has no address"))?
    };
    Ok(SocketAddr::new(ip, port))
}

async fn reverse(ip: IpAddr, dns: Dns) -> String {
    if dns == Dns::None {
        return "(instructed to skip DNS queries)".to_owned();
    }
    if dns == Dns::Min {
        return String::new();
    }
    let text = ip.to_string();
    tokio::task::spawn_blocking(move || {
        let output = std::process::Command::new("getent")
            .args(["hosts", &text])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let line = String::from_utf8(output.stdout).ok()?;
        line.split_whitespace().nth(1).map(str::to_owned)
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_default()
}

fn write_files(
    options: &Options,
    meta: &Meta,
    bundle: &Bundle,
    terminal: &str,
    stamp: &str,
) -> Result<(), files::FileError> {
    let node = bundle
        .hosts
        .first()
        .map_or("local", |host| host.node.as_str());
    let port = bundle.hosts.first().map_or(0, |host| host.port);
    let prefix = &options.files.prefix;
    let flat = files::flat_json(meta, bundle);
    let pretty = files::pretty_json(meta, bundle);
    let table = files::csv(meta, bundle);
    let html = files::html_document(&escape_pre(terminal));
    let log = format!("{}{terminal}", files::log_header(meta));
    write_one(
        &options.files.json,
        &files::auto_name(prefix, node, port, stamp, "json"),
        &options.files,
        &flat,
        "",
    )?;
    write_one(
        &options.files.pretty,
        &files::auto_name(prefix, node, port, stamp, "json"),
        &options.files,
        &pretty,
        "",
    )?;
    write_one(
        &options.files.csv,
        &files::auto_name(prefix, node, port, stamp, "csv"),
        &options.files,
        &table,
        "",
    )?;
    write_one(
        &options.files.html,
        &files::auto_name(prefix, node, port, stamp, "html"),
        &options.files,
        &html,
        "",
    )?;
    write_one(
        &options.files.log,
        &files::auto_name(prefix, node, port, stamp, "log"),
        &options.files,
        &log,
        "",
    )?;
    Ok(())
}

fn escape_pre(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn write_one(
    dest: &Option<Dest>,
    auto: &str,
    files: &crate::opts::Files,
    text: &str,
    header: &str,
) -> Result<(), files::FileError> {
    let Some(path) = files::destination(dest, auto, files)? else {
        return Ok(());
    };
    files::write_text(&path, text, files.append, header)
}

fn fail(text: impl Into<String>, code: u8) -> u8 {
    eprintln!("Fatal error: {}", text.into());
    code
}

fn columns() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|text| text.parse().ok())
        .filter(|width: &usize| *width >= 40)
        .unwrap_or(80)
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|text| text.trim().to_owned())
                .filter(|name| !name.is_empty())
        })
        .unwrap_or_else(|| "localhost".to_owned())
}

fn stamp(when: SystemTime) -> String {
    let secs = when
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (year, month, day, hour, minute, _) = civil(secs);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// UTC из unix-секунд. Алгоритм Говарда Хиннанта.
fn civil(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    let day_secs = secs % 86_400;
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let hour = u32::try_from(day_secs / 3600).unwrap_or(0);
    let minute = u32::try_from((day_secs % 3600) / 60).unwrap_or(0);
    let second = u32::try_from(day_secs % 60).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (
        i32::try_from(year).unwrap_or(1970),
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
        hour,
        minute,
        second,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls_and_ports() {
        let plain = parse_uri("example.com").unwrap();
        assert_eq!(plain.node, "example.com");
        assert_eq!(plain.port, 443);
        assert_eq!(plain.path, "/");
        let url = parse_uri("https://example.com:8443/a/b?x=1").unwrap();
        assert_eq!(url.node, "example.com");
        assert_eq!(url.port, 8443);
        assert_eq!(url.path, "/a/b");
        let v6 = parse_uri("[2001:db8::1]:443").unwrap();
        assert_eq!(v6.node, "2001:db8::1");
        assert_eq!(v6.port, 443);
        assert!(parse_uri("example.com:99999").is_err());
        assert!(parse_uri("example.com:0").is_err());
    }

    #[test]
    fn civil_time_is_utc() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        let (year, month, day, hour, minute, _) = civil(1_700_000_000);
        assert_eq!((year, month, day, hour, minute), (2023, 11, 14, 22, 13));
    }
}
