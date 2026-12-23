//! Заголовки HTTP после одного `GET /`.
//!
//! Пороги и id взяты из testssl.sh 3.2.5 (`run_hsts`, `run_hpkp`,
//! `run_server_banner`, `run_cookie_flags`, `run_security_headers`,
//! `run_breach`, `run_http_date`). Редиректы не обходятся. Список preload
//! браузеров не запрашивается. Совпадение HPKP с сертификатом хоста не
//! считается: для этого нужен SPKI, а эта проверка его не снимает.

use std::time::{SystemTime, UNIX_EPOCH};

use net::Target;
use output::{CheckResult, Severity};
use tls_session::http::HttpResponse;

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::TargetFacts;
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::row;

const PRESETS: [Preset; 3] = [Preset::Fast, Preset::Default, Preset::Full];
const HSTS_MIN: i64 = 180 * 86_400;
const HPKP_MIN: i64 = 30 * 86_400;
const PATH: &str = "/";

const META: CheckMeta = CheckMeta {
    id: "http.headers",
    testssl_id: Some("HSTS"),
    group: "headers",
    title: "HTTP response headers",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Один GET и разбор заголовков.
pub struct Headers;

/// Проверка заголовков в реестре.
pub static HEADERS: Headers = Headers;

const SECURITY: &[(&str, Severity)] = &[
    ("X-Frame-Options", Severity::Ok),
    ("X-Content-Type-Options", Severity::Ok),
    ("Content-Security-Policy", Severity::Ok),
    ("X-Content-Security-Policy", Severity::Info),
    ("X-WebKit-CSP", Severity::Info),
    ("Content-Security-Policy-Report-Only", Severity::Ok),
    ("Expect-CT", Severity::Info),
    ("Permissions-Policy", Severity::Ok),
    ("Cross-Origin-Opener-Policy", Severity::Info),
    ("Cross-Origin-Resource-Policy", Severity::Info),
    ("Cross-Origin-Embedder-Policy", Severity::Info),
    ("X-XSS-Protection", Severity::Info),
    ("Access-Control-Allow-Origin", Severity::Info),
    ("Access-Control-Allow-Credentials", Severity::Info),
    ("Upgrade", Severity::Info),
    ("X-Served-By", Severity::Info),
    ("Referrer-Policy", Severity::Info),
    ("X-UA-Compatible", Severity::Info),
    ("Cache-Control", Severity::Info),
    ("Pragma", Severity::Info),
];

const APP_BANNERS: &[&str] = &[
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Version",
    "Liferay-Portal",
    "X-TYPO3-Parsetime",
    "X-OWA-Version",
    "MicrosoftSharePointTeamServices",
];

impl Check for Headers {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn cost(&self, _facts: &TargetFacts) -> Cost {
        Cost::exact(1)
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let Some(connector) = ctx.connector else {
                return CheckOutcome::not_tested(&META, "network is disabled");
            };
            if ctx.cancel.is_cancelled() {
                return CheckOutcome::not_tested(&META, "scan interrupted");
            }
            if ctx.target.starttls.is_some() {
                return CheckOutcome::not_applicable(
                    &META,
                    "HTTP headers do not apply to STARTTLS",
                );
            }
            let target = Target::new(ctx.target.host.clone(), ctx.target.port);
            let mut conn = match connector.connect(&target, ctx.stats).await {
                Ok(conn) => conn,
                Err(error) => return CheckOutcome::not_tested(&META, &error.to_string()),
            };
            let timeout = conn.timeouts().handshake;
            let host_header = if ctx.target.port == 443 {
                ctx.target.host.clone()
            } else {
                format!("{}:{}", ctx.target.host, ctx.target.port)
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            match tls_session::http::http_get(
                conn.stream_mut(),
                &ctx.target.host,
                &host_header,
                timeout,
            )
            .await
            {
                Ok(response) => CheckOutcome::ok(assess(&response, now)),
                Err(error) => CheckOutcome::not_tested(&META, &error.to_string()),
            }
        })
    }
}

fn assess(response: &HttpResponse, now: i64) -> Vec<CheckResult> {
    let mut results = Vec::new();
    results.extend(hsts(response));
    results.extend(hpkp(response));
    results.extend(banners(response));
    results.extend(cookies(response));
    results.extend(security(response));
    results.push(breach(response));
    results.extend(clock(response, now));
    results
}

fn finding(suffix: &str, id: &str, severity: Severity, text: &str) -> CheckResult {
    row(&META, suffix, id, "headers", severity, text)
}

fn values<'a>(response: &'a HttpResponse, name: &str) -> Vec<&'a str> {
    response
        .headers
        .iter()
        .filter(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn has_word(value: &str, word: &str) -> bool {
    value
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|token| token.eq_ignore_ascii_case(word))
}

fn hsts(response: &HttpResponse) -> Vec<CheckResult> {
    let found = values(response, "Strict-Transport-Security");
    let Some(first) = found.first() else {
        return vec![finding("hsts", "HSTS", Severity::Low, "not offered")];
    };
    let mut results = Vec::new();
    if found.len() > 1 {
        results.push(finding(
            "hsts_multiple",
            "HSTS_multiple",
            Severity::Medium,
            "Multiple HSTS headers. Using first header",
        ));
    }
    match hsts_age(first) {
        Err(AgeError::Missing) => results.push(finding(
            "hsts_time",
            "HSTS_time",
            Severity::Medium,
            "misconfiguration, parameter max-age (recommended > 15552000 seconds = 180 days) missing",
        )),
        Err(AgeError::NotNumber) => results.push(finding(
            "hsts_time",
            "HSTS_time",
            Severity::Medium,
            "misconfiguration, specified not a number for max-age",
        )),
        Ok(0) => results.push(finding(
            "hsts_time",
            "HSTS_time",
            Severity::Low,
            "0. HSTS is disabled",
        )),
        Ok(seconds) if seconds >= HSTS_MIN => {
            let days = seconds / 86_400;
            results.push(finding(
                "hsts_time",
                "HSTS_time",
                Severity::Ok,
                &format!("{days} days (={seconds} seconds) > {HSTS_MIN} seconds"),
            ));
        }
        Ok(seconds) => {
            let days = seconds / 86_400;
            results.push(finding(
                "hsts_time",
                "HSTS_time",
                Severity::Medium,
                &format!(
                    "max-age too short. {days} days (={seconds} seconds) < {HSTS_MIN} seconds"
                ),
            ));
        }
    }
    let subdomains = if has_word(first, "includeSubDomains") {
        ("OK", "includes subdomains")
    } else {
        ("INFO", "only for this domain")
    };
    results.push(finding(
        "hsts_subdomains",
        "HSTS_subdomains",
        sev(subdomains.0),
        subdomains.1,
    ));
    let preload = if has_word(first, "preload") {
        ("OK", "domain IS marked for preloading")
    } else {
        ("INFO", "domain is NOT marked for preloading")
    };
    results.push(finding(
        "hsts_preload",
        "HSTS_preload",
        sev(preload.0),
        preload.1,
    ));
    results
}

enum AgeError {
    Missing,
    NotNumber,
}

fn hsts_age(value: &str) -> Result<i64, AgeError> {
    let Some((_, after)) = value.split_once('=') else {
        return Err(AgeError::Missing);
    };
    let token = after
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    if token.is_empty() {
        return Err(AgeError::Missing);
    }
    token.parse().map_err(|_| AgeError::NotNumber)
}

fn hpkp(response: &HttpResponse) -> Vec<CheckResult> {
    let pins = values(response, "Public-Key-Pins");
    let report_only = values(response, "Public-Key-Pins-Report-Only");
    if pins.is_empty() && report_only.is_empty() {
        return vec![finding(
            "hpkp",
            "HPKP",
            Severity::Info,
            "No support for HTTP Public Key Pinning",
        )];
    }
    let mut results = Vec::new();
    if pins.len() > 1 {
        results.push(finding(
            "hpkp_error",
            "HPKP_error",
            Severity::Medium,
            "multiple Public-Key-Pins in header",
        ));
    }
    if pins.is_empty() && report_only.len() > 1 {
        results.push(finding(
            "hpkp_notice",
            "HPKP_notice",
            Severity::Info,
            "multiple Public-Key-Pins-Report-Only in header",
        ));
    }
    let first = pins
        .first()
        .copied()
        .or_else(|| report_only.first().copied())
        .unwrap_or("");
    if pins.is_empty() {
        results.push(finding(
            "hpkp_report_only",
            "HPKP_SPKIs",
            Severity::Info,
            "Only Public-Key-Pins-Report-Only",
        ));
    }
    let count = first.to_ascii_lowercase().matches("pin-sha").count();
    if count <= 1 {
        results.push(finding(
            "hpkp_keys",
            "HPKP_SPKIs",
            Severity::High,
            "Only one key pinned",
        ));
    } else {
        results.push(finding(
            "hpkp_keys",
            "HPKP_SPKIs",
            Severity::Ok,
            &format!("{count} keys pinned in header"),
        ));
    }
    let age = hpkp_age(first);
    let days = age / 86_400;
    if age >= HPKP_MIN {
        results.push(finding(
            "hpkp_age",
            "HPKP_age",
            Severity::Ok,
            &format!("HPKP age is set to {days} days ({age} sec)"),
        ));
    } else {
        results.push(finding(
            "hpkp_age",
            "HPKP_age",
            Severity::Medium,
            &format!(
                "age is set to {days} days ({age} sec) < {HPKP_MIN} s = 30 days is not good enough."
            ),
        ));
    }
    let scope = if has_word(first, "includeSubDomains") {
        "is valid for subdomains as well"
    } else {
        "is valid for this domain only"
    };
    results.push(finding(
        "hpkp_subdomains",
        "HPKP_subdomains",
        Severity::Info,
        scope,
    ));
    let preload = if has_word(first, "preload") {
        "IS marked for browser preloading"
    } else {
        "NOT marked for browser preloading"
    };
    results.push(finding(
        "hpkp_preload",
        "HPKP_preload",
        Severity::Info,
        preload,
    ));
    results.push(finding(
        "hpkp_match",
        "HPKP_SPKImatch",
        Severity::Info,
        "not compared: host certificate SPKI is not checked by this build",
    ));
    results.push(finding(
        "hpkp_backup",
        "HPKP_backup",
        Severity::Info,
        "not compared: backup pins need a host certificate match",
    ));
    results
}

fn hpkp_age(value: &str) -> i64 {
    let lower = value.to_ascii_lowercase();
    let Some(rest) = lower.split("max-age").nth(1) else {
        return 0;
    };
    let digits: String = rest
        .chars()
        .skip_while(|ch| !ch.is_ascii_digit())
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse().unwrap_or(0)
}

fn banners(response: &HttpResponse) -> Vec<CheckResult> {
    let mut results = Vec::new();
    match values(response, "Server").first().copied() {
        None => results.push(finding(
            "banner_server",
            "banner_server",
            Severity::Info,
            "No Server banner line in header, interesting!",
        )),
        Some("") => results.push(finding(
            "banner_server",
            "banner_server",
            Severity::Info,
            "Server banner is empty",
        )),
        Some(value) => results.push(finding(
            "banner_server",
            "banner_server",
            Severity::Info,
            value,
        )),
    }
    let apps: Vec<String> = response
        .headers
        .iter()
        .filter(|(name, _)| {
            APP_BANNERS
                .iter()
                .any(|banner| name.eq_ignore_ascii_case(banner))
        })
        .map(|(name, value)| format!("{name}: {value}"))
        .collect();
    if apps.is_empty() {
        results.push(finding(
            "banner_application",
            "banner_application",
            Severity::Info,
            "No application banner found",
        ));
    } else {
        results.push(finding(
            "banner_application",
            "banner_application",
            Severity::Info,
            &apps.join(", "),
        ));
    }
    let proxies = proxy_lines(response);
    let mut proxy = if proxies.is_empty() {
        finding(
            "banner_reverseproxy",
            "banner_reverseproxy",
            Severity::Info,
            "--",
        )
    } else {
        finding(
            "banner_reverseproxy",
            "banner_reverseproxy",
            Severity::Info,
            &proxies.join(", "),
        )
    };
    proxy.cwe = vec!["CWE-200".to_owned()];
    results.push(proxy);
    results
}

fn proxy_lines(response: &HttpResponse) -> Vec<String> {
    response
        .headers
        .iter()
        .filter(|(name, _)| is_proxy(name))
        .map(|(name, value)| format!("{name}: {value}"))
        .collect()
}

fn is_proxy(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "via" | "x-varnish" | "x-server-name" | "x-server-port" | "forwarded"
    ) || lower.starts_with("x-cache")
        || lower.starts_with("x-squid")
        || lower.starts_with("x-forwarded")
        || lower.starts_with("forwarded")
}

fn cookies(response: &HttpResponse) -> Vec<CheckResult> {
    let lines: Vec<&str> = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.as_str())
        .collect();
    let note = redirect_note(response.status);
    let mut results = vec![finding(
        "cookie_count",
        "cookie_count",
        Severity::Info,
        &format!("{} at \"{PATH}\"{note}", lines.len()),
    )];
    if lines.is_empty() {
        return results;
    }
    let secure = lines
        .iter()
        .filter(|line| line.to_ascii_lowercase().contains("secure"))
        .count();
    let httponly = lines
        .iter()
        .filter(|line| line.to_ascii_lowercase().contains("httponly"))
        .count();
    let secure_text = if secure == lines.len() {
        (
            Severity::Ok,
            format!("All ({}) at \"{PATH}\" marked as secure", lines.len()),
        )
    } else {
        (
            Severity::Info,
            format!("{secure}/{} at \"{PATH}\" marked as secure", lines.len()),
        )
    };
    results.push(finding(
        "cookie_secure",
        "cookie_secure",
        secure_text.0,
        &secure_text.1,
    ));
    let httponly_text = if httponly == lines.len() {
        (
            Severity::Ok,
            format!(
                "All ({}) at \"{PATH}\" marked as HttpOnly{note}",
                lines.len()
            ),
        )
    } else {
        (
            Severity::Info,
            format!(
                "{httponly}/{} at \"{PATH}\" marked as HttpOnly{note}",
                lines.len()
            ),
        )
    };
    results.push(finding(
        "cookie_httponly",
        "cookie_httponly",
        httponly_text.0,
        &httponly_text.1,
    ));
    results.extend(f5_cookies(&lines));
    results
}

fn redirect_note(status: u16) -> &'static str {
    let text = status.to_string();
    if text.contains("20") {
        ""
    } else if status == 301 || status == 302 {
        " (30x detected, better try target URL of 30x)"
    } else {
        " (maybe missed the application)"
    }
}

fn f5_cookies(lines: &[&str]) -> Vec<CheckResult> {
    let mut results = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.split(';').next().unwrap_or(value).trim();
        let name = name.trim();
        if let Some((ip, port)) = f5_oldstyle(value) {
            let mut row = finding(
                "cookie_bigip_f5",
                "cookie_bigip_f5",
                Severity::Medium,
                &format!(
                    "Information leakage: F5 cookie {name} {value} is default IPv4 pool member {ip}:{port}"
                ),
            );
            row.cwe = vec!["CWE-212".to_owned()];
            results.push(row);
        } else if value.starts_with('!') && value.ends_with('=') && value.len() == 81 {
            let mut row = finding(
                "cookie_bigip_f5",
                "cookie_bigip_f5",
                Severity::Info,
                &format!("encrypted F5 cookie named {name}"),
            );
            row.cwe = vec!["CWE-212".to_owned()];
            results.push(row);
        }
    }
    results
}

fn f5_oldstyle(value: &str) -> Option<(String, u16)> {
    let mut parts = value.split('.');
    let ip_text = parts.next()?;
    let port_text = parts.next()?;
    let tail = parts.next()?;
    if parts.next().is_some()
        || tail != "0000"
        || !(8..=10).contains(&ip_text.len())
        || !(3..=5).contains(&port_text.len())
        || !ip_text.bytes().all(|byte| byte.is_ascii_digit())
        || !port_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let ip_num: u32 = ip_text.parse().ok()?;
    let port_num: u32 = port_text.parse().ok()?;
    let hex = format!("{ip_num:08x}");
    let octets = [
        u8::from_str_radix(&hex[0..2], 16).ok()?,
        u8::from_str_radix(&hex[2..4], 16).ok()?,
        u8::from_str_radix(&hex[4..6], 16).ok()?,
        u8::from_str_radix(&hex[6..8], 16).ok()?,
    ];
    let ip = format!("{}.{}.{}.{}", octets[3], octets[2], octets[1], octets[0]);
    let port_hex = format!("{port_num:04x}");
    let swapped = format!("{}{}", &port_hex[2..4], &port_hex[0..2]);
    let port = u16::from_str_radix(&swapped, 16).ok()?;
    Some((ip, port))
}

fn security(response: &HttpResponse) -> Vec<CheckResult> {
    let mut results = Vec::new();
    for (name, severity) in SECURITY {
        let found = values(response, name);
        let Some(first) = found.first() else {
            continue;
        };
        if found.len() > 1 {
            results.push(finding(
                &format!("{name}_multiple"),
                &format!("{name}_multiple"),
                Severity::Medium,
                &format!("Multiple {name} headers. Using first header: {first}"),
            ));
        }
        results.push(finding(name, name, *severity, first));
    }
    if results.is_empty() {
        results.push(finding(
            "security_headers",
            "security_headers",
            Severity::Medium,
            "--",
        ));
    }
    results
}

fn breach(response: &HttpResponse) -> CheckResult {
    let encoding = values(response, "Content-Encoding");
    let disclaimer = " - only supplied \"/\" tested";
    let Some(value) = encoding.first().filter(|value| !value.is_empty()) else {
        let mut row = finding(
            "breach",
            "BREACH",
            Severity::Ok,
            &format!("not vulnerable, no gzip/deflate/compress/br HTTP compression{disclaimer}"),
        );
        row.cve = vec!["CVE-2013-3587".to_owned()];
        row.cwe = vec!["CWE-310".to_owned()];
        return row;
    };
    let mut row = finding(
        "breach",
        "BREACH",
        Severity::Medium,
        &format!(
            "potentially VULNERABLE, {value} HTTP compression detected{disclaimer}. Can be ignored for static pages or if no secrets in the page"
        ),
    );
    row.cve = vec!["CVE-2013-3587".to_owned()];
    row.cwe = vec!["CWE-310".to_owned()];
    row
}

fn clock(response: &HttpResponse, now: i64) -> Vec<CheckResult> {
    let dates = values(response, "Date");
    let Some(raw) = dates.first() else {
        return vec![finding(
            "clock",
            "HTTP_clock_skew",
            Severity::Info,
            "Got no HTTP time, maybe try different URL?",
        )];
    };
    let mut results = vec![finding(
        "header_time",
        "HTTP_headerTime",
        Severity::Info,
        raw,
    )];
    let age = values(response, "Age");
    let mut skew_age = 0_i64;
    if let Some(raw_age) = age.first() {
        if raw_age.bytes().all(|byte| byte.is_ascii_digit()) && !raw_age.is_empty() {
            skew_age = raw_age.parse().unwrap_or(0);
            results.push(finding(
                "header_age",
                "HTTP_headerAge",
                Severity::Info,
                &format!("{raw_age} seconds"),
            ));
        } else {
            results.push(finding(
                "header_age",
                "HTTP_headerAge",
                Severity::Low,
                &format!("{raw_age} was not a non-negative integer, see RFC 7234, sec 1.2.1."),
            ));
        }
    }
    let text = match imf_fixdate(raw) {
        Some(stamp) => {
            let skew = stamp + skew_age - now;
            let shown = if skew > 0 {
                format!("+{skew}")
            } else {
                skew.to_string()
            };
            format!("{shown} seconds from localtime")
        }
        None => format!("remote: {raw}"),
    };
    results.insert(
        0,
        finding("clock", "HTTP_clock_skew", Severity::Info, &text),
    );
    results
}

fn imf_fixdate(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    let day: u32 = parts.get(1)?.parse().ok()?;
    let month = month_num(parts.get(2)?)?;
    let year: i32 = parts.get(3)?.parse().ok()?;
    let time: Vec<&str> = parts.get(4)?.split(':').collect();
    if time.len() != 3 {
        return None;
    }
    let hour: u32 = time.first()?.parse().ok()?;
    let minute: u32 = time.get(1)?.parse().ok()?;
    let second: u32 = time.get(2)?.parse().ok()?;
    if hour > 23 || minute > 59 || second > 60 || day == 0 || day > 31 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn month_num(name: &str) -> Option<u32> {
    match name {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * u64::from(mp) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era) * 146_097 + i64::try_from(doe).unwrap_or(0) - 719_468
}

fn sev(name: &str) -> Severity {
    if name == "OK" {
        Severity::Ok
    } else {
        Severity::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            status,
            reason: "OK".to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    fn text<'a>(rows: &'a [CheckResult], id: &str) -> &'a str {
        &rows
            .iter()
            .find(|row| row.testssl_id.as_deref() == Some(id))
            .unwrap_or_else(|| panic!("missing {id}"))
            .finding
            .0
    }

    fn severity(rows: &[CheckResult], id: &str) -> Severity {
        rows.iter()
            .find(|row| row.testssl_id.as_deref() == Some(id))
            .unwrap_or_else(|| panic!("missing {id}"))
            .severity
            .unwrap_or_else(|| panic!("no severity {id}"))
    }

    #[test]
    fn missing_hsts_is_low_and_missing_security_headers_are_medium() {
        let rows = assess(&response(200, &[]), 0);
        assert_eq!(text(&rows, "HSTS"), "not offered");
        assert_eq!(severity(&rows, "HSTS"), Severity::Low);
        assert_eq!(text(&rows, "security_headers"), "--");
        assert_eq!(severity(&rows, "security_headers"), Severity::Medium);
        assert_eq!(
            text(&rows, "HPKP"),
            "No support for HTTP Public Key Pinning"
        );
        assert!(text(&rows, "BREACH").contains("not vulnerable"));
    }

    #[test]
    fn long_hsts_with_preload_is_ok() {
        let rows = assess(
            &response(
                200,
                &[(
                    "Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains; preload",
                )],
            ),
            0,
        );
        assert_eq!(severity(&rows, "HSTS_time"), Severity::Ok);
        assert_eq!(text(&rows, "HSTS_subdomains"), "includes subdomains");
        assert_eq!(
            text(&rows, "HSTS_preload"),
            "domain IS marked for preloading"
        );
        assert!(
            rows.iter()
                .all(|row| row.testssl_id.as_deref() != Some("HSTS"))
        );
    }

    #[test]
    fn zero_hsts_age_disables_the_policy() {
        let rows = assess(
            &response(200, &[("Strict-Transport-Security", "max-age=0")]),
            0,
        );
        assert_eq!(text(&rows, "HSTS_time"), "0. HSTS is disabled");
        assert_eq!(severity(&rows, "HSTS_time"), Severity::Low);
    }

    #[test]
    fn f5_cookie_decodes_to_the_pool_member() {
        let rows = assess(
            &response(
                200,
                &[("Set-Cookie", "BIGipServerpool=16777226.47873.0000; path=/")],
            ),
            0,
        );
        assert!(
            text(&rows, "cookie_bigip_f5").contains("10.0.0.1:443"),
            "{}",
            text(&rows, "cookie_bigip_f5")
        );
        assert_eq!(severity(&rows, "cookie_secure"), Severity::Info);
    }

    #[test]
    fn imf_fixdate_matches_the_rfc_example() {
        assert_eq!(
            imf_fixdate("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
    }

    #[test]
    fn clock_skew_uses_the_supplied_clock() {
        let rows = assess(
            &response(200, &[("Date", "Sun, 06 Nov 1994 08:49:37 GMT")]),
            784_111_777,
        );
        assert_eq!(text(&rows, "HTTP_clock_skew"), "0 seconds from localtime");
    }
}
