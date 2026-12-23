//! Находки, которые следуют из уже измеренных фактов.
//!
//! Это условия уязвимости (протокол или шифр предложен), а не активные
//! эксплойты. Heartbleed, CCS, ROBOT и Ticketbleed здесь нет: они требуют
//! специально сформированных сообщений и чтения ответа сервера.

use output::{CheckResult, Severity};

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::{CipherInventory, DhSize, FactId, ProtocolSet, TargetFacts};
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::{row, with_cve};

const PRESETS: [Preset; 2] = [Preset::Default, Preset::Full];

const VULN: CheckMeta = CheckMeta {
    id: "vuln.derived",
    testssl_id: None,
    group: "vulnerabilities",
    title: "Vulnerabilities derived from negotiated parameters",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

const RATING_META: CheckMeta = CheckMeta {
    id: "rating.local",
    testssl_id: Some("overall_grade"),
    group: "rating",
    title: "Local grade",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Условия уязвимостей по фактам.
pub struct Vulns;

/// Локальная оценка. Это не шкала SSL Labs.
pub struct Rating;

pub static VULNS: Vulns = Vulns;
pub static RATING: Rating = Rating;

fn vuln(id: &str, severity: Severity, text: &str, cve: &[&str]) -> CheckResult {
    with_cve(row(&VULN, id, id, "vulnerabilities", severity, text), cve)
}

fn absent(id: &str) -> CheckResult {
    row(
        &VULN,
        id,
        id,
        "vulnerabilities",
        Severity::Ok,
        "not vulnerable",
    )
}

pub(crate) struct Grade {
    grade: &'static str,
    score: u8,
    reasons: Vec<String>,
}

fn worse<'a>(current: &'a str, cap: &'a str) -> &'a str {
    fn rank(grade: &str) -> u8 {
        match grade {
            "A+" => 0,
            "A" => 1,
            "B" => 2,
            "C" => 3,
            _ => 4,
        }
    }
    if rank(cap) > rank(current) {
        cap
    } else {
        current
    }
}

pub(crate) fn grade(
    protocols: &ProtocolSet,
    ciphers: &CipherInventory,
    dh: Option<usize>,
) -> Grade {
    let mut grade = "A+";
    let mut reasons = Vec::new();
    let cap = |grade: &'static str, reasons: &mut Vec<String>, next: &'static str, why: &str| {
        let updated = worse(grade, next);
        if updated != grade {
            reasons.push(why.to_owned());
        }
        updated
    };
    if protocols.sslv2 == Some(true) {
        grade = cap(grade, &mut reasons, "F", "SSLv2 offered");
    }
    if protocols.sslv3 == Some(true) {
        grade = cap(grade, &mut reasons, "F", "SSLv3 offered");
    }
    if ciphers
        .hits
        .iter()
        .any(|hit| hit.null || hit.anon || hit.export)
    {
        grade = cap(grade, &mut reasons, "F", "null, anonymous or export cipher");
    }
    if protocols.tls12 != Some(true) && protocols.tls13 != Some(true) {
        grade = cap(grade, &mut reasons, "F", "neither TLS 1.2 nor TLS 1.3");
    }
    if ciphers.tls10_cbc || protocols.tls10 == Some(true) {
        grade = cap(grade, &mut reasons, "B", "TLS 1.0 offered");
    }
    if protocols.tls11 == Some(true) {
        grade = cap(grade, &mut reasons, "B", "TLS 1.1 offered");
    }
    if ciphers.hits.iter().any(|hit| hit.rc4) {
        grade = cap(grade, &mut reasons, "B", "RC4 offered");
    }
    if ciphers.hits.iter().any(|hit| hit.bits64) {
        grade = cap(grade, &mut reasons, "C", "64-bit block cipher");
    }
    let fs = ciphers.hits.iter().any(|hit| hit.fs)
        || protocols.tls13 == Some(true)
        || !ciphers.order.is_empty() && ciphers.hits.iter().any(|hit| hit.fs);
    if !fs && (protocols.tls12 == Some(true) || protocols.tls13 == Some(true)) {
        grade = cap(grade, &mut reasons, "B", "forward secrecy not observed");
    }
    if protocols.tls13 != Some(true) {
        grade = cap(grade, &mut reasons, "A", "TLS 1.3 not offered");
    }
    if dh.is_some_and(|bits| bits < 2048) {
        grade = cap(grade, &mut reasons, "B", "DH shorter than 2048 bits");
    }
    let score = match grade {
        "A+" => 95,
        "A" => 90,
        "B" => 75,
        "C" => 50,
        _ => 20,
    };
    Grade {
        grade,
        score,
        reasons,
    }
}

impl Check for Vulns {
    fn meta(&self) -> &'static CheckMeta {
        &VULN
    }

    fn requires(&self) -> &'static [FactId] {
        &[FactId::Protocols]
    }

    fn wants(&self) -> &'static [FactId] {
        &[FactId::CiphersByProto, FactId::DhParams]
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::FREE
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let Some(protocols) = ctx.facts.get::<ProtocolSet>() else {
                return CheckOutcome::not_tested(&VULN, "protocol facts are missing");
            };
            let ciphers = ctx.facts.get::<CipherInventory>();
            let dh = ctx.facts.get::<DhSize>().and_then(|item| item.bits);
            let mut results = Vec::new();
            results.push(if protocols.sslv3 == Some(true) {
                vuln(
                    "POODLE_SSL",
                    Severity::High,
                    "vulnerable: SSLv3 offered",
                    &["CVE-2014-3566"],
                )
            } else if protocols.sslv3 == Some(false) {
                absent("POODLE_SSL")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "POODLE_SSL",
                    "POODLE_SSL",
                    "vulnerabilities",
                    "SSLv3 was not measured",
                )
            });
            results.push(if protocols.sslv2 == Some(true) {
                vuln(
                    "DROWN",
                    Severity::High,
                    "vulnerable: SSLv2 offered; cross-protocol check not run",
                    &["CVE-2016-0800"],
                )
            } else if protocols.sslv2 == Some(false) {
                absent("DROWN")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "DROWN",
                    "DROWN",
                    "vulnerabilities",
                    "SSLv2 was not measured",
                )
            });
            let cbc10 = ciphers.as_ref().is_some_and(|item| item.tls10_cbc);
            results.push(if cbc10 {
                vuln(
                    "BEAST",
                    Severity::Low,
                    "vulnerable: CBC cipher selected in TLS 1.0",
                    &["CVE-2011-3389"],
                )
            } else if protocols.tls10 == Some(false) {
                absent("BEAST")
            } else if ciphers.is_none() {
                crate::report::unmeasured(
                    &VULN,
                    "BEAST",
                    "BEAST",
                    "vulnerabilities",
                    "cipher survey was not run",
                )
            } else {
                absent("BEAST")
            });
            let sweet = ciphers
                .as_ref()
                .is_some_and(|item| item.hits.iter().any(|hit| hit.bits64));
            results.push(if sweet {
                vuln(
                    "SWEET32",
                    Severity::Low,
                    "vulnerable: 64-bit block cipher offered",
                    &["CVE-2016-2183"],
                )
            } else if ciphers.is_some() {
                absent("SWEET32")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "SWEET32",
                    "SWEET32",
                    "vulnerabilities",
                    "cipher survey was not run",
                )
            });
            let rc4 = ciphers
                .as_ref()
                .is_some_and(|item| item.hits.iter().any(|hit| hit.rc4));
            results.push(if rc4 {
                vuln(
                    "RC4",
                    Severity::Medium,
                    "vulnerable: RC4 offered",
                    &["CVE-2013-2566"],
                )
            } else if ciphers.is_some() {
                absent("RC4")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "RC4",
                    "RC4",
                    "vulnerabilities",
                    "cipher survey was not run",
                )
            });
            let freak = ciphers
                .as_ref()
                .is_some_and(|item| item.hits.iter().any(|hit| hit.export_rsa));
            results.push(if freak {
                vuln(
                    "FREAK",
                    Severity::High,
                    "vulnerable: export RSA cipher offered",
                    &["CVE-2015-0204"],
                )
            } else if ciphers.is_some() {
                absent("FREAK")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "FREAK",
                    "FREAK",
                    "vulnerabilities",
                    "cipher survey was not run",
                )
            });
            let logjam = ciphers
                .as_ref()
                .is_some_and(|item| item.hits.iter().any(|hit| hit.export_dhe))
                || dh.is_some_and(|bits| bits < 1024);
            results.push(if logjam {
                vuln(
                    "LOGJAM",
                    Severity::High,
                    "vulnerable: export DHE or DH shorter than 1024 bits",
                    &["CVE-2015-4000"],
                )
            } else if dh.is_some_and(|bits| bits < 2048) {
                vuln(
                    "LOGJAM",
                    Severity::Low,
                    "DH shorter than 2048 bits",
                    &["CVE-2015-4000"],
                )
            } else if ciphers.is_some() {
                absent("LOGJAM")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "LOGJAM",
                    "LOGJAM",
                    "vulnerabilities",
                    "cipher survey was not run",
                )
            });
            let lucky = ciphers
                .as_ref()
                .is_some_and(|item| item.hits.iter().any(|hit| hit.cbc));
            results.push(if lucky {
                vuln(
                    "LUCKY13",
                    Severity::Low,
                    "CBC cipher offered; padding-oracle condition, exploit not run",
                    &["CVE-2013-0169"],
                )
            } else if ciphers.is_some() {
                absent("LUCKY13")
            } else {
                crate::report::unmeasured(
                    &VULN,
                    "LUCKY13",
                    "LUCKY13",
                    "vulnerabilities",
                    "cipher survey was not run",
                )
            });
            results.push(if protocols.compression {
                vuln(
                    "CRIME_TLS",
                    Severity::Medium,
                    "vulnerable: TLS compression selected",
                    &["CVE-2012-4929"],
                )
            } else {
                absent("CRIME_TLS")
            });
            CheckOutcome::ok(results)
        })
    }
}

impl Check for Rating {
    fn meta(&self) -> &'static CheckMeta {
        &RATING_META
    }

    fn requires(&self) -> &'static [FactId] {
        &[FactId::Protocols]
    }

    fn wants(&self) -> &'static [FactId] {
        &[FactId::CiphersByProto, FactId::DhParams]
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::FREE
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let Some(protocols) = ctx.facts.get::<ProtocolSet>() else {
                return CheckOutcome::not_tested(&RATING_META, "protocol facts are missing");
            };
            if protocols.tls12.is_none() && protocols.tls13.is_none() && protocols.sslv3.is_none() {
                return CheckOutcome::not_tested(&RATING_META, "no protocol measurement");
            }
            let empty = CipherInventory::default();
            let ciphers = ctx.facts.get::<CipherInventory>();
            let dh = ctx.facts.get::<DhSize>().and_then(|item| item.bits);
            let graded = grade(protocols.as_ref(), ciphers.as_deref().unwrap_or(&empty), dh);
            let mut results = vec![
                row(
                    &RATING_META,
                    "grade",
                    "overall_grade",
                    "rating",
                    Severity::Info,
                    &format!("{} (certscan cap table, not SSL Labs)", graded.grade),
                ),
                row(
                    &RATING_META,
                    "score",
                    "final_score",
                    "rating",
                    Severity::Info,
                    &graded.score.to_string(),
                ),
            ];
            if let Some(reason) = graded.reasons.first() {
                results.push(row(
                    &RATING_META,
                    "cap",
                    "grade_cap_reason_1",
                    "rating",
                    Severity::Info,
                    reason,
                ));
            }
            CheckOutcome::ok(results)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sslv3_caps_the_grade_at_f() {
        let protocols = ProtocolSet {
            sslv3: Some(true),
            tls12: Some(true),
            ..Default::default()
        };
        let graded = grade(&protocols, &CipherInventory::default(), None);
        assert_eq!(graded.grade, "F");
        assert!(graded.reasons.iter().any(|reason| reason.contains("SSLv3")));
    }

    #[test]
    fn tls13_without_legacy_is_a_plus() {
        let protocols = ProtocolSet {
            tls12: Some(true),
            tls13: Some(true),
            sslv2: Some(false),
            sslv3: Some(false),
            tls10: Some(false),
            tls11: Some(false),
            ..Default::default()
        };
        let graded = grade(&protocols, &CipherInventory::default(), None);
        assert_eq!(graded.grade, "A+");
    }
}
