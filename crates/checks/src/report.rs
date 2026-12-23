//! Строки находок с собственным id и id testssl.sh.

use output::{CheckResult, Finding, Severity, Status};

use crate::meta::CheckMeta;

/// Находка с id вида `check.suffix` и заданной группой вывода.
pub(crate) fn row(
    meta: &CheckMeta,
    suffix: &str,
    testssl_id: &str,
    group: &str,
    severity: Severity,
    text: &str,
) -> CheckResult {
    CheckResult {
        id: format!("{}.{}", meta.id, suffix),
        testssl_id: Some(testssl_id.to_owned()),
        group: group.to_owned(),
        title: meta.title.to_owned(),
        status: Status::Ok,
        severity: Some(severity),
        finding: Finding(text.to_owned()),
        cve: Vec::new(),
        cwe: Vec::new(),
        hint: None,
        raw: serde_json::Value::Null,
        duration_ms: None,
        connections: None,
        error: None,
    }
}

/// Измерения не было: строка не выглядит как OK.
pub(crate) fn unmeasured(
    meta: &CheckMeta,
    suffix: &str,
    testssl_id: &str,
    group: &str,
    reason: &str,
) -> CheckResult {
    let mut result = row(
        meta,
        suffix,
        testssl_id,
        group,
        Severity::Info,
        &format!("not tested: {reason}"),
    );
    result.status = Status::NotTested;
    result.severity = None;
    result
}

/// Добавляет CVE к уже собранной строке.
pub(crate) fn with_cve(mut result: CheckResult, cve: &[&str]) -> CheckResult {
    result.cve = cve.iter().map(|item| (*item).to_owned()).collect();
    result
}
