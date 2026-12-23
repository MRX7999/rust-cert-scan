//! Trait проверки и результат её выполнения (ARCH 4.1).

use std::future::Future;
use std::pin::Pin;

use output::{CheckResult, Finding, Severity, Status};
use serde_json::Value;

use crate::ctx::CheckCtx;
use crate::facts::{FactId, TargetFacts};
use crate::meta::{Applicability, CheckMeta, Cost};

/// Упакованный future без зависимости от крейта `futures`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Проверка. Реализации — статические значения в реестре.
pub trait Check: Send + Sync {
    /// id, группа, заголовок, CVE, CWE, признак offensive, пресеты.
    fn meta(&self) -> &'static CheckMeta;
    /// Факты, без которых проверка не запускается.
    fn requires(&self) -> &'static [FactId] {
        &[]
    }
    /// Факты, которые используются, если уже есть, но не обязательны.
    fn wants(&self) -> &'static [FactId] {
        &[]
    }
    /// Факты, которые проверка записывает в кэш.
    fn provides(&self) -> &'static [FactId] {
        &[]
    }
    /// Оценка числа соединений с учётом известных фактов.
    fn cost(&self, facts: &TargetFacts) -> Cost;
    /// Применима ли проверка.
    fn applicable(&self, _facts: &TargetFacts) -> Applicability {
        Applicability::Applicable
    }
    /// Выполнение. Соединения — только через `ctx.connector`.
    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome>;
}

/// Итог проверки: статус и находки. Пустой список при `Ok` допустим
/// только для проверок, которые лишь собирают факты.
pub struct CheckOutcome {
    /// Статус выполнения.
    pub status: Status,
    /// Находки.
    pub results: Vec<CheckResult>,
}

impl CheckOutcome {
    /// Успех с находками.
    pub fn ok(results: Vec<CheckResult>) -> Self {
        Self {
            status: Status::Ok,
            results,
        }
    }

    /// Неприменимо: одна находка без оценки с причиной.
    pub fn not_applicable(meta: &CheckMeta, reason: &str) -> Self {
        Self::single(meta, Status::NotApplicable, None, reason, None)
    }

    /// Нет измерения (обрыв, отмена): не маскируется под OK.
    pub fn not_tested(meta: &CheckMeta, reason: &str) -> Self {
        Self::single(meta, Status::NotTested, None, reason, None)
    }

    /// Ошибка выполнения с описанием.
    pub fn error(meta: &CheckMeta, message: &str) -> Self {
        Self::single(
            meta,
            Status::Error,
            None,
            message,
            Some(Value::String(message.to_owned())),
        )
    }

    fn single(
        meta: &CheckMeta,
        status: Status,
        severity: Option<Severity>,
        text: &str,
        error: Option<Value>,
    ) -> Self {
        Self {
            status,
            results: vec![result(meta, status, severity, text, error)],
        }
    }
}

/// Находка по метаданным проверки.
pub fn finding(meta: &CheckMeta, severity: Severity, text: impl Into<String>) -> CheckResult {
    result(meta, Status::Ok, Some(severity), &text.into(), None)
}

fn result(
    meta: &CheckMeta,
    status: Status,
    severity: Option<Severity>,
    text: &str,
    error: Option<Value>,
) -> CheckResult {
    CheckResult {
        id: meta.id.to_owned(),
        testssl_id: meta.testssl_id.map(str::to_owned),
        group: meta.group.to_owned(),
        title: meta.title.to_owned(),
        status,
        severity,
        finding: Finding(text.to_owned()),
        cve: meta.cve.iter().map(|s| (*s).to_owned()).collect(),
        cwe: meta.cwe.iter().map(|s| (*s).to_owned()).collect(),
        hint: None,
        raw: Value::Null,
        duration_ms: None,
        connections: None,
        error,
    }
}
