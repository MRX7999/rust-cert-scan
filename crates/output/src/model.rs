//! Отдельные статусы выполнения и оценки: отсутствие измерения не означает OK.

use std::collections::BTreeMap;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Версия собственного документа. К форматам testssl.sh не добавляется.
pub const SCHEMA_VERSION: &str = "1.0";

/// Порядок одновременно задаёт сравнение с порогом --fail-on.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Положительный результат.
    Ok,
    /// Наблюдаемое значение без оценки.
    Info,
    /// Низкая.
    Low,
    /// Средняя.
    Medium,
    /// Высокая.
    High,
    /// Критическая.
    Critical,
}

impl Severity {
    const ALL: [Self; 6] = [
        Self::Ok,
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    /// Точное написание в JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

impl FromStr for Severity {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|s| s.as_str().eq_ignore_ascii_case(value))
            .ok_or("expected OK, INFO, LOW, MEDIUM, HIGH or CRITICAL")
    }
}

/// Статус выполнения отдельной проверки.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Результат получен.
    Ok,
    /// Проверка неприменима.
    NotApplicable,
    /// Нет измерения.
    NotTested,
    /// Проверка пропущена из-за лимита.
    SkippedBudget,
    /// Ошибка выполнения.
    Error,
}

/// Текст находки остаётся JSON-строкой, а не вложенным объектом.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct Finding(pub String);

/// Одна находка. Необязательные поля testssl.sh в собственном формате
/// не подменяют машинный статус, описание ошибки или исходные данные.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct CheckResult {
    /// Собственный стабильный идентификатор.
    pub id: String,
    /// Идентификатор совместимости, если сопоставление известно.
    #[serde(default)]
    pub testssl_id: Option<String>,
    /// Группа вывода.
    pub group: String,
    /// Название проверки.
    pub title: String,
    /// Выполнилась ли проверка.
    pub status: Status,
    /// Без оценки сериализуется именно null.
    pub severity: Option<Severity>,
    /// Пояснение.
    pub finding: Finding,
    /// Связанные CVE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve: Vec<String>,
    /// Связанные CWE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwe: Vec<String>,
    /// Подсказка из исходного отчёта.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Дополнительные поля измерения.
    #[serde(default)]
    pub raw: Value,
    /// Время отдельной проверки, если сохранено в исходном отчёте.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Число соединений этой проверки, когда оно известно.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections: Option<u64>,
    /// Описание ошибки или null.
    #[serde(default)]
    pub error: Option<Value>,
}

impl CheckResult {
    /// Нет положительной оценки, когда проверка не состоялась.
    pub fn assessed(&self) -> Option<Severity> {
        self.severity.filter(|_| self.status == Status::Ok)
    }
}

/// Идентификаторы объекта отчёта. Адрес может отсутствовать у локального файла.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Target {
    /// Метка источника без пути.
    pub input: String,
    /// Имя или локальная метка.
    pub host: String,
    /// Текст адреса или пустая строка.
    pub ip: String,
    /// 4, 6 либо null.
    pub ip_version: Option<u8>,
    /// 0, если порт неприменим.
    pub port: u16,
    /// SNI при наличии.
    pub sni: Option<String>,
    /// Протокол STARTTLS при наличии.
    pub starttls: Option<String>,
    /// Прокси при наличии.
    pub proxy: Option<String>,
    /// Обратная запись при наличии.
    pub rdns: Option<String>,
    /// Тип источника или название службы.
    pub service: String,
}

/// Состояние обработки входного объекта.
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TargetStatus {
    /// Получен полный результат.
    Completed,
    /// Частичный результат.
    Partial,
    /// Объект был недоступен.
    Unreachable,
    /// Вход не относится к TLS.
    NotTls,
    /// Не удалось установить доступность.
    BlockedOrDown,
    /// Обработка завершилась ошибкой.
    Error,
}

/// Группа результатов для одного объекта.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TargetResult {
    /// Метаданные.
    pub target: Target,
    /// Происхождение импортированных данных, если известно.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Value>,
    /// Дополнительная сводка старых документов 1.0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Value>,
    /// Итог обработки.
    pub status: TargetStatus,
    /// UTC, RFC 3339.
    pub started_at: String,
    /// Время обработки.
    pub duration_ms: u64,
    /// Для файлов всегда ноль. В импортированных данных может быть неизвестно.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections: Option<u64>,
    /// Результаты в исходном порядке.
    pub results: Vec<CheckResult>,
    /// Сообщения уровня объекта.
    #[serde(default)]
    pub errors: Vec<Value>,
}

/// Сведения о производителе отчёта.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Scanner {
    /// Имя программы.
    pub name: String,
    /// Версия программы.
    pub version: String,
    /// Ревизия, если известна.
    pub commit: Option<String>,
}

/// Метаданные одного запуска.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ScanMeta {
    /// Идентификатор запуска.
    pub id: String,
    /// Фактическое начало, RFC 3339.
    pub started_at: String,
    /// Фактическое завершение, RFC 3339.
    pub finished_at: String,
    /// Время по монотонным часам.
    pub duration_ms: u64,
    /// На какой момент оценены сроки действия сертификатов.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluated_at: Option<String>,
    /// Очищенные аргументы. Не сохраняем пути к файлам.
    #[serde(default)]
    pub args: Vec<String>,
    /// Набор проверок.
    pub preset: Option<String>,
    /// Профиль.
    pub profile: Option<String>,
    /// Отпечаток конфигурации при наличии.
    pub config_hash: Option<String>,
}

/// Сводка для собственного JSON.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Summary {
    /// Обработано всего.
    pub targets_total: usize,
    /// Полностью обработано.
    pub targets_completed: usize,
    /// Не завершено полностью.
    pub targets_failed: usize,
    /// Сумма только при наличии всех слагаемых.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections_total: Option<u64>,
    /// Только фактические оценки.
    pub by_severity: BTreeMap<Severity, usize>,
    /// Явная отметка о прерывании.
    pub interrupted: bool,
}

impl Summary {
    /// Сводка без объектов: все уровни с нулём, сумма соединений равна нулю.
    #[must_use]
    pub fn empty(interrupted: bool) -> Self {
        Self {
            targets_total: 0,
            targets_completed: 0,
            targets_failed: 0,
            connections_total: Some(0),
            by_severity: Severity::ALL.into_iter().map(|s| (s, 0)).collect(),
            interrupted,
        }
    }

    /// Учитывает один объект; результат совпадает с `from_targets` для того же порядка.
    pub fn add(&mut self, t: &TargetResult) {
        self.targets_total += 1;
        if t.status == TargetStatus::Completed {
            self.targets_completed += 1;
        } else {
            self.targets_failed += 1;
        }
        self.connections_total = self
            .connections_total
            .zip(t.connections)
            .and_then(|(sum, count)| sum.checked_add(count));
        for severity in t.results.iter().filter_map(CheckResult::assessed) {
            *self.by_severity.entry(severity).or_default() += 1;
        }
    }

    /// Считает только результаты, а не служебные строки service и scanTime.
    pub fn from_targets(targets: &[TargetResult], interrupted: bool) -> Self {
        let mut summary = Self::empty(interrupted);
        for t in targets {
            summary.add(t);
        }
        summary
    }
}

/// Вход для всех представлений. Никаких обращений к источникам при смене формата.
#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Report {
    /// Версия формата certscan.
    pub schema_version: String,
    /// Отмечает иллюстративные входные документы, чтобы не выдавать их за новые измерения.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub example_note: Option<String>,
    /// Автор отчёта.
    pub scanner: Scanner,
    /// Метаданные запуска.
    pub scan: ScanMeta,
    /// Объекты в порядке входа.
    pub targets: Vec<TargetResult>,
    /// Сводные показатели.
    pub summary: Summary,
}

impl Report {
    /// Читает сохранённый отчёт 1.0 и пересчитывает сводку из фактических результатов.
    /// Не включает в ошибку содержимое пользовательских строк.
    pub fn from_json(input: &[u8]) -> Result<Self, String> {
        let mut report: Self = serde_json::from_slice(input).map_err(|e| {
            format!(
                "invalid certscan document at line {}, column {}",
                e.line(),
                e.column()
            )
        })?;
        if report.schema_version != SCHEMA_VERSION {
            return Err("unsupported schema_version (expected 1.0)".into());
        }
        super::parse_time(&report.scan.started_at)?;
        super::parse_time(&report.scan.finished_at)?;
        if let Some(at) = &report.scan.evaluated_at {
            super::parse_time(at)?;
        }
        for t in &mut report.targets {
            super::parse_time(&t.started_at)?;
            if t.target.host.is_empty() || t.target.service.is_empty() {
                return Err("missing target host or service".into());
            }
            for check in &mut t.results {
                if check.id.is_empty() || check.testssl_id.as_deref() == Some("") {
                    return Err("empty finding identifier".into());
                }
                check.severity = check.assessed();
            }
        }
        report.summary = Summary::from_targets(&report.targets, report.summary.interrupted);
        Ok(report)
    }

    /// Превышение порога оценивается по самим строкам, а не по входной сводке.
    #[must_use]
    pub fn reaches(&self, level: Severity) -> bool {
        self.targets
            .iter()
            .flat_map(|t| &t.results)
            .filter_map(CheckResult::assessed)
            .any(|s| s >= level)
    }
}
