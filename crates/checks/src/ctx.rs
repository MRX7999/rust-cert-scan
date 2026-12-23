//! Контекст выполнения одной проверки (ARCH 4.1).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use net::{ConnStats, Connector, Starttls};

use crate::facts::{FactWriter, TargetFacts};

/// Токен отмены. Планировщик выставляет его по SIGINT или исчерпанию
/// бюджета; проверка обязана опрашивать его между соединениями.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    /// Новый неотменённый токен.
    pub fn new() -> Self {
        Self::default()
    }

    /// Отменить.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Отменён ли.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Адрес цели в той форме, в какой он попадёт в отчёт.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetRef {
    /// Имя или IP из записи цели.
    pub host: String,
    /// Порт.
    pub port: u16,
    /// Если задан, TCP-проба сначала говорит на этом протоколе и только потом шлёт ClientHello.
    pub starttls: Option<Starttls>,
}

/// Всё, что доступно проверке во время `run`.
pub struct CheckCtx<'a> {
    /// Цель.
    pub target: &'a TargetRef,
    /// Кэш фактов цели (чтение).
    pub facts: &'a TargetFacts,
    /// Запись фактов в пределах `provides` этой проверки.
    pub writer: FactWriter,
    /// Единственный способ открыть соединение. `None` — режим без сети
    /// (тесты и `derive`-проверки).
    pub connector: Option<&'a Connector>,
    /// Счётчики соединений области этой проверки.
    pub stats: &'a ConnStats,
    /// Отмена.
    pub cancel: &'a Cancel,
}

impl std::fmt::Debug for CheckCtx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckCtx")
            .field("target", self.target)
            .field("facts", self.facts)
            .field("network", &self.connector.is_some())
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}
