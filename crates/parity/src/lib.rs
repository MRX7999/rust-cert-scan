//! Полный аналог testssl.sh 3.2.5.
//!
//! Крейт повторяет порядок разделов, тексты, идентификаторы и уровни оценок
//! testssl.sh. Наступательные проверки (Heartbleed, CCS, Ticketbleed, ROBOT)
//! не отправляются: эталон для сравнения — `testssl.sh --ids-friendly`.

pub mod data;
pub mod report;
pub mod tls;
