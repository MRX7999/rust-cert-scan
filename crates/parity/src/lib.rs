//! Полный аналог testssl.sh 3.2.5.
//!
//! Крейт повторяет порядок разделов, тексты, идентификаторы и уровни оценок
//! testssl.sh. Наступательные проверки (Heartbleed, CCS, Ticketbleed, ROBOT)
//! не отправляются. `--active` у бинарника — прежний отчёт по сертификату.

pub mod ctx;
pub mod data;
pub mod files;
pub mod opts;
pub mod phone;
pub mod report;
pub mod run;
pub mod scan;
pub mod sections;
pub mod tls;
pub mod trust;
pub mod x509;
