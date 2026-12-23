//! Проверки сканера.
//!
//! Назначение: общий trait проверки, её метаданные, кэш фактов на цель,
//! статический реестр и сами проверки — по модулю на проверку (протоколы,
//! шифры, forward secrecy, сертификаты, уязвимости, HTTP-заголовки).
//!
//! Границы ответственности: проверка открывает соединения только через
//! `Connector` из `net` и возвращает находки в типах `output`. Планирование,
//! лимиты и порядок выполнения — в `engine`; сериализация — в `output`.
//!
//! Состояние: версии протокола, категории шифров, порядок, FS/DH, выводы из
//! этих фактов и один HTTP GET для заголовков. Реестр больше не пуст.

#![forbid(unsafe_code)]

pub mod check;
mod ciphers;
mod client_profiles;
mod clients;
pub mod ctx;
mod derived;
mod dnsrec;
mod each;
pub mod facts;
mod fs;
mod http;
pub mod meta;
mod protocols;
mod quic;
pub mod registry;
mod report;
mod revocation;
mod wire;

pub use check::{BoxFuture, Check, CheckOutcome, finding};
pub use ctx::{Cancel, CheckCtx, TargetRef};
pub use facts::{Fact, FactError, FactId, FactWriter, TargetFacts};
pub use meta::{Applicability, CheckMeta, Cost, Preset};
pub use registry::{RegistryError, order, providers, registry, validate};
