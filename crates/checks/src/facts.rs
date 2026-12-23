//! Кэш фактов на одну цель (ARCH 4.1).
//!
//! Факт — тип, реализующий [`Fact`]; ключ кэша — его [`FactId`]. Читать
//! может любая проверка, записывать — только через [`FactWriter`], который
//! выдаётся планировщиком под список `provides` конкретной проверки.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};

/// Типизированный ключ кэша. Перечень расширяется задачами, которые вводят
/// новые факты; порядок вариантов не несёт смысла.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum FactId {
    /// Поддерживаемые версии протокола (P1-18).
    Protocols,
    /// Расширения и поля ServerHello (P1-18).
    ServerHelloExts,
    /// Шифры по версиям (P1-19).
    CiphersByProto,
    /// Порядок шифров сервера (P1-19).
    ServerOrder,
    /// Группы обмена ключами (P1-20).
    Groups,
    /// Параметры DH (P1-20).
    DhParams,
    /// Цепочки сертификатов (P1-23, P1-24).
    CertChains,
    /// Сессионный тикет (P1-24).
    SessionTicket,
    /// HTTP-ответ сервиса (P3-07).
    HttpResponse,
    /// Только для тестов: факты без предметного смысла.
    #[doc(hidden)]
    TestA,
    /// Только для тестов.
    #[doc(hidden)]
    TestB,
}

impl FactId {
    /// Стабильное имя для диагностики и журналов.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protocols => "protocols",
            Self::ServerHelloExts => "server_hello_exts",
            Self::CiphersByProto => "ciphers_by_proto",
            Self::ServerOrder => "server_order",
            Self::Groups => "groups",
            Self::DhParams => "dh_params",
            Self::CertChains => "cert_chains",
            Self::SessionTicket => "session_ticket",
            Self::HttpResponse => "http_response",
            Self::TestA => "test_a",
            Self::TestB => "test_b",
        }
    }
}

impl fmt::Display for FactId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Значение, которое можно положить в кэш. Один тип — один ключ.
pub trait Fact: Any + Send + Sync {
    /// Ключ этого типа.
    const ID: FactId;
}

/// Ошибка записи факта.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FactError {
    /// Проверка не объявила факт в `provides`.
    NotProvided {
        /// Проверка-писатель.
        check: &'static str,
        /// Факт, который она пыталась записать.
        fact: FactId,
    },
    /// Факт уже записан: значения не перезаписываются, чтобы порядок волн
    /// не влиял на результат.
    AlreadySet(FactId),
}

impl fmt::Display for FactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotProvided { check, fact } => {
                write!(
                    f,
                    "check {check} wrote fact {fact} not declared in provides"
                )
            }
            Self::AlreadySet(fact) => write!(f, "fact {fact} is already set"),
        }
    }
}

impl std::error::Error for FactError {}

type Slot = Arc<dyn Any + Send + Sync>;

/// Кэш фактов одной цели. Клонирование дешёвое и разделяет хранилище.
#[derive(Clone, Default)]
pub struct TargetFacts {
    inner: Arc<RwLock<HashMap<FactId, Slot>>>,
}

impl fmt::Debug for TargetFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<FactId> = self.read().keys().copied().collect();
        keys.sort();
        f.debug_struct("TargetFacts").field("facts", &keys).finish()
    }
}

impl TargetFacts {
    /// Пустой кэш.
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<FactId, Slot>> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Значение факта, если оно уже записано.
    pub fn get<F: Fact>(&self) -> Option<Arc<F>> {
        let slot = self.read().get(&F::ID).cloned()?;
        slot.downcast::<F>().ok()
    }

    /// Записан ли факт с таким ключом.
    pub fn contains(&self, id: FactId) -> bool {
        self.read().contains_key(&id)
    }

    /// Писатель для проверки `check` с объявленными `provides`.
    pub fn writer(&self, check: &'static str, provides: &'static [FactId]) -> FactWriter {
        FactWriter {
            facts: self.clone(),
            check,
            provides,
        }
    }

    fn insert<F: Fact>(&self, value: F) -> Result<(), FactError> {
        let mut map = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.contains_key(&F::ID) {
            return Err(FactError::AlreadySet(F::ID));
        }
        map.insert(F::ID, Arc::new(value));
        Ok(())
    }
}

/// Право записи фактов, ограниченное `provides` одной проверки.
#[derive(Clone, Debug)]
pub struct FactWriter {
    facts: TargetFacts,
    check: &'static str,
    provides: &'static [FactId],
}

impl FactWriter {
    /// Записать факт. Отклоняет необъявленный и повторный.
    pub fn set<F: Fact>(&self, value: F) -> Result<(), FactError> {
        if !self.provides.contains(&F::ID) {
            return Err(FactError::NotProvided {
                check: self.check,
                fact: F::ID,
            });
        }
        self.facts.insert(value)
    }
}

/// Результат пробы одной версии протокола. `None` — измерения не было.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolFlag {
    /// Версия согласована.
    pub offered: Option<bool>,
}

/// Что протокол-проба узнала о цели. Пишет проверка `proto.collect`.
#[derive(Clone, Debug, Default)]
pub struct ProtocolSet {
    /// SSLv2.
    pub sslv2: Option<bool>,
    /// SSLv3.
    pub sslv3: Option<bool>,
    /// TLS 1.0.
    pub tls10: Option<bool>,
    /// TLS 1.1.
    pub tls11: Option<bool>,
    /// TLS 1.2.
    pub tls12: Option<bool>,
    /// TLS 1.3.
    pub tls13: Option<bool>,
    /// Сервер выбрал сжатие не `null`.
    pub compression: bool,
    /// В ServerHello было `renegotiation_info`.
    pub renegotiation: bool,
    /// Сервер готов выдать session ticket.
    pub session_ticket: bool,
    /// Имена ALPN, которые сервер выбрал.
    pub alpn: Vec<String>,
    /// Сервер ответил NPN.
    pub npn: bool,
    /// Имена расширений ServerHello.
    pub extensions: Vec<String>,
    /// `Some(true)` — сервер отверг понижение по TLS_FALLBACK_SCSV.
    pub fallback_scsv: Option<bool>,
    /// Cipher kinds из SSLv2 SERVER-HELLO, если он был.
    pub sslv2_ciphers: Vec<u32>,
    /// Группа из `key_share` TLS 1.3, если сервер её назвал.
    pub tls13_group: Option<u16>,
}

impl Fact for ProtocolSet {
    const ID: FactId = FactId::Protocols;
}

/// Расширения и поля ServerHello, нужные проверкам настроек сервера.
#[derive(Clone, Debug, Default)]
pub struct HelloExtensions {
    /// Имена расширений.
    pub names: Vec<String>,
    /// Session ticket.
    pub session_ticket: bool,
    /// `renegotiation_info`.
    pub renegotiation: bool,
    /// Выбранные протоколы ALPN.
    pub alpn: Vec<String>,
    /// NPN.
    pub npn: bool,
}

impl Fact for HelloExtensions {
    const ID: FactId = FactId::ServerHelloExts;
}

/// Один шифр, который сервер согласился выбрать.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherHit {
    /// Код IANA.
    pub code: u16,
    /// Имя OpenSSL или IANA и код.
    pub name: String,
    /// `Enc=None`.
    pub null: bool,
    /// `Au=None`.
    pub anon: bool,
    /// Export.
    pub export: bool,
    /// Export с `Kx=RSA`.
    pub export_rsa: bool,
    /// Export с эфемерным DH.
    pub export_dhe: bool,
    /// RC4.
    pub rc4: bool,
    /// 3DES.
    pub triple_des: bool,
    /// Блок 64 бита.
    pub bits64: bool,
    /// CBC.
    pub cbc: bool,
    /// AEAD.
    pub aead: bool,
    /// Эфемерный обмен и не анонимный.
    pub fs: bool,
}

/// Шифры, которые сервер выбрал в пробах категорий и перебора порядка.
#[derive(Clone, Debug, Default)]
pub struct CipherInventory {
    /// Уникальные выбранные шифры.
    pub hits: Vec<CipherHit>,
    /// Порядок выбора в пробе предпочтения сервера.
    pub order: Vec<u16>,
    /// `Some(true)` — сервер выбрал один и тот же шифр при обратном списке.
    pub server_prefers: Option<bool>,
    /// Перебор порядка упёрся в предел и мог не дойти до конца списка.
    pub enumeration_capped: bool,
    /// CBC выбран в отдельной пробе TLS 1.0.
    pub tls10_cbc: bool,
}

impl Fact for CipherInventory {
    const ID: FactId = FactId::CiphersByProto;
}

/// Порядок шифров сервера. Дублирует поле инвентаря отдельным фактом.
#[derive(Clone, Debug, Default)]
pub struct ServerCipherOrder {
    /// Коды в порядке выбора сервера.
    pub suites: Vec<u16>,
    /// Есть ли у сервера собственный порядок.
    pub server_prefers: Option<bool>,
}

impl Fact for ServerCipherOrder {
    const ID: FactId = FactId::ServerOrder;
}

/// Группы, которые сервер согласился использовать.
#[derive(Clone, Debug, Default)]
pub struct NegotiatedGroups {
    /// Имена групп.
    pub curves: Vec<String>,
}

impl Fact for NegotiatedGroups {
    const ID: FactId = FactId::Groups;
}

/// Размер DH, если сервер прислал параметры.
#[derive(Clone, Debug, Default)]
pub struct DhSize {
    /// Длина `p` в битах.
    pub bits: Option<usize>,
}

impl Fact for DhSize {
    const ID: FactId = FactId::DhParams;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct A(u8);
    impl Fact for A {
        const ID: FactId = FactId::TestA;
    }

    struct B;
    impl Fact for B {
        const ID: FactId = FactId::TestB;
    }

    #[test]
    fn undeclared_write_is_rejected() {
        let facts = TargetFacts::new();
        let w = facts.writer("test.only_a", &[FactId::TestA]);
        assert_eq!(
            w.set(B),
            Err(FactError::NotProvided {
                check: "test.only_a",
                fact: FactId::TestB
            })
        );
        assert!(!facts.contains(FactId::TestB));
    }

    #[test]
    fn declared_write_is_readable_once() {
        let facts = TargetFacts::new();
        let w = facts.writer("test.only_a", &[FactId::TestA]);
        w.set(A(7)).unwrap();
        assert_eq!(facts.get::<A>().as_deref(), Some(&A(7)));
        assert_eq!(w.set(A(8)), Err(FactError::AlreadySet(FactId::TestA)));
        assert_eq!(facts.get::<A>().as_deref(), Some(&A(7)));
    }
}
