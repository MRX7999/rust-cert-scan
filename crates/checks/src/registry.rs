//! Статический реестр проверок и порядок выполнения по фактам (ARCH 4.1).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use crate::check::Check;
use crate::facts::FactId;

/// Все проверки сборки. Наполняется задачами P1-18 и далее.
static REGISTRY: [&dyn Check; 12] = [
    &crate::protocols::COLLECT,
    &crate::protocols::GREASE,
    &crate::ciphers::SURVEY,
    &crate::fs::COLLECT,
    &crate::derived::VULNS,
    &crate::derived::RATING,
    &crate::http::HEADERS,
    &crate::dnsrec::RECORDS,
    &crate::quic::PROBE,
    &crate::revocation::REVOCATION,
    &crate::each::EACH,
    &crate::clients::SIM,
];

/// Проверки, которые входят в сборку.
pub fn registry() -> &'static [&'static dyn Check] {
    &REGISTRY
}

/// Ошибка согласованности набора проверок.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistryError {
    /// Два элемента с одним id.
    DuplicateId(&'static str),
    /// Один факт объявлен в `provides` у двух проверок.
    DuplicateProvider {
        /// Факт.
        fact: FactId,
        /// Первая проверка.
        first: &'static str,
        /// Вторая проверка.
        second: &'static str,
    },
    /// Обязательный факт никто не поставляет.
    MissingProvider {
        /// Проверка, которой факт нужен.
        check: &'static str,
        /// Факт.
        fact: FactId,
    },
    /// Цикл зависимостей; перечислены проверки, оставшиеся в цикле.
    Cycle(Vec<&'static str>),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateId(id) => write!(f, "duplicate check id {id}"),
            Self::DuplicateProvider {
                fact,
                first,
                second,
            } => {
                write!(f, "fact {fact} provided by both {first} and {second}")
            }
            Self::MissingProvider { check, fact } => {
                write!(
                    f,
                    "check {check} requires fact {fact} that no selected check provides"
                )
            }
            Self::Cycle(ids) => write!(f, "dependency cycle among {}", ids.join(", ")),
        }
    }
}

impl std::error::Error for RegistryError {}

/// Проверить уникальность id и поставщиков фактов; вернуть поставщика
/// каждого факта (индекс в `checks`). Без проверки зависимостей и циклов.
pub fn providers(checks: &[&dyn Check]) -> Result<HashMap<FactId, usize>, RegistryError> {
    let mut seen = HashSet::new();
    let mut by_fact: HashMap<FactId, usize> = HashMap::new();
    for (i, c) in checks.iter().enumerate() {
        let id = c.meta().id;
        if !seen.insert(id) {
            return Err(RegistryError::DuplicateId(id));
        }
        for &fact in c.provides() {
            if let Some(&j) = by_fact.get(&fact) {
                let first = checks.get(j).map_or("", |p| p.meta().id);
                return Err(RegistryError::DuplicateProvider {
                    fact,
                    first,
                    second: id,
                });
            }
            by_fact.insert(fact, i);
        }
    }
    Ok(by_fact)
}

/// Проверить набор: уникальные id и поставщики, без циклов.
pub fn validate(checks: &[&dyn Check]) -> Result<(), RegistryError> {
    order(checks).map(|_| ())
}

/// Волны выполнения: в каждой волне — индексы проверок, все обязательные
/// факты которых поставляются предыдущими волнами. Внутри волны порядок —
/// по id, чтобы результат не зависел от порядка регистрации.
pub fn order(checks: &[&dyn Check]) -> Result<Vec<Vec<usize>>, RegistryError> {
    let by_fact = providers(checks)?;
    let mut deps: Vec<HashSet<usize>> = Vec::with_capacity(checks.len());
    for c in checks {
        let mut set = HashSet::new();
        for &fact in c.requires() {
            let Some(&p) = by_fact.get(&fact) else {
                return Err(RegistryError::MissingProvider {
                    check: c.meta().id,
                    fact,
                });
            };
            set.insert(p);
        }
        for &fact in c.wants() {
            if let Some(&p) = by_fact.get(&fact) {
                set.insert(p);
            }
        }
        deps.push(set);
    }
    let mut done: HashSet<usize> = HashSet::new();
    let mut waves = Vec::new();
    while done.len() < checks.len() {
        let mut wave: BTreeMap<&'static str, usize> = BTreeMap::new();
        for (i, d) in deps.iter().enumerate() {
            let ready = !done.contains(&i) && d.iter().all(|p| done.contains(p) || *p == i);
            if let Some(c) = checks.get(i).filter(|_| ready) {
                wave.insert(c.meta().id, i);
            }
        }
        if wave.is_empty() {
            let mut left: Vec<&'static str> = checks
                .iter()
                .enumerate()
                .filter(|(i, _)| !done.contains(i))
                .map(|(_, c)| c.meta().id)
                .collect();
            left.sort_unstable();
            return Err(RegistryError::Cycle(left));
        }
        let ids: Vec<usize> = wave.into_values().collect();
        done.extend(ids.iter().copied());
        waves.push(ids);
    }
    Ok(waves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{BoxFuture, CheckOutcome};
    use crate::ctx::CheckCtx;
    use crate::facts::TargetFacts;
    use crate::meta::{CheckMeta, Cost, Preset};

    struct Stub {
        meta: &'static CheckMeta,
        requires: &'static [FactId],
        provides: &'static [FactId],
    }

    impl Check for Stub {
        fn meta(&self) -> &'static CheckMeta {
            self.meta
        }
        fn requires(&self) -> &'static [FactId] {
            self.requires
        }
        fn provides(&self) -> &'static [FactId] {
            self.provides
        }
        fn cost(&self, _: &TargetFacts) -> Cost {
            Cost::FREE
        }
        fn run<'a>(&'a self, _: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
            Box::pin(async { CheckOutcome::ok(Vec::new()) })
        }
    }

    const fn meta(id: &'static str) -> CheckMeta {
        CheckMeta {
            id,
            testssl_id: None,
            group: "test",
            title: id,
            cve: &[],
            cwe: &[],
            offensive: false,
            presets: &[Preset::Default],
        }
    }

    static M_A: CheckMeta = meta("test.a");
    static M_B: CheckMeta = meta("test.b");
    static M_C: CheckMeta = meta("test.c");

    #[test]
    fn production_registry_is_consistent() {
        validate(registry()).unwrap();
    }

    #[test]
    fn consumer_runs_after_provider_regardless_of_registration() {
        let a = Stub {
            meta: &M_A,
            requires: &[],
            provides: &[FactId::TestA],
        };
        let b = Stub {
            meta: &M_B,
            requires: &[FactId::TestA],
            provides: &[],
        };
        let checks: [&dyn Check; 2] = [&b, &a];
        assert_eq!(order(&checks).unwrap(), vec!(vec!(1_usize), vec!(0_usize)));
    }

    #[test]
    fn duplicate_id_is_rejected() {
        let a1 = Stub {
            meta: &M_A,
            requires: &[],
            provides: &[],
        };
        let a2 = Stub {
            meta: &M_A,
            requires: &[],
            provides: &[],
        };
        let checks: [&dyn Check; 2] = [&a1, &a2];
        assert_eq!(validate(&checks), Err(RegistryError::DuplicateId("test.a")));
    }

    #[test]
    fn cycle_and_missing_provider_are_errors() {
        let a = Stub {
            meta: &M_A,
            requires: &[FactId::TestB],
            provides: &[FactId::TestA],
        };
        let b = Stub {
            meta: &M_B,
            requires: &[FactId::TestA],
            provides: &[FactId::TestB],
        };
        let cyc: [&dyn Check; 2] = [&a, &b];
        assert_eq!(
            validate(&cyc),
            Err(RegistryError::Cycle(vec!["test.a", "test.b"]))
        );
        let c = Stub {
            meta: &M_C,
            requires: &[FactId::Protocols],
            provides: &[],
        };
        let miss: [&dyn Check; 1] = [&c];
        assert_eq!(
            validate(&miss),
            Err(RegistryError::MissingProvider {
                check: "test.c",
                fact: FactId::Protocols
            })
        );
    }
}
