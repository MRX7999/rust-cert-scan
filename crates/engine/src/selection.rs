//! Выбор проверок для запуска (ARCH 4.2): пресет, `--only`, `--skip` и
//! автоматическое добавление поставщиков обязательных фактов.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use checks::{Check, FactId, Preset, RegistryError, order, providers};

/// Что пользователь попросил запустить.
#[derive(Clone, Debug)]
pub struct SelectionRequest {
    /// Базовый пресет; игнорируется, если задан `only`.
    pub preset: Preset,
    /// Явный список id (`--only`).
    pub only: Vec<String>,
    /// Исключения (`--skip`).
    pub skip: Vec<String>,
}

impl Default for SelectionRequest {
    fn default() -> Self {
        Self {
            preset: Preset::Default,
            only: Vec::new(),
            skip: Vec::new(),
        }
    }
}

/// Ошибка выбора. Все варианты — ошибка конфигурации (код 2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SelectionError {
    /// id нет в реестре; `known` — допустимые значения по возрастанию.
    UnknownId {
        /// Неизвестный id.
        id: String,
        /// Допустимые id.
        known: Vec<&'static str>,
    },
    /// Проверку исключили, но она поставляет обязательный факт.
    SkippedDependency {
        /// Исключённая проверка.
        skipped: &'static str,
        /// Кому она нужна.
        needed_by: &'static str,
        /// Факт.
        fact: FactId,
    },
    /// Набор несогласован (цикл, дубли, нет поставщика).
    Registry(RegistryError),
}

impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownId { id, known } => {
                write!(f, "unknown check id {id}; known: {}", known.join(", "))
            }
            Self::SkippedDependency {
                skipped,
                needed_by,
                fact,
            } => write!(
                f,
                "check {skipped} is skipped but {needed_by} requires its fact {fact}"
            ),
            Self::Registry(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SelectionError {}

impl From<RegistryError> for SelectionError {
    fn from(e: RegistryError) -> Self {
        Self::Registry(e)
    }
}

/// Итог выбора: проверки и волны выполнения (индексы в `checks`).
pub struct Plan {
    /// Выбранные проверки.
    pub checks: Vec<&'static dyn Check>,
    /// Волны.
    pub waves: Vec<Vec<usize>>,
    /// Проверки, добавленные как зависимости, а не по запросу.
    pub implied: BTreeSet<&'static str>,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.checks.iter().map(|c| c.meta().id).collect();
        f.debug_struct("Plan")
            .field("checks", &ids)
            .field("waves", &self.waves)
            .field("implied", &self.implied)
            .finish()
    }
}

/// Построить план по реестру. Ошибки — на старте, до первого соединения.
pub fn select(
    registry: &[&'static dyn Check],
    req: &SelectionRequest,
) -> Result<Plan, SelectionError> {
    // Уникальность id и поставщиков — по всему реестру, до фильтрации:
    // иначе неоднозначность прячется за пресетом, `--only` или `--skip`.
    let provider: HashMap<FactId, usize> = providers(registry)?;
    let by_id: HashMap<&'static str, usize> = registry
        .iter()
        .enumerate()
        .map(|(i, c)| (c.meta().id, i))
        .collect();
    let known = || {
        let mut k: Vec<&'static str> = by_id.keys().copied().collect();
        k.sort_unstable();
        k
    };
    let resolve = |id: &String| {
        by_id
            .get(id.as_str())
            .copied()
            .ok_or_else(|| SelectionError::UnknownId {
                id: id.clone(),
                known: known(),
            })
    };
    let skip: BTreeSet<usize> = req.skip.iter().map(resolve).collect::<Result<_, _>>()?;
    let mut wanted: BTreeSet<usize> = if req.only.is_empty() {
        (0..registry.len())
            .filter(|&i| {
                registry
                    .get(i)
                    .is_some_and(|c| c.meta().in_preset(req.preset))
            })
            .collect()
    } else {
        req.only.iter().map(resolve).collect::<Result<_, _>>()?
    };
    wanted.retain(|i| !skip.contains(i));

    let requested = wanted.clone();
    let mut stack: Vec<usize> = wanted.iter().copied().collect();
    while let Some(i) = stack.pop() {
        let Some(c) = registry.get(i) else { continue };
        for &fact in c.requires() {
            let Some(&p) = provider.get(&fact) else {
                continue;
            };
            if skip.contains(&p) {
                return Err(SelectionError::SkippedDependency {
                    skipped: registry.get(p).map_or("", |d| d.meta().id),
                    needed_by: c.meta().id,
                    fact,
                });
            }
            if wanted.insert(p) {
                stack.push(p);
            }
        }
    }

    let checks: Vec<&'static dyn Check> = wanted
        .iter()
        .filter_map(|&i| registry.get(i).copied())
        .collect();
    let implied = wanted
        .difference(&requested)
        .filter_map(|&i| registry.get(i).map(|c| c.meta().id))
        .collect();
    let waves = order(&checks)?;
    Ok(Plan {
        checks,
        waves,
        implied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use checks::{BoxFuture, CheckCtx, CheckMeta, CheckOutcome, Cost, TargetFacts};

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

    const fn meta(id: &'static str, presets: &'static [Preset]) -> CheckMeta {
        CheckMeta {
            id,
            testssl_id: None,
            group: "test",
            title: id,
            cve: &[],
            cwe: &[],
            offensive: false,
            presets,
        }
    }

    static M_BASE: CheckMeta = meta("test.base", &[Preset::Full]);
    static M_USER: CheckMeta = meta("test.user", &[Preset::Default, Preset::Full]);
    static M_OTHER: CheckMeta = meta("test.other", &[Preset::Default]);

    static BASE: Stub = Stub {
        meta: &M_BASE,
        requires: &[],
        provides: &[FactId::TestA],
    };
    static USER: Stub = Stub {
        meta: &M_USER,
        requires: &[FactId::TestA],
        provides: &[],
    };
    static OTHER: Stub = Stub {
        meta: &M_OTHER,
        requires: &[],
        provides: &[],
    };
    static REG: [&'static dyn Check; 3] = [&USER, &BASE, &OTHER];

    fn ids(plan: &Plan) -> Vec<&'static str> {
        plan.checks.iter().map(|c| c.meta().id).collect()
    }

    fn req(only: &[&str], skip: &[&str]) -> SelectionRequest {
        SelectionRequest {
            preset: Preset::Default,
            only: only.iter().map(|s| (*s).to_owned()).collect(),
            skip: skip.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn preset_pulls_in_providers_and_orders_them_first() {
        let plan = select(&REG, &req(&[], &[])).unwrap();
        assert_eq!(ids(&plan), ["test.user", "test.base", "test.other"]);
        assert_eq!(
            plan.implied.iter().copied().collect::<Vec<_>>(),
            ["test.base"]
        );
        let first: Vec<&str> = plan
            .waves
            .first()
            .unwrap()
            .iter()
            .map(|&i| ids(&plan)[i])
            .collect();
        assert_eq!(first, ["test.base", "test.other"]);
    }

    #[test]
    fn only_restricts_and_skip_removes() {
        let plan = select(&REG, &req(&["test.other"], &[])).unwrap();
        assert_eq!(ids(&plan), ["test.other"]);
        let plan = select(&REG, &req(&[], &["test.other"])).unwrap();
        assert_eq!(ids(&plan), ["test.user", "test.base"]);
    }

    #[test]
    fn unknown_id_lists_known_ones() {
        let err = select(&REG, &req(&["nope"], &[])).unwrap_err();
        assert_eq!(
            err,
            SelectionError::UnknownId {
                id: "nope".into(),
                known: vec!["test.base", "test.other", "test.user"],
            }
        );
    }

    #[test]
    fn skipping_a_required_provider_is_an_error() {
        let err = select(&REG, &req(&[], &["test.base"])).unwrap_err();
        assert!(matches!(
            err,
            SelectionError::SkippedDependency {
                skipped: "test.base",
                needed_by: "test.user",
                ..
            }
        ));
    }

    #[test]
    fn production_registry_selects_the_protocol_collector() {
        let plan = select(checks::registry(), &SelectionRequest::default()).unwrap();
        let ids: Vec<&str> = plan.checks.iter().map(|check| check.meta().id).collect();
        assert!(ids.contains(&"proto.collect"), "{ids:?}");
        assert!(!plan.waves.is_empty());
    }

    static M_DUP: CheckMeta = meta("test.dup", &[Preset::Full]);
    static M_ALT: CheckMeta = meta("test.alt", &[Preset::Full]);

    static DUP1: Stub = Stub {
        meta: &M_DUP,
        requires: &[],
        provides: &[],
    };
    static DUP2: Stub = Stub {
        meta: &M_DUP,
        requires: &[],
        provides: &[],
    };
    static ALT: Stub = Stub {
        meta: &M_ALT,
        requires: &[],
        provides: &[FactId::TestA],
    };

    #[test]
    fn duplicate_id_outside_only_is_rejected() {
        let reg: [&'static dyn Check; 3] = [&DUP1, &OTHER, &DUP2];
        let err = select(&reg, &req(&["test.other"], &[])).unwrap_err();
        assert_eq!(
            err,
            SelectionError::Registry(RegistryError::DuplicateId("test.dup"))
        );
    }

    #[test]
    fn unselected_second_provider_is_rejected() {
        let reg: [&'static dyn Check; 3] = [&USER, &BASE, &ALT];
        let err = select(&reg, &req(&["test.user"], &[])).unwrap_err();
        assert_eq!(
            err,
            SelectionError::Registry(RegistryError::DuplicateProvider {
                fact: FactId::TestA,
                first: "test.base",
                second: "test.alt",
            })
        );
    }
}
