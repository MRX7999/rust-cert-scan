//! Конвейер одной цели (ARCH 4.2): выполнение волн плана с кэшем фактов,
//! бюджетом соединений и отменой.
//!
//! Внутри волны проверки идут последовательно: параллелизм между целями
//! даёт планировщик, а лимиты на хост — `limits`. Ранний выход по
//! доступности цели делает вызывающий код до конвейера.

use std::time::Instant;

use checks::{Cancel, Check, CheckCtx, CheckOutcome, TargetFacts, TargetRef};
use net::{ConnStats, Connector};
use output::{CheckResult, Status, TargetStatus};

use crate::selection::Plan;

/// Параметры конвейера.
#[derive(Clone, Copy, Debug, Default)]
pub struct PipelineConfig {
    /// `--max-connections-per-target`; `None` — без ограничения.
    pub max_connections: Option<u64>,
}

/// Итог обработки цели.
pub struct TargetRun {
    /// Статус цели.
    pub status: TargetStatus,
    /// Находки в порядке выполнения.
    pub results: Vec<CheckResult>,
    /// Открыто соединений за цель.
    pub connections: u64,
    /// Попыток соединения за цель, считая неудачные.
    pub attempts: u64,
    /// Длительность, мс.
    pub duration_ms: u64,
    /// Кэш фактов после прогона.
    pub facts: TargetFacts,
}

impl std::fmt::Debug for TargetRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetRun")
            .field("results", &self.results.len())
            .field("connections", &self.connections)
            .field("duration_ms", &self.duration_ms)
            .finish_non_exhaustive()
    }
}

fn millis(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn with_status(mut outcome: CheckOutcome, status: Status) -> CheckOutcome {
    outcome.status = status;
    for r in &mut outcome.results {
        r.status = status;
    }
    outcome
}

/// Выполнить план для одной цели.
pub async fn run_target(
    plan: &Plan,
    target: &TargetRef,
    connector: Option<&Connector>,
    cancel: &Cancel,
    config: PipelineConfig,
) -> TargetRun {
    let started = Instant::now();
    let facts = TargetFacts::new();
    let scope = ConnStats::new();
    let mut results = Vec::new();
    let mut partial = false;

    for wave in &plan.waves {
        for &i in wave {
            let Some(&check) = plan.checks.get(i) else {
                continue;
            };
            let outcome = run_one(check, target, &facts, connector, cancel, &scope, config).await;
            partial |= !matches!(outcome.status, Status::Ok | Status::NotApplicable);
            results.extend(outcome.results);
        }
    }

    TargetRun {
        status: if partial {
            TargetStatus::Partial
        } else {
            TargetStatus::Completed
        },
        results,
        connections: scope.snapshot().connections,
        attempts: scope.snapshot().attempts,
        duration_ms: millis(started),
        facts,
    }
}

async fn run_one(
    check: &dyn Check,
    target: &TargetRef,
    facts: &TargetFacts,
    connector: Option<&Connector>,
    cancel: &Cancel,
    scope: &ConnStats,
    config: PipelineConfig,
) -> CheckOutcome {
    let meta = check.meta();
    if cancel.is_cancelled() {
        return CheckOutcome::not_tested(meta, "scan interrupted");
    }
    if let Some(missing) = check.requires().iter().find(|f| !facts.contains(**f)) {
        let reason = format!("required fact {missing} is unavailable");
        return CheckOutcome::not_tested(meta, &reason);
    }
    if let checks::Applicability::NotApplicable(reason) = check.applicable(facts) {
        return CheckOutcome::not_applicable(meta, reason);
    }
    if let Some(max) = config.max_connections {
        let used = scope.snapshot().connections;
        let need = u64::from(check.cost(facts).min);
        if used.saturating_add(need) > max {
            let reason =
                format!("connection budget exhausted: {used} of {max} used, needs at least {need}");
            return with_status(
                CheckOutcome::not_tested(meta, &reason),
                Status::SkippedBudget,
            );
        }
    }

    let stats = scope.child();
    let ctx = CheckCtx {
        target,
        facts,
        writer: facts.writer(meta.id, check.provides()),
        connector,
        stats: &stats,
        cancel,
    };
    let started = Instant::now();
    let mut outcome = check.run(&ctx).await;
    let connections = stats.snapshot().connections;
    let duration = millis(started);
    for r in &mut outcome.results {
        r.connections.get_or_insert(connections);
        r.duration_ms.get_or_insert(duration);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use checks::{BoxFuture, CheckMeta, Cost, FactId, Preset};

    use crate::selection::{SelectionRequest, select};

    struct Stub {
        meta: &'static CheckMeta,
        requires: &'static [FactId],
        provides: &'static [FactId],
        cost: u32,
        fail: bool,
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
            Cost::exact(self.cost)
        }
        fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
            Box::pin(async move {
                for _ in 0..self.cost {
                    ctx.stats
                        .record_connect(std::time::Duration::from_millis(1), true);
                }
                if self.fail {
                    CheckOutcome::error(self.meta, "boom")
                } else {
                    CheckOutcome::ok(vec![checks::finding(
                        self.meta,
                        output::Severity::Info,
                        "ok",
                    )])
                }
            })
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

    static M_P: CheckMeta = meta("test.provider");
    static M_C: CheckMeta = meta("test.consumer");
    static M_X: CheckMeta = meta("test.costly");

    fn target() -> TargetRef {
        TargetRef {
            host: "example.test".into(),
            port: 443,
            starttls: None,
        }
    }

    fn statuses(run: &TargetRun) -> Vec<(String, Status)> {
        run.results
            .iter()
            .map(|r| (r.id.clone(), r.status))
            .collect()
    }

    #[tokio::test]
    async fn failed_provider_leaves_consumer_not_tested() {
        static P: Stub = Stub {
            meta: &M_P,
            requires: &[],
            provides: &[FactId::TestA],
            cost: 1,
            fail: true,
        };
        static C: Stub = Stub {
            meta: &M_C,
            requires: &[FactId::TestA],
            provides: &[],
            cost: 0,
            fail: false,
        };
        static REG: [&'static dyn Check; 2] = [&C, &P];
        let plan = select(&REG, &SelectionRequest::default()).unwrap();
        let run = run_target(
            &plan,
            &target(),
            None,
            &Cancel::new(),
            PipelineConfig::default(),
        )
        .await;
        assert!(run.status == TargetStatus::Partial);
        assert!(
            statuses(&run)
                == vec![
                    ("test.provider".to_owned(), Status::Error),
                    ("test.consumer".to_owned(), Status::NotTested),
                ]
        );
        assert_eq!(run.connections, 1);
        assert_eq!(run.results.first().and_then(|r| r.connections), Some(1));
    }

    #[tokio::test]
    async fn budget_skips_checks_that_do_not_fit() {
        static X: Stub = Stub {
            meta: &M_X,
            requires: &[],
            provides: &[],
            cost: 5,
            fail: false,
        };
        static REG: [&'static dyn Check; 1] = [&X];
        let plan = select(&REG, &SelectionRequest::default()).unwrap();
        let config = PipelineConfig {
            max_connections: Some(2),
        };
        let run = run_target(&plan, &target(), None, &Cancel::new(), config).await;
        assert!(statuses(&run) == vec![("test.costly".to_owned(), Status::SkippedBudget)]);
        assert_eq!(run.connections, 0);
    }

    #[tokio::test]
    async fn cancelled_scan_runs_nothing() {
        static X: Stub = Stub {
            meta: &M_X,
            requires: &[],
            provides: &[],
            cost: 1,
            fail: false,
        };
        static REG: [&'static dyn Check; 1] = [&X];
        let plan = select(&REG, &SelectionRequest::default()).unwrap();
        let cancel = Cancel::new();
        cancel.cancel();
        let run = run_target(&plan, &target(), None, &cancel, PipelineConfig::default()).await;
        assert!(statuses(&run) == vec![("test.costly".to_owned(), Status::NotTested)]);
        assert!(run.status == TargetStatus::Partial);
        assert_eq!(run.connections, 0);
    }

    #[tokio::test]
    async fn successful_check_completes_the_target() {
        static X: Stub = Stub {
            meta: &M_X,
            requires: &[],
            provides: &[],
            cost: 2,
            fail: false,
        };
        static REG: [&'static dyn Check; 1] = [&X];
        let plan = select(&REG, &SelectionRequest::default()).unwrap();
        let run = run_target(
            &plan,
            &target(),
            None,
            &Cancel::new(),
            PipelineConfig {
                max_connections: Some(2),
            },
        )
        .await;
        assert!(run.status == TargetStatus::Completed);
        assert_eq!(run.connections, 2);
    }
}
