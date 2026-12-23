//! Запуск сканирования (ARCH 4.2, 6.3): ранний выход по доступности цели,
//! конвейер для каждой цели и передача результатов writer через
//! ограниченный канал. Полный канал приостанавливает сканирование.

use std::sync::Arc;
use std::time::{Duration, Instant};

/// Токен отмены из сигнатур этого модуля; реэкспорт для `cli`.
pub use checks::Cancel;
use checks::{BoxFuture, TargetRef};
use net::connector::Target;
use net::{ConnStats, ConnectErrorClass, Connector};
use output::TargetStatus;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;

use crate::pipeline::{PipelineConfig, TargetRun, run_target};
use crate::selection::Plan;

/// Причина `partial`, когда TCP открыт, а измерять нечего.
pub const TLS_NOT_CONFIRMED: &str =
    "TCP port open and silent, TLS not confirmed: no checks planned, nothing measured";

/// Итог проверки доступности. Доступность TCP и подтверждение TLS —
/// разные вещи: молчание сервера протокол не доказывает.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reach {
    /// TCP-соединение установлено, сервер молчал всё ожидание баннера.
    /// TLS не подтверждён — это делают проверки конвейера.
    TcpOpen,
    /// Нет соединения: отказ, недостижимость, имя не разрешилось.
    Unreachable(String),
    /// Таймаут соединения: фильтрация или хост лежит.
    BlockedOrDown(String),
    /// Сервис заговорил первым — это не TLS.
    NotTls(String),
    /// Сервер закрыл соединение (EOF) до ClientHello, не прислав данных.
    ClosedByPeer(String),
    /// Ошибка чтения во время ожидания баннера.
    ReadFailed(String),
}

/// Проверка доступности перед конвейером. Ровно одна попытка соединения.
pub trait Probe: Send + Sync {
    /// Проверить цель, учитывая соединение в `scope`.
    fn probe<'a>(&'a self, target: &'a TargetRef, scope: &'a ConnStats) -> BoxFuture<'a, Reach>;
}

/// Классифицировать поведение сервера после TCP connect: ждать один байт
/// не дольше `wait`. Таймаут даёт только [`Reach::TcpOpen`], EOF и ошибка
/// чтения — отдельные исходы, а не TLS.
pub async fn classify_banner<R>(stream: &mut R, wait: Duration) -> Reach
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut byte = [0_u8; 1];
    match tokio::time::timeout(wait, stream.read(&mut byte)).await {
        Err(_) => Reach::TcpOpen,
        Ok(Ok(0)) => Reach::ClosedByPeer("connection closed by peer before ClientHello".to_owned()),
        Ok(Ok(_)) => Reach::NotTls("server sent data before ClientHello".to_owned()),
        Ok(Err(e)) => Reach::ReadFailed(format!("read error while waiting for banner: {e}")),
    }
}

/// Проверка доступности через [`Connector`]: TCP connect и короткое
/// ожидание баннера. SSH, SMTP, FTP, POP3 и IMAP присылают приветствие
/// сразу; молчание совместимо с TLS, но его не доказывает.
#[derive(Clone, Debug)]
pub struct TcpProbe {
    connector: Arc<Connector>,
    banner_wait: Duration,
}

impl TcpProbe {
    /// Ожидание баннера по умолчанию.
    pub const DEFAULT_BANNER_WAIT: Duration = Duration::from_millis(300);

    /// Новая проверка.
    pub fn new(connector: Arc<Connector>, banner_wait: Duration) -> Self {
        Self {
            connector,
            banner_wait,
        }
    }
}

impl Probe for TcpProbe {
    fn probe<'a>(&'a self, target: &'a TargetRef, scope: &'a ConnStats) -> BoxFuture<'a, Reach> {
        Box::pin(async move {
            let t = Target::new(target.host.clone(), target.port);
            let conn = match self.connector.connect(&t, scope).await {
                Ok(conn) => conn,
                Err(e) => {
                    return match e.class() {
                        ConnectErrorClass::Timeout => Reach::BlockedOrDown(e.to_string()),
                        _ => Reach::Unreachable(e.to_string()),
                    };
                }
            };
            let mut stream = conn.into_stream();
            classify_banner(&mut stream, self.banner_wait).await
        })
    }
}

/// Параметры запуска.
#[derive(Clone, Copy, Debug)]
pub struct RunConfig {
    /// Параметры конвейера цели.
    pub pipeline: PipelineConfig,
    /// Ёмкость канала к writer.
    pub channel: usize,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            pipeline: PipelineConfig::default(),
            channel: 64,
        }
    }
}

/// Результат по цели для writer.
#[derive(Debug)]
pub struct Scanned {
    /// Цель.
    pub target: TargetRef,
    /// UTC-время начала, секунды.
    pub started_at: i64,
    /// Итог.
    pub run: TargetRun,
}

fn early(status: TargetStatus, scope: &ConnStats, started: Instant) -> TargetRun {
    let snap = scope.snapshot();
    TargetRun {
        status,
        results: Vec::new(),
        connections: snap.connections,
        attempts: snap.attempts,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        facts: checks::TargetFacts::new(),
    }
}

/// Одна цель: доступность, затем конвейер. Конвейер запускается только
/// при открытом молчащем порту; без плана и измерений итог — `partial`.
pub async fn scan_target(
    plan: &Plan,
    target: &TargetRef,
    probe: &dyn Probe,
    connector: Option<&Connector>,
    cancel: &Cancel,
    config: PipelineConfig,
) -> (TargetRun, Option<String>) {
    let started = Instant::now();
    let scope = ConnStats::new();
    let reach = probe.probe(target, &scope).await;
    let (status, reason) = match reach {
        Reach::TcpOpen => {
            let mut run = run_target(plan, target, connector, cancel, config).await;
            let snap = scope.snapshot();
            run.connections = run.connections.saturating_add(snap.connections);
            run.attempts = run.attempts.saturating_add(snap.attempts);
            if plan.checks.is_empty() && run.results.is_empty() {
                run.status = TargetStatus::Partial;
                return (run, Some(TLS_NOT_CONFIRMED.to_owned()));
            }
            return (run, None);
        }
        Reach::Unreachable(r) => (TargetStatus::Unreachable, r),
        Reach::BlockedOrDown(r) => (TargetStatus::BlockedOrDown, r),
        Reach::NotTls(r) => (TargetStatus::NotTls, r),
        Reach::ClosedByPeer(r) | Reach::ReadFailed(r) => (TargetStatus::Error, r),
    };
    (early(status, &scope, started), Some(reason))
}

/// Элемент канала к writer: результат и причина раннего выхода.
pub type Item = (Scanned, Option<String>);

/// Ошибка передачи: writer закрыл канал.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriterGone;

/// Пройти цели по порядку и отдать результаты в канал. Отправка ждёт
/// свободного места, поэтому медленный writer тормозит сканирование и
/// память не растёт. После отмены оставшиеся цели не начинаются.
pub async fn run_scan<I>(
    plan: Arc<Plan>,
    targets: I,
    probe: Arc<dyn Probe>,
    connector: Option<Arc<Connector>>,
    cancel: Cancel,
    config: RunConfig,
    tx: mpsc::Sender<Item>,
) -> Result<usize, WriterGone>
where
    I: IntoIterator<Item = TargetRef>,
{
    let mut done = 0_usize;
    for target in targets {
        if cancel.is_cancelled() {
            break;
        }
        let started_at = output::now();
        let (run, reason) = scan_target(
            &plan,
            &target,
            probe.as_ref(),
            connector.as_deref(),
            &cancel,
            config.pipeline,
        )
        .await;
        let item = Scanned {
            target,
            started_at,
            run,
        };
        tx.send((item, reason)).await.map_err(|_| WriterGone)?;
        done = done.saturating_add(1);
    }
    Ok(done)
}

/// Канал к writer нужной ёмкости (не меньше 1).
pub fn channel(config: &RunConfig) -> (mpsc::Sender<Item>, mpsc::Receiver<Item>) {
    mpsc::channel(config.channel.max(1))
}

/// Выставить `cancel` по SIGINT. Повторный SIGINT обработчик не ловит —
/// его обрабатывает ОС (немедленное завершение, код 130 в `cli`).
pub fn cancel_on_ctrl_c(cancel: Cancel) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel.cancel();
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use tokio::io::ReadBuf;

    use crate::selection::{SelectionRequest, select};

    fn empty_plan() -> Arc<Plan> {
        Arc::new(select(&[], &SelectionRequest::default()).unwrap())
    }

    fn local(port: u16) -> TargetRef {
        TargetRef {
            host: "127.0.0.1".into(),
            port,
            starttls: None,
        }
    }

    fn tcp_probe() -> TcpProbe {
        TcpProbe::new(Arc::new(Connector::system()), Duration::from_millis(500))
    }

    struct Fixed(Reach);

    impl Probe for Fixed {
        fn probe<'a>(&'a self, _: &'a TargetRef, _: &'a ConnStats) -> BoxFuture<'a, Reach> {
            let r = self.0.clone();
            Box::pin(async move { r })
        }
    }

    struct FailingRead;

    impl AsyncRead for FailingRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset by test",
            )))
        }
    }

    async fn scan_with(reach: Reach) -> (TargetRun, Option<String>) {
        let plan = empty_plan();
        scan_target(
            &plan,
            &local(1),
            &Fixed(reach),
            None,
            &Cancel::new(),
            PipelineConfig::default(),
        )
        .await
    }

    #[tokio::test]
    async fn closed_port_is_unreachable_after_one_attempt() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let plan = empty_plan();
        let (run, reason) = scan_target(
            &plan,
            &local(port),
            &tcp_probe(),
            None,
            &Cancel::new(),
            PipelineConfig::default(),
        )
        .await;
        assert!(run.status == TargetStatus::Unreachable);
        assert_eq!(run.attempts, 1);
        assert_eq!(run.connections, 0);
        assert!(reason.is_some());
    }

    #[tokio::test]
    async fn banner_first_service_is_not_tls() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"SSH-2.0-test\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        let plan = empty_plan();
        let (run, _) = scan_target(
            &plan,
            &local(port),
            &tcp_probe(),
            None,
            &Cancel::new(),
            PipelineConfig::default(),
        )
        .await;
        assert!(run.status == TargetStatus::NotTls);
        assert_eq!(run.connections, 1);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn silent_listener_with_empty_plan_is_not_a_false_success() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(400));
        });
        let probe = TcpProbe::new(Arc::new(Connector::system()), Duration::from_millis(100));
        let plan = empty_plan();
        let (run, reason) = scan_target(
            &plan,
            &local(port),
            &probe,
            None,
            &Cancel::new(),
            PipelineConfig::default(),
        )
        .await;
        assert!(run.status != TargetStatus::Completed);
        assert!(run.status == TargetStatus::Partial);
        assert_eq!(reason.as_deref(), Some(TLS_NOT_CONFIRMED));
        assert!(run.results.is_empty());
        assert_eq!(run.attempts, 1);
        assert_eq!(run.connections, 1);
        server.join().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn banner_timeout_is_tcp_open_only() {
        let (mut client, _server) = tokio::io::duplex(8);
        let reach = classify_banner(&mut client, Duration::from_millis(100)).await;
        assert_eq!(reach, Reach::TcpOpen);
    }

    #[tokio::test]
    async fn eof_before_client_hello_is_not_tls_confirmation() {
        let (mut client, server) = tokio::io::duplex(8);
        drop(server);
        let reach = classify_banner(&mut client, Duration::from_secs(5)).await;
        assert!(matches!(reach, Reach::ClosedByPeer(_)), "{reach:?}");
    }

    #[tokio::test]
    async fn read_error_is_not_tls_confirmation() {
        let reach = classify_banner(&mut FailingRead, Duration::from_secs(5)).await;
        match reach {
            Reach::ReadFailed(r) => assert!(r.contains("reset by test"), "{r}"),
            other => panic!("expected ReadFailed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn eof_reach_ends_target_with_error_not_success() {
        let (run, reason) = scan_with(Reach::ClosedByPeer("eof".into())).await;
        assert!(run.status == TargetStatus::Error);
        assert_eq!(reason.as_deref(), Some("eof"));
        assert!(run.results.is_empty());
    }

    #[tokio::test]
    async fn read_error_reach_ends_target_with_error_not_success() {
        let (run, reason) = scan_with(Reach::ReadFailed("read failed".into())).await;
        assert!(run.status == TargetStatus::Error);
        assert_eq!(reason.as_deref(), Some("read failed"));
        assert!(run.results.is_empty());
    }

    #[tokio::test]
    async fn tcp_open_with_empty_plan_is_partial_with_reason() {
        let (run, reason) = scan_with(Reach::TcpOpen).await;
        assert!(run.status == TargetStatus::Partial);
        assert_eq!(reason.as_deref(), Some(TLS_NOT_CONFIRMED));
    }

    struct Counting(Arc<AtomicUsize>);

    impl Probe for Counting {
        fn probe<'a>(&'a self, _: &'a TargetRef, _: &'a ConnStats) -> BoxFuture<'a, Reach> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Reach::TcpOpen })
        }
    }

    #[tokio::test]
    async fn full_channel_pauses_the_scan() {
        let probed = Arc::new(AtomicUsize::new(0));
        let config = RunConfig {
            channel: 1,
            ..RunConfig::default()
        };
        let (tx, mut rx) = channel(&config);
        let targets: Vec<TargetRef> = (1..=5).map(local).collect();
        let task = tokio::spawn(run_scan(
            empty_plan(),
            targets,
            Arc::new(Counting(Arc::clone(&probed))),
            None,
            Cancel::new(),
            config,
            tx,
        ));
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        assert_eq!(probed.load(Ordering::SeqCst), 2);
        let mut got = 0;
        while rx.recv().await.is_some() {
            got += 1;
        }
        assert_eq!(got, 5);
        assert_eq!(task.await.unwrap(), Ok(5));
    }

    #[tokio::test]
    async fn cancel_stops_before_the_next_target() {
        let probed = Arc::new(AtomicUsize::new(0));
        let cancel = Cancel::new();
        cancel.cancel();
        let config = RunConfig::default();
        let (tx, mut rx) = channel(&config);
        let n = run_scan(
            empty_plan(),
            (1..=3).map(local),
            Arc::new(Counting(Arc::clone(&probed))),
            None,
            cancel,
            config,
            tx,
        )
        .await;
        assert_eq!(n, Ok(0));
        assert_eq!(probed.load(Ordering::SeqCst), 0);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn closed_writer_stops_the_scan() {
        let config = RunConfig::default();
        let (tx, rx) = channel(&config);
        drop(rx);
        let n = run_scan(
            empty_plan(),
            (1..=3).map(local),
            Arc::new(Counting(Arc::new(AtomicUsize::new(0)))),
            None,
            Cancel::new(),
            config,
            tx,
        )
        .await;
        assert_eq!(n, Err(WriterGone));
    }
}
