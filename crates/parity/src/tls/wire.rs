//! Обмен записями TLS поверх TCP: адрес цели, прокси, STARTTLS, сборка
//! сообщений рукопожатия из записей, шифрование и расшифровка.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

use super::crypto::Protector;
use super::hello::{Reader, record};

/// Предел одновременных соединений с одной целью.
const PARALLEL: u32 = 8;

/// Почему сервер не дал пригодного ответа.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    /// Соединение не открылось (код 6 у `tls_sockets`).
    Connect,
    /// STARTTLS не удался или сервер ответил открытым текстом (коды 3 и 4).
    StartTls,
    /// Сервер закрыл соединение, не ответив.
    Closed,
    /// Сервер молчал до истечения таймаута.
    Timeout,
    /// Фатальный alert: код описания.
    Alert(u8),
    /// Ответ не разобран или не подходит к запросу.
    Malformed,
    /// Сервер выбрал шифр, которого не было в ClientHello.
    Foreign,
}

/// Куда подключаться и как готовить соединение.
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// Адрес, на который открывается соединение.
    pub addr: SocketAddr,
    /// Имя узла из командной строки.
    pub host: String,
    /// Порт.
    pub port: u16,
    /// Имя для SNI; `None` для IP-адресов и `--no-sni`.
    pub sni: Option<String>,
    /// Протокол STARTTLS.
    pub starttls: Option<net::Starttls>,
    /// Что отправить в одном пакете с командой STARTTLS.
    pub inject: &'static str,
    /// Домен для XMPP.
    pub xmpp_host: Option<String>,
    /// HTTP-прокси с методом CONNECT.
    pub proxy: Option<SocketAddr>,
    /// Таймаут соединения.
    pub connect_timeout: Duration,
    /// Сколько ждать ответа.
    pub read_timeout: Duration,
    /// Предел одновременных соединений.
    pub permits: Arc<Semaphore>,
    /// Сколько соединений открыто за всё время.
    pub connects: Arc<AtomicUsize>,
    /// Сколько соединений подряд не открылось.
    pub failures: Arc<AtomicUsize>,
}

impl Endpoint {
    /// Цель с настройками по умолчанию.
    #[must_use]
    pub fn new(addr: SocketAddr, host: &str) -> Self {
        let named = net::parse_ip_literal(host).is_none();
        Self {
            addr,
            host: host.to_owned(),
            port: addr.port(),
            sni: named.then(|| host.to_owned()),
            starttls: None,
            inject: "",
            xmpp_host: None,
            proxy: None,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
            permits: Arc::new(Semaphore::new(PARALLEL as usize)),
            connects: Arc::default(),
            failures: Arc::default(),
        }
    }

    /// Та же цель, пока все остальные соединения с ней ждут. Нужна проверкам,
    /// которые держат соединение подолгу: однопоточный сервер в это время
    /// больше никому не отвечает, и соседние проверки приняли бы это за отказ.
    pub async fn alone(&self) -> (Self, Option<OwnedSemaphorePermit>) {
        let quiet = self.permits.clone().acquire_many_owned(PARALLEL).await.ok();
        let mut ep = self.clone();
        ep.permits = Arc::new(Semaphore::new(1));
        (ep, quiet)
    }

    /// Имя, которое уходит в SNI.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.sni
            .as_deref()
            .map(|name| self.xmpp_host.as_deref().unwrap_or(name))
    }

    /// Открывает TCP, при необходимости через прокси.
    ///
    /// # Errors
    ///
    /// Соединение не открылось за `connect_timeout`.
    pub async fn tcp(&self) -> Result<TcpStream, Fail> {
        let deadline = Instant::now() + self.connect_timeout;
        let mut attempt = 0;
        loop {
            attempt += 1;
            self.connects.fetch_add(1, Ordering::Relaxed);
            let address = self.proxy.unwrap_or(self.addr);
            if let Ok(Ok(stream)) = timeout_at(deadline, TcpStream::connect(address)).await {
                let _ = stream.set_nodelay(true);
                if self.proxy.is_none() {
                    self.failures.store(0, Ordering::Relaxed);
                    return Ok(stream);
                }
                if let Some(stream) = self.tunnel(stream, deadline).await {
                    self.failures.store(0, Ordering::Relaxed);
                    return Ok(stream);
                }
            }
            if attempt == 2 || Instant::now() >= deadline {
                self.failures.fetch_add(1, Ordering::Relaxed);
                return Err(Fail::Connect);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn tunnel(&self, mut stream: TcpStream, deadline: Instant) -> Option<TcpStream> {
        let request = format!("CONNECT {} HTTP/1.0\n\n", self.addr);
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") && head.len() < 8192 {
            let byte = timeout_at(deadline, stream.read_u8()).await.ok()?.ok()?;
            head.push(byte);
        }
        let status = String::from_utf8_lossy(&head).into_owned();
        (status.split_whitespace().nth(1) == Some("200")).then_some(stream)
    }

    /// Открывает соединение, готовое к отправке ClientHello.
    ///
    /// # Errors
    ///
    /// [`Fail::Connect`] или [`Fail::StartTls`].
    pub async fn open(&self) -> Result<Wire, Fail> {
        let permit = self.permits.clone().acquire_owned().await.ok();
        let mut stream = self.tcp().await?;
        if let Some(protocol) = self.starttls {
            let host = self.xmpp_host.as_deref().unwrap_or(&self.host);
            let wait = self.read_timeout.max(Duration::from_secs(10));
            net::upgrade_with(&mut stream, protocol, host, wait, self.inject)
                .await
                .map_err(|_| Fail::StartTls)?;
        }
        Ok(Wire {
            stream,
            wait: self.read_timeout,
            raw: Vec::new(),
            partial: Vec::new(),
            read: None,
            write: None,
            version: 0x0301,
            starttls: self.starttls.is_some(),
            permit,
        })
    }
}

/// Что пришло от сервера.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Сообщение рукопожатия вместе с четырёхбайтовым заголовком.
    Message(Vec<u8>),
    /// Alert: уровень и код.
    Alert(u8, u8),
    /// ChangeCipherSpec.
    ChangeCipher,
    /// Данные приложения.
    Data(Vec<u8>),
    /// Запись heartbeat.
    Heartbeat(Vec<u8>),
    /// Не TLS или не расшифровалось.
    Garbage,
    /// Соединение закрыто.
    Closed,
    /// Таймаут чтения.
    Timeout,
}

/// Соединение на уровне записей.
pub struct Wire {
    /// TCP-поток.
    pub stream: TcpStream,
    /// Сколько ждать следующего события.
    pub wait: Duration,
    raw: Vec<u8>,
    partial: Vec<u8>,
    /// Защита входящих записей.
    pub read: Option<Protector>,
    /// Защита исходящих записей.
    pub write: Option<Protector>,
    /// Версия в заголовках исходящих записей.
    pub version: u16,
    starttls: bool,
    permit: Option<OwnedSemaphorePermit>,
}

impl Wire {
    /// Освобождает место в очереди соединений, не закрывая это: нужно, когда
    /// проверка держит несколько соединений сразу.
    pub fn release(&mut self) {
        self.permit = None;
    }

    /// Отправляет сообщение, разбивая его на записи и шифруя.
    ///
    /// # Errors
    ///
    /// Соединение закрыто или набор шифров не поддерживается.
    pub async fn send(&mut self, kind: u8, body: &[u8]) -> Result<(), Fail> {
        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = if body.is_empty() {
            vec![body]
        } else {
            body.chunks(16384).collect()
        };
        for chunk in chunks {
            match &mut self.write {
                Some(protector) => {
                    let (kind, sealed) = protector.seal(kind, chunk).ok_or(Fail::Malformed)?;
                    out.extend(record(kind, self.version, &sealed));
                }
                None => out.extend(record(kind, self.version, chunk)),
            }
        }
        self.send_raw(&out).await
    }

    /// Отправляет байты без изменений.
    ///
    /// # Errors
    ///
    /// Соединение закрыто.
    pub async fn send_raw(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        let sent = tokio::time::timeout(self.wait, self.stream.write_all(bytes)).await;
        sent.map_err(|_| Fail::Timeout)?.map_err(|_| Fail::Closed)
    }

    /// Прощается по протоколу и закрывает соединение.
    pub async fn close(mut self) {
        let _ = self.send(0x15, &[1, 0]).await;
        let _ = self.stream.shutdown().await;
    }

    /// Ждёт следующее событие.
    pub async fn next(&mut self) -> Event {
        let deadline = Instant::now() + self.wait;
        loop {
            if let Some(event) = self.pop() {
                return event;
            }
            let mut chunk = [0u8; 16 * 1024];
            match timeout_at(deadline, self.stream.read(&mut chunk)).await {
                Err(_) => return Event::Timeout,
                Ok(Err(_) | Ok(0)) => return Event::Closed,
                Ok(Ok(len)) => self.raw.extend(chunk.iter().take(len)),
            }
        }
    }

    /// Непрочитанные байты: нужны проверкам, которые ждут ответ не по TLS.
    #[must_use]
    pub fn pending(&self) -> &[u8] {
        &self.raw
    }

    fn pop(&mut self) -> Option<Event> {
        loop {
            if let Some(len) = Reader::new(&self.partial).take(4).and_then(|_| {
                let mut head = Reader::new(self.partial.get(1..)?);
                head.int(3)
            }) && self.partial.len() >= len + 4
            {
                let rest = self.partial.split_off(len + 4);
                return Some(Event::Message(std::mem::replace(&mut self.partial, rest)));
            }
            let mut head = Reader::new(&self.raw);
            let kind = head.u8()?;
            if !(0x14..=0x18).contains(&kind) {
                return Some(Event::Garbage);
            }
            let version = head.u16()?;
            if version >> 8 != 3 {
                return Some(Event::Garbage);
            }
            let body = head.vec16()?.to_vec();
            self.raw.drain(..body.len() + 5);
            let plain_alert = kind == 0x15 && body.len() == 2;
            let (kind, body) = match &mut self.read {
                Some(read) if kind != 0x14 && !plain_alert => {
                    match read.open(kind, version.to_be_bytes(), &body) {
                        Some(opened) => opened,
                        None => return Some(Event::Garbage),
                    }
                }
                _ => (kind, body),
            };
            match kind {
                0x14 => return Some(Event::ChangeCipher),
                0x15 => {
                    let level = body.first().copied()?;
                    return Some(Event::Alert(level, body.get(1).copied().unwrap_or(0)));
                }
                0x16 => self.partial.extend(body),
                0x17 => return Some(Event::Data(body)),
                _ => return Some(Event::Heartbeat(body)),
            }
        }
    }

    /// Причина отказа по событию, которое прервало рукопожатие.
    #[must_use]
    pub fn failure(&self, event: &Event) -> Fail {
        match event {
            Event::Alert(_, code) => Fail::Alert(*code),
            Event::Closed => Fail::Closed,
            Event::Timeout => Fail::Timeout,
            Event::Garbage
                if self.starttls && self.raw.first().is_some_and(u8::is_ascii_graphic) =>
            {
                Fail::StartTls
            }
            _ => Fail::Malformed,
        }
    }
}
