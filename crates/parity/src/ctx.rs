//! Контекст сканирования одной цели: какие протоколы есть у сервера, какой
//! список шифров ему подходит, требует ли он сертификат клиента и что
//! отвечает по HTTP. Всё это нужно почти каждой проверке, поэтому выясняется
//! один раз (`determine_optimal_sockets_params`, `determine_optimal_proto`).

use std::collections::HashMap;
use std::future::poll_fn;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{OnceCell, SetOnce};
use tokio::time::{Instant, timeout_at};

use crate::data;
use crate::opts::{Check, Options};
use crate::report::{Report, Sev};
use crate::sections::defaults::Survey;
use crate::sections::fs::DhGroup;
use crate::tls::client::{self, Attempt, Client, Depth, Identity, Refused, Reply, attempt};
use crate::tls::crypto::{self, Kx, Suite};
use crate::tls::hello::Hello;
use crate::tls::sslv2::{self, Ssl2};
use crate::tls::wire::{Endpoint, Event, Fail};

/// Версия протокола.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Proto {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl Proto {
    /// Все версии от старой к новой.
    pub const ALL: [Self; 6] = [
        Self::Ssl2,
        Self::Ssl3,
        Self::Tls10,
        Self::Tls11,
        Self::Tls12,
        Self::Tls13,
    ];

    /// Код версии на проводе.
    #[must_use]
    pub const fn version(self) -> u16 {
        match self {
            Self::Ssl2 => 0x0002,
            Self::Ssl3 => 0x0300,
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }

    /// Имя в отчёте.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssl2 => "SSLv2",
            Self::Ssl3 => "SSLv3",
            Self::Tls10 => "TLSv1",
            Self::Tls11 => "TLSv1.1",
            Self::Tls12 => "TLSv1.2",
            Self::Tls13 => "TLSv1.3",
        }
    }

    /// Имя в идентификаторах находок: `tls1_2`.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Ssl2 => "ssl2",
            Self::Ssl3 => "ssl3",
            Self::Tls10 => "tls1",
            Self::Tls11 => "tls1_1",
            Self::Tls12 => "tls1_2",
            Self::Tls13 => "tls1_3",
        }
    }

    /// Версия по коду.
    #[must_use]
    pub fn from_version(version: u16) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|proto| proto.version() == version)
    }
}

/// Просит ли сервер сертификат клиента (`CLIENT_AUTH`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ClientAuth {
    #[default]
    None,
    Optional,
    Required,
}

/// Что выяснилось до основных проверок.
#[derive(Clone, Debug)]
pub struct Facts {
    /// Ответ на ClientHello SSLv2.
    pub ssl2: Ssl2,
    /// Ответы на SSLv3, TLS 1.0, 1.1, 1.2 и 1.3.
    pub attempts: [Attempt; 5],
    /// Версии TLS 1.3: `0x0304` и черновики `0x7fxx`.
    pub drafts: Vec<u16>,
    /// Сервер ждёт key_share под номером из черновиков до 23-го.
    pub old_key_share: bool,
    /// Рабочий список шифров TLS 1.2 (`TLS12_CIPHER`).
    pub tls12_list: &'static [u16],
    /// Шифр, выбранный сервером из этого списка.
    pub tls12_cipher: Option<u16>,
    /// Сервер не переносит больше 128 шифров в ClientHello.
    pub size_limit_bug: bool,
    /// Сертификат клиента.
    pub client_auth: ClientAuth,
    /// Имена УЦ из CertificateRequest в DER.
    pub authorities: Vec<Vec<u8>>,
}

impl Facts {
    /// Поддерживает ли сервер версию.
    #[must_use]
    pub fn offers(&self, proto: Proto) -> bool {
        match proto {
            Proto::Ssl2 => self.ssl2.offered(),
            Proto::Ssl3 => self.attempts[0].code == 0,
            Proto::Tls10 => self.attempts[1].code == 0,
            Proto::Tls11 => self.attempts[2].code == 0,
            Proto::Tls12 => self.attempts[3].code == 0,
            Proto::Tls13 => self.attempts[4].code == 0,
        }
    }

    /// Ответ на ClientHello этой версии, если сервер её предлагает.
    #[must_use]
    pub fn reply(&self, proto: Proto) -> Option<&Reply> {
        let at = (proto as usize).checked_sub(1)?;
        let attempt = self.attempts.get(at)?;
        attempt.reply.as_ref().filter(|_| attempt.code == 0)
    }

    /// Предлагает эту версию и никакую другую (`TLS13_ONLY`).
    #[must_use]
    pub fn only(&self, proto: Proto) -> bool {
        Proto::ALL
            .into_iter()
            .all(|other| self.offers(other) == (other == proto))
    }

    /// Самая новая версия, кроме SSLv2, которую предлагает сервер.
    #[must_use]
    pub fn best(&self) -> Option<Proto> {
        Proto::ALL
            .into_iter()
            .rev()
            .find(|p| *p != Proto::Ssl2 && self.offers(*p))
    }

    /// Предлагаемые версии, кроме SSLv2, от новой к старой.
    pub fn offered(&self) -> impl Iterator<Item = Proto> + '_ {
        Proto::ALL
            .into_iter()
            .rev()
            .filter(|p| *p != Proto::Ssl2 && self.offers(*p))
    }

    /// Ответил ли сервер хоть на один ClientHello.
    #[must_use]
    pub fn alive(&self) -> bool {
        self.ssl2.offered() || self.attempts.iter().any(Attempt::answered)
    }
}

/// Ответ HTTP.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Http {
    /// Всё, что пришло от сервера.
    pub raw: Vec<u8>,
    /// Время получения заголовков, секунды Unix.
    pub at: i64,
}

impl Http {
    /// Строка состояния и заголовки без управляющих символов
    /// (`sanitze_http_header`).
    #[must_use]
    pub fn head(&self) -> String {
        let mut out = String::new();
        for line in String::from_utf8_lossy(&self.raw).split('\n') {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                break;
            }
            if line.trim_start_matches(' ').starts_with(['<', '{']) {
                continue;
            }
            out.extend(line.chars().filter(|c| !c.is_ascii_control()));
            out.push('\n');
        }
        out
    }

    /// Тело ответа.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        let find = |mark: &[u8]| {
            self.raw
                .windows(mark.len())
                .position(|w| w == mark)
                .map(|at| at + mark.len())
        };
        let at = find(b"\r\n\r\n")
            .or_else(|| find(b"\n\n"))
            .unwrap_or(self.raw.len());
        self.raw.get(at..).unwrap_or_default()
    }

    /// Ответ получен целиком: заголовки и тело объявленной длины.
    fn complete(&self) -> bool {
        let Some(head) = self.raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let text = String::from_utf8_lossy(self.raw.get(..head).unwrap_or_default()).to_lowercase();
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok());
        match length {
            Some(length) => self.raw.len() >= head + 4 + length,
            None => text.contains("transfer-encoding: chunked") && self.raw.ends_with(b"0\r\n\r\n"),
        }
    }
}

/// Почему сканирование остановлено.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fatal {
    /// Текст для терминала.
    pub text: String,
    /// Код выхода.
    pub code: u8,
}

type Cached = std::sync::Arc<OnceCell<Attempt>>;

/// Набор, который сервер согласился использовать.
#[derive(Clone, Debug)]
pub struct Found {
    /// Набор.
    pub cipher: &'static data::Cipher,
    /// Ответ сервера с этим набором.
    pub reply: Reply,
}

impl Found {
    /// Обмен ключами для таблиц: `ECDH 256`, `ECDH/MLKEM`, `RSA`.
    #[must_use]
    pub fn kx(&self) -> String {
        let key = self.reply.key.as_ref();
        let family = match key.map(|key| key.name) {
            Some("X25519" | "X448") => "ECDH",
            Some("SecP256r1MLKEM768" | "X25519MLKEM768" | "SecP384r1MLKEM1024") => "ECDH/MLKEM",
            Some("X25519Kyber768Draft00") => "ECDH/Kyber",
            Some(name) if name.starts_with("MLKEM") => name,
            Some(_) => key.map_or("", |key| key.family),
            None => "",
        };
        let kx = if self.cipher.kx == "any" {
            family
        } else {
            self.cipher.kx
        };
        match key {
            Some(key) if matches!(kx, "ECDH" | "DH" | "EDH") => format!("{kx} {}", key.bits),
            _ => kx.to_owned(),
        }
    }
}

/// Ждёт завершения всех задач, сохраняя порядок.
pub async fn join_all<F: Future>(tasks: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut slots: Vec<(_, Option<F::Output>)> = tasks
        .into_iter()
        .map(|task| (Box::pin(task), None))
        .collect();
    poll_fn(|cx| {
        let mut waiting = false;
        for (task, done) in &mut slots {
            if done.is_none() {
                match task.as_mut().poll(cx) {
                    Poll::Ready(value) => *done = Some(value),
                    Poll::Pending => waiting = true,
                }
            }
        }
        if waiting {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    slots.into_iter().filter_map(|(_, done)| done).collect()
}

/// Всё, что нужно проверкам.
pub struct Ctx {
    /// Параметры сканирования.
    pub opts: Options,
    /// Цель.
    pub ep: Endpoint,
    /// Имя узла (`NODE`).
    pub node: String,
    /// Путь для HTTP-запросов (`URL_PATH`).
    pub path: String,
    /// Обратная запись DNS.
    pub rdns: String,
    /// Другие адреса узла.
    pub other_ips: Vec<String>,
    /// Что выяснилось до проверок.
    pub facts: Facts,
    /// Сервис: `HTTP`, `SMTP`, имя протокола STARTTLS или пусто.
    pub service: String,
    /// Сертификат клиента.
    pub identity: Option<Identity>,
    /// На перебор шифров сервер ответил шифром, которого ему не предлагали.
    pub(crate) foreign: AtomicBool,
    http: OnceCell<Option<Http>>,
    pub(crate) survey: OnceCell<Survey>,
    cache: Mutex<HashMap<(u16, Vec<u16>), Cached>>,
    found: [OnceCell<Vec<Found>>; 6],
    ordered: [OnceCell<Vec<Found>>; 6],
    /// Кривые из раздела о прямой секретности (`CURVES_OFFERED`).
    pub(crate) curves: SetOnce<Vec<&'static str>>,
    /// Группа DH, которую этот раздел нашёл в TLS 1.2 и старше
    /// (`DH_GROUP_OFFERED`).
    pub(crate) dh: SetOnce<Option<DhGroup>>,
}

impl Ctx {
    /// Выясняет возможности сервера.
    pub async fn new(
        opts: Options,
        ep: Endpoint,
        node: String,
        path: String,
        identity: Option<Identity>,
    ) -> Self {
        let mut facts = protocols(&ep).await;
        if facts.offers(Proto::Tls12) {
            // 11 наборов, которых нет в TLS12_CIPHER: вместе больше 128.
            let mut list = vec![
                0xc086, 0xc088, 0xc08a, 0xc08c, 0xc08e, 0xc090, 0xc092, 0xfeff, 0xffe0, 0x001e,
                0x0022,
            ];
            list.extend(facts.tls12_list);
            let hello = Hello::new(0x0303, &list, ep.server_name());
            facts.size_limit_bug = attempt(&ep, &hello, Depth::Hello).await.code != 0;
        }
        let mut ctx = Self {
            opts,
            ep,
            node,
            path,
            rdns: String::new(),
            other_ips: Vec::new(),
            facts,
            service: String::new(),
            identity,
            foreign: AtomicBool::new(false),
            http: OnceCell::new(),
            survey: OnceCell::new(),
            cache: Mutex::default(),
            found: Default::default(),
            ordered: Default::default(),
            curves: SetOnce::new(),
            dh: SetOnce::new(),
        };
        ctx.client_auth().await;
        ctx
    }

    /// ClientHello со списком шифров, как у `tls_sockets`.
    #[must_use]
    pub fn hello(&self, version: u16, ciphers: &[u16]) -> Hello {
        let mut hello = Hello::new(version, ciphers, self.ep.server_name());
        hello.old_key_share = self.facts.old_key_share;
        hello
    }

    /// Стандартный список шифров для версии.
    #[must_use]
    pub fn list(&self, proto: Proto) -> &'static [u16] {
        match proto {
            Proto::Tls13 => data::list("TLS13_CIPHER"),
            Proto::Tls12 => self.facts.tls12_list,
            _ => data::list("TLS_CIPHER"),
        }
    }

    /// Проба с заданными шифрами. Одинаковые пробы разных проверок идут на
    /// сервер один раз: читается весь ответ, чтобы его хватило всем.
    pub async fn try_ciphers(&self, version: u16, ciphers: &[u16]) -> Attempt {
        let cell = {
            let Ok(mut cache) = self.cache.lock() else {
                return Attempt::default();
            };
            cache
                .entry((version, ciphers.to_vec()))
                .or_default()
                .clone()
        };
        let hello = self.hello(version, ciphers);
        let answer = cell
            .get_or_init(|| attempt(&self.ep, &hello, Depth::Key))
            .await
            .clone();
        self.foreign.fetch_or(answer.foreign, Ordering::Relaxed);
        answer
    }

    /// Наборы, которые сервер принимает по заданной версии, в порядке
    /// убывания стойкости. Результат общий для всех проверок.
    pub async fn found(&self, proto: Proto) -> &[Found] {
        let Some(cell) = self.found.get(proto as usize) else {
            return &[];
        };
        cell.get_or_init(|| self.search(proto, |_| true)).await
    }

    /// Наборы, подходящие под условие: из общего перебора, если он нужен и
    /// другим проверкам, иначе отдельными запросами.
    pub async fn pick(&self, proto: Proto, fits: impl Fn(&data::Cipher) -> bool) -> Vec<Found> {
        if self.enumerates() {
            return self
                .found(proto)
                .await
                .iter()
                .filter(|f| fits(f.cipher))
                .cloned()
                .collect();
        }
        self.search(proto, fits).await
    }

    /// Те же наборы в порядке, в котором их выбирает сервер. ChaCha20 идёт
    /// последним, чтобы не сработало правило «первым предложил клиент» у
    /// серверов с `PRIORITIZE_CHACHA`.
    pub async fn ordered(&self, proto: Proto) -> &[Found] {
        let Some(cell) = self.ordered.get(proto as usize) else {
            return &[];
        };
        cell.get_or_init(|| async {
            let found = self.found(proto).await;
            let (chacha, other): (Vec<_>, Vec<_>) =
                found.iter().map(|f| f.cipher).partition(|c| c.is_chacha());
            self.drain(proto, [other, chacha].concat()).await
        })
        .await
    }

    /// Перебирает наборы частями параллельно.
    async fn search(&self, proto: Proto, fits: impl Fn(&data::Cipher) -> bool) -> Vec<Found> {
        if proto == Proto::Ssl2 || !self.facts.offers(proto) {
            return Vec::new();
        }
        let all: Vec<_> = data::ciphers()
            .iter()
            .filter(|c| c.fits(proto.version()) && fits(c))
            .collect();
        let parts = all.chunks(40).map(|part| self.drain(proto, part.to_vec()));
        let mut found = join_all(parts).await.concat();
        found.sort_by_key(|f| all.iter().position(|c| c.code == f.cipher.code));
        found
    }

    /// Забирает у сервера наборы из списка по одному, пока он отвечает.
    pub async fn drain(&self, proto: Proto, mut left: Vec<&'static data::Cipher>) -> Vec<Found> {
        let mut found = Vec::new();
        while !left.is_empty() {
            let mut list: Vec<u16> = left.iter().map(|c| c.short()).collect();
            list.push(0x00ff);
            let hello = self.hello(proto.version(), &list);
            let answer = attempt(&self.ep, &hello, Depth::Key).await;
            self.foreign.fetch_or(answer.foreign, Ordering::Relaxed);
            let Some(reply) = answer.reply.filter(|_| answer.code == 0) else {
                break;
            };
            let Some(at) = left.iter().position(|c| c.short() == reply.cipher) else {
                break;
            };
            found.push(Found {
                cipher: left.remove(at),
                reply,
            });
        }
        found
    }

    /// Нужен ли этому запуску полный перебор шифров. Тогда остальные
    /// проверки берут ответ из него и не открывают лишних соединений.
    #[must_use]
    pub fn enumerates(&self) -> bool {
        [
            Check::ServerPreference,
            Check::AllCiphers,
            Check::CipherPerProto,
        ]
        .into_iter()
        .any(|check| self.opts.runs(check))
    }

    /// Принимает ли сервер по этой версии хоть один набор из списка.
    pub async fn accepts(&self, proto: Proto, list: &[u16]) -> bool {
        if !self.facts.offers(proto) {
            return false;
        }
        if self.enumerates() {
            return self
                .found(proto)
                .await
                .iter()
                .any(|f| list.contains(&f.cipher.short()));
        }
        let mut list: Vec<u16> = list
            .iter()
            .copied()
            .filter(|code| data::cipher(*code).is_some_and(|c| c.fits(proto.version())))
            .collect();
        if list.is_empty() {
            return false;
        }
        list.push(0x00ff);
        self.try_ciphers(proto.version(), &list).await.answered()
    }

    /// ClientHello для полного соединения: только наборы, которые клиент
    /// умеет довести до конца.
    #[must_use]
    pub fn session_hello(&self, proto: Proto) -> Hello {
        let usable = |code: &u16| {
            Suite::new(*code).is_some_and(|s| (s.kx == Kx::Tls13) == (proto == Proto::Tls13))
        };
        let ciphers: Vec<u16> = self.list(proto).iter().copied().filter(usable).collect();
        let mut hello = self.hello(proto.version(), &ciphers);
        hello.random = crypto::random(32);
        hello
    }

    /// Соединение по самой новой версии, которая доводится до конца.
    ///
    /// # Errors
    ///
    /// Ни одна версия не подошла: причина и ответ последней.
    pub async fn connect(&self) -> Result<Client, Refused> {
        let mut last = Refused::new((Fail::Connect, Reply::default()));
        for proto in self.facts.offered() {
            match self.connect_with(proto).await {
                Ok(client) => return Ok(client),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Соединение по заданной версии.
    ///
    /// # Errors
    ///
    /// Рукопожатие не завершилось.
    pub async fn connect_with(&self, proto: Proto) -> Result<Client, Refused> {
        client::connect(&self.ep, &self.session_hello(proto), self.identity.as_ref()).await
    }

    /// Запрос `GET`. В `extra` идут готовые строки заголовков, каждая с `\r\n`.
    #[must_use]
    pub fn request(&self, encoding: &str, extra: &str) -> String {
        const STANDARD: &str = "TLS tester from https://testssl.sh/";
        const SNEAKY: &str =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0";
        let agent = match &self.opts.user_agent {
            Some(agent) => agent.as_str(),
            None if self.opts.sneaky => SNEAKY,
            None => STANDARD,
        };
        let mut head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {agent}\r\n",
            self.path, self.node
        );
        if let Some(auth) = &self.opts.basic_auth {
            head += &format!("Authorization: Basic {}\r\n", data::base64(auth.as_bytes()));
        }
        for header in &self.opts.headers {
            head += &format!("{header}\r\n");
        }
        head += &format!(
            "{extra}Accept-Encoding: {encoding}\r\nAccept: */*\r\nConnection: Close\r\n\r\n"
        );
        head
    }

    /// Отправляет запрос и читает ответ до закрытия соединения или пять
    /// секунд (`HEADER_MAXSLEEP`).
    pub async fn fetch(&self, request: &str) -> Option<Http> {
        let mut client = self.connect().await.ok()?;
        client.send(request.as_bytes()).await.ok()?;
        let http = read(&mut client).await;
        client.close().await;
        Some(http)
    }

    /// Ответ на основной запрос, один на все проверки.
    pub async fn http(&self) -> Option<&Http> {
        self.http
            .get_or_init(|| async { self.fetch(&self.request("identity", "")).await })
            .await
            .as_ref()
    }

    /// Просит ли сервер сертификат клиента: запрос вместе с удачным
    /// рукопожатием означает, что сертификат необязателен.
    async fn client_auth(&mut self) {
        let Some(proto) = self.facts.best() else {
            return;
        };
        let hello = self.session_hello(proto);
        let reply = client::probe(&self.ep, &hello, Depth::Full).await.ok();
        let Some(request) = reply.and_then(|reply| reply.cert_request) else {
            return;
        };
        self.facts.authorities = request.authorities;
        self.facts.client_auth = ClientAuth::Required;
        let Ok(mut client) = self.connect_with(proto).await else {
            return;
        };
        // В TLS 1.3 отказ приходит уже после рукопожатия.
        let refused = if proto == Proto::Tls13 {
            let _ = client.send(self.request("identity", "").as_bytes()).await;
            matches!(
                client.recv().await,
                Err(Event::Alert(_, 40..=49 | 80 | 116) | Event::Garbage)
            )
        } else {
            false
        };
        if !refused {
            self.facts.client_auth = ClientAuth::Optional;
        }
        client.close().await;
    }
}

async fn read(client: &mut Client) -> Http {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut http = Http::default();
    loop {
        match timeout_at(deadline, client.recv()).await {
            Ok(Ok(bytes)) => {
                if http.raw.is_empty() {
                    http.at = now();
                }
                http.raw.extend(bytes);
            }
            _ => return http,
        }
        if http.complete() || http.raw.len() > 1 << 20 {
            return http;
        }
    }
}

/// Текущее время, секунды Unix.
#[must_use]
pub fn now() -> i64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(elapsed.as_secs()).unwrap_or(0)
}

/// Опрашивает версии протоколов.
async fn protocols(ep: &Endpoint) -> Facts {
    let base = |version: u16, list: &[u16]| Hello::new(version, list, ep.server_name());
    let old = data::list("TLS_CIPHER");
    let tls13 = data::list("TLS13_CIPHER");
    let new =
        base(0x0304, tls13).versions(&[0x0304, 0x7f1c, 0x7f1b, 0x7f1a, 0x7f19, 0x7f18, 0x7f17]);
    let hellos = [
        base(0x0300, old),
        base(0x0301, old),
        base(0x0302, old),
        base(0x0303, data::list("TLS12_CIPHER")),
        new,
    ];
    let (ssl2, ssl3, tls10, tls11, mut tls12, mut last) = tokio::join!(
        sslv2::probe(ep, &sslv2::CIPHERS),
        attempt(ep, &hellos[0], Depth::Hello),
        attempt(ep, &hellos[1], Depth::Hello),
        attempt(ep, &hellos[2], Depth::Hello),
        attempt(ep, &hellos[3], Depth::Hello),
        attempt(ep, &hellos[4], Depth::Hello),
    );
    let mut tls12_list = data::list("TLS12_CIPHER");
    if tls12.code != 0 {
        for name in ["TLS12_CIPHER_2ND_TRY", "TLS12_CIPHER_3RD_TRY"] {
            let again = attempt(ep, &base(0x0303, data::list(name)), Depth::Hello).await;
            if again.code == 0 || (again.code == 2 && tls12.code != 2) {
                tls12_list = data::list(name);
                tls12 = again;
            }
            if tls12.code == 0 {
                break;
            }
        }
    }
    let tls12_cipher = tls12
        .reply
        .as_ref()
        .filter(|_| tls12.code == 0)
        .map(|reply| reply.cipher);
    let mut old_key_share = false;
    if last.code != 0 {
        let mut hello = base(0x0304, tls13).versions(&[0x7f16, 0x7f15, 0x7f14, 0x7f13, 0x7f12]);
        hello.old_key_share = true;
        let again = attempt(ep, &hello, Depth::Hello).await;
        if again.code == 0 {
            last = again;
            old_key_share = true;
        } else {
            let mut list = tls13.to_vec();
            match tls12_cipher {
                Some(code) => list.extend([code, 0x00ff]),
                None => list.extend(old),
            }
            last = attempt(ep, &base(0x0304, &list), Depth::Hello).await;
        }
    }
    let mut drafts = Vec::new();
    if last.code == 0 {
        drafts.extend(last.reply.as_ref().map(|reply| reply.raw_version));
        let early = [0x7f16, 0x7f15, 0x7f14, 0x7f13, 0x7f12];
        let late = [0x7f1c, 0x7f1b, 0x7f1a, 0x7f19, 0x7f18, 0x7f17, 0x0304];
        for (list, old_key_share) in [(&early[..], true), (&late[..], false)] {
            loop {
                let left: Vec<u16> = list
                    .iter()
                    .copied()
                    .filter(|v| !drafts.contains(v))
                    .collect();
                if left.is_empty() {
                    break;
                }
                let mut hello = base(0x0304, tls13).versions(&left);
                hello.old_key_share = old_key_share;
                let next = attempt(ep, &hello, Depth::Hello).await;
                match next.reply {
                    Some(reply) if next.code == 0 && left.contains(&reply.raw_version) => {
                        drafts.push(reply.raw_version);
                    }
                    _ => break,
                }
            }
        }
    }
    Facts {
        ssl2,
        attempts: [ssl3, tls10, tls11, tls12, last],
        drafts,
        old_key_share,
        tls12_list,
        tls12_cipher,
        size_limit_bug: false,
        client_auth: ClientAuth::None,
        authorities: Vec::new(),
    }
}

/// Предварительная находка о пределе в 128 шифров
/// (`determine_sizelimitbug`).
#[must_use]
pub fn size_limit(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    if ctx.facts.size_limit_bug {
        r.out(" Pre-test: ");
        r.prln(crate::report::Style::Medium, "128 cipher limit bug");
        r.fileout("pre_128cipher", Sev::Medium, "128 cipher limit bug");
    } else {
        r.fileout("pre_128cipher", Sev::Info, "No 128 cipher limit bug");
    }
    r
}
