//! Рукопожатие: от одного ClientHello для пробы до полного соединения с
//! передачей данных, возобновлением сессии и пересогласованием.

use super::crypto::{self, Hash, Kx, Protector, Share, Suite};
use super::hello::{
    Hello, Reader, ext, from_ssl2, message, pairs, record, retried, u16s, vec8, vec16,
};
use super::wire::{Endpoint, Event, Fail, Wire};
use crate::data;

const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// До какого места читать ответ.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Depth {
    /// Только ServerHello.
    Hello,
    /// ServerHello и эфемерный ключ.
    Key,
    /// Весь ответ сервера: сертификаты, OCSP, расширения.
    Full,
}

/// Эфемерный ключ сервера.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TempKey {
    /// Код группы; 0 для произвольного DH.
    pub group: u16,
    /// Стойкость в битах, как её печатает testssl.sh.
    pub bits: u16,
    /// Имя: `X25519`, `P-256`, `ffdhe2048` или пусто.
    pub name: &'static str,
    /// Семейство: `ECDH`, `DH` или пусто для X25519, X448 и KEM.
    pub family: &'static str,
    /// Простое число DH.
    pub prime: Vec<u8>,
    /// Открытый ключ сервера.
    pub public: Vec<u8>,
    generator: Vec<u8>,
}

/// Запрос сертификата клиента.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertRequest {
    /// Имена УЦ в DER.
    pub authorities: Vec<Vec<u8>>,
    /// Допустимые алгоритмы подписи.
    pub sigalgs: Vec<u16>,
    /// Контекст TLS 1.3.
    context: Vec<u8>,
}

/// Ответ сервера.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    /// Согласованная версия.
    pub version: u16,
    /// Версия на проводе: отличается от `version` у черновиков TLS 1.3.
    pub raw_version: u16,
    /// Набор шифров.
    pub cipher: u16,
    /// Случайное значение сервера.
    pub random: Vec<u8>,
    /// Идентификатор сессии.
    pub session_id: Vec<u8>,
    /// Метод сжатия.
    pub compression: u8,
    /// Расширения ServerHello, EncryptedExtensions и сертификата.
    pub extensions: Vec<(u16, Vec<u8>)>,
    /// Цепочка сертификатов в порядке отправки.
    pub certs: Vec<Vec<u8>>,
    /// Ответ OCSP, приложенный к сертификату.
    pub staple: Option<Vec<u8>>,
    /// Эфемерный ключ.
    pub key: Option<TempKey>,
    /// Алгоритм подписи: два байта, как на проводе.
    pub signature: Option<(u8, u8)>,
    /// Сервер запросил сертификат клиента.
    pub cert_request: Option<CertRequest>,
    /// Метод сжатия сертификата.
    pub cert_compression: Option<u16>,
    /// Предупреждения (alert уровня warning), пришедшие по пути.
    pub warnings: Vec<u8>,
    /// Сервер ответил HelloRetryRequest.
    pub retried: bool,
    /// Ответ получен целиком.
    pub complete: bool,
}

impl Reply {
    /// Тело расширения по номеру.
    #[must_use]
    pub fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, body)| body.as_slice())
    }

    /// Ключ сервера или группа из HelloRetryRequest.
    fn key_share(&self) -> Option<&[u8]> {
        self.extension(ext::KEY_SHARE)
            .or_else(|| self.extension(ext::OLD_KEY_SHARE))
    }

    /// Протокол, выбранный через ALPN.
    #[must_use]
    pub fn alpn(&self) -> Option<String> {
        let mut body = Reader::new(self.extension(ext::ALPN)?);
        let mut list = Reader::new(body.vec16()?);
        Some(String::from_utf8_lossy(list.vec8()?).into_owned())
    }

    /// Протоколы NPN.
    #[must_use]
    pub fn npn(&self) -> Option<Vec<String>> {
        let mut body = Reader::new(self.extension(ext::NPN)?);
        let mut out = Vec::new();
        while !body.is_empty() {
            out.push(String::from_utf8_lossy(body.vec8()?).into_owned());
        }
        Some(out)
    }

    /// Группы, которые сервер перечислил в supported_groups.
    #[must_use]
    pub fn groups(&self) -> Vec<u16> {
        self.extension(ext::GROUPS)
            .map_or_else(Vec::new, |body| pairs(body.get(2..).unwrap_or_default()))
    }
}

/// Итог одной пробы в терминах `tls_sockets`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attempt {
    /// 0 запрошенная версия, 1 отказ, 2 другая версия, 3 и 4 ответ открытым
    /// текстом после STARTTLS, 6 нет соединения.
    pub code: u8,
    /// Версия четырьмя цифрами (`0303`) или словесное описание сбоя.
    pub detected: String,
    /// Ответ сервера.
    pub reply: Option<Reply>,
    /// Сервер выбрал шифр, которого ему не предлагали
    /// (`BAD_SERVER_HELLO_CIPHER`).
    pub foreign: bool,
}

impl Attempt {
    /// Сервер ответил ServerHello любой версии.
    #[must_use]
    pub const fn answered(&self) -> bool {
        matches!(self.code, 0 | 2)
    }
}

/// Причина сбоя рукопожатия и то, что сервер успел прислать.
pub type Refused = Box<(Fail, Reply)>;

/// Проба с разбором результата в коды testssl.sh.
pub async fn attempt(endpoint: &Endpoint, hello: &Hello, depth: Depth) -> Attempt {
    let result = probe(endpoint, hello, depth).await;
    let foreign = matches!(result, Err(Fail::Foreign));
    let (code, detected, reply) = match result {
        Ok(reply) => {
            let code = if reply.version == hello.version { 0 } else { 2 };
            (code, format!("{:04x}", reply.version), Some(reply))
        }
        Err(Fail::Connect) => (6, String::new(), None),
        Err(Fail::StartTls) => (3, String::new(), None),
        Err(Fail::Malformed | Fail::Foreign) => (1, "reply malformed".to_owned(), None),
        Err(Fail::Alert(_)) => (1, "reply contained no ServerHello".to_owned(), None),
        Err(Fail::Closed | Fail::Timeout) => (1, "closed TCP connection ".to_owned(), None),
    };
    Attempt {
        code,
        detected,
        reply,
        foreign,
    }
}

/// Результат пробы.
pub type Outcome = Result<Reply, Fail>;

/// Возобновляемая сессия.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    /// Версия, в которой получена сессия.
    pub version: u16,
    /// Набор шифров.
    pub cipher: u16,
    /// Билет или пусто.
    pub ticket: Vec<u8>,
    /// Идентификатор сессии или пусто.
    pub session_id: Vec<u8>,
    /// Подсказка о сроке жизни в секундах.
    pub lifetime: u32,
    /// Предел ранних данных TLS 1.3.
    pub early_data: u32,
    age_add: u32,
    secret: Vec<u8>,
    ems: bool,
}

/// Сертификат и ключ клиента для `--mtls`.
#[derive(Clone)]
pub struct Identity {
    /// Цепочка DER.
    pub chain: Vec<Vec<u8>>,
    /// Ключ.
    pub key: Signer,
}

/// Закрытый ключ клиента.
#[derive(Clone)]
#[allow(missing_docs)]
pub enum Signer {
    Rsa(std::sync::Arc<ring::signature::RsaKeyPair>),
    P256(std::sync::Arc<ring::signature::EcdsaKeyPair>),
    P384(std::sync::Arc<ring::signature::EcdsaKeyPair>),
    Ed25519(std::sync::Arc<ring::signature::Ed25519KeyPair>),
}

impl Signer {
    /// Подписывает сообщение одним из предложенных алгоритмов.
    fn sign(&self, version: u16, offered: &[u16], text: &[u8]) -> Option<(u16, Vec<u8>)> {
        use ring::signature as sig;
        let rng = ring::rand::SystemRandom::new();
        match self {
            Self::Rsa(key) => {
                let choice: &[(u16, &'static dyn sig::RsaEncoding)] = &[
                    (0x0804, &sig::RSA_PSS_SHA256),
                    (0x0805, &sig::RSA_PSS_SHA384),
                    (0x0806, &sig::RSA_PSS_SHA512),
                    (0x0401, &sig::RSA_PKCS1_SHA256),
                    (0x0501, &sig::RSA_PKCS1_SHA384),
                    (0x0601, &sig::RSA_PKCS1_SHA512),
                ];
                let (code, encoding) = choice.iter().find(|(code, _)| {
                    offered.contains(code) && (version >= 0x0304) == (*code >= 0x0800)
                })?;
                let mut out = vec![0; key.public().modulus_len()];
                key.sign(*encoding, &rng, text, &mut out).ok()?;
                Some((*code, out))
            }
            Self::P256(key) => Some((0x0403, key.sign(&rng, text).ok()?.as_ref().to_vec())),
            Self::P384(key) => Some((0x0503, key.sign(&rng, text).ok()?.as_ref().to_vec())),
            Self::Ed25519(key) => Some((0x0807, key.sign(text).as_ref().to_vec())),
        }
    }
}

/// Рукопожатие в процессе или готовое соединение.
pub struct Client {
    /// Соединение.
    pub wire: Wire,
    /// Что ответил сервер.
    pub reply: Reply,
    /// Сессия возобновлена.
    pub resumed: bool,
    /// Билеты, полученные после рукопожатия TLS 1.3 или в нём.
    pub tickets: Vec<Ticket>,
    /// Сервер принял ранние данные.
    pub early_accepted: bool,
    identity: Option<Identity>,
    hello: Vec<u8>,
    offered: u16,
    transcript: Vec<u8>,
    shares: Vec<Share>,
    psk: Vec<u8>,
    psk_hash: Hash,
    previous: Option<Ticket>,
    suite: Option<Suite>,
    master: Vec<u8>,
    ems: bool,
    ticket_message: Vec<u8>,
    verify_client: Vec<u8>,
    verify_server: Vec<u8>,
    secrets: Option<(Vec<u8>, Vec<u8>)>,
}

/// Одна проба: соединение, ClientHello, чтение ответа, закрытие.
///
/// # Errors
///
/// Сервер не ответил пригодным ServerHello.
pub async fn probe(endpoint: &Endpoint, hello: &Hello, depth: Depth) -> Outcome {
    let mut client = Client::start(endpoint, hello, depth).await?;
    let result = client.read_reply(depth).await;
    let Client { wire, reply, .. } = client;
    wire.close().await;
    result.map(|()| reply)
}

/// Проба готовым ClientHello вместе с заголовком записи.
///
/// # Errors
///
/// Сервер не ответил пригодным ServerHello.
pub async fn probe_raw(endpoint: &Endpoint, raw: &[u8], depth: Depth) -> Outcome {
    let wire = endpoint.open().await?;
    let mut client = Client::on(wire, raw, Vec::new());
    client.wire.send_raw(raw).await?;
    let result = client.read_reply(depth).await;
    let Client { wire, reply, .. } = client;
    wire.close().await;
    result.map(|()| reply)
}

/// Полное рукопожатие, после которого можно передавать данные.
///
/// # Errors
///
/// Рукопожатие не завершилось.
pub async fn connect(
    endpoint: &Endpoint,
    hello: &Hello,
    identity: Option<&Identity>,
) -> Result<Client, Refused> {
    let blank = |fail| (fail, Reply::default());
    let mut client = Client::start(endpoint, hello, Depth::Full)
        .await
        .map_err(blank)?;
    client.identity = identity.cloned();
    match client.complete().await {
        Ok(()) => Ok(client),
        Err(fail) => Err(Box::new((fail, client.reply))),
    }
}

/// Полное рукопожатие с возобновлением прежней сессии.
///
/// # Errors
///
/// Рукопожатие не завершилось.
pub async fn resume(
    endpoint: &Endpoint,
    hello: &Hello,
    ticket: &Ticket,
    early: Option<&[u8]>,
) -> Result<Client, Fail> {
    let mut hello = hello.clone();
    let wire = endpoint.open().await?;
    let mut shares = Vec::new();
    if ticket.version < 0x0304 {
        if ticket.ticket.is_empty() {
            hello.session_id = Some(ticket.session_id.clone());
        } else {
            hello.session_id = Some(crypto::random(32));
            hello.extras.push((ext::TICKET, ticket.ticket.clone()));
        }
        let encoded = hello.encode();
        let raw = record(0x16, hello.record_version(), &encoded);
        let mut client = Client::on(wire, &raw, shares);
        client.previous = Some(ticket.clone());
        client.wire.send_raw(&raw).await?;
        client.complete().await?;
        return Ok(client);
    }
    let hash = Suite::new(ticket.cipher).map_or(Hash::Sha256, |suite| suite.hash);
    fill_shares(&mut hello, true, &mut shares);
    if early.is_some() {
        hello.extras.push((ext::EARLY_DATA, Vec::new()));
    }
    let identity = [vec16(&ticket.ticket), ticket.age_add.to_be_bytes().to_vec()].concat();
    let blank = vec8(&vec![0; hash.size()]);
    hello
        .extras
        .push((ext::PSK, [vec16(&identity), vec16(&blank)].concat()));
    let encoded = bind(hash, &ticket.secret, &[], hello.encode());
    let early_secret = hash.hmac(&vec![0; hash.size()], &ticket.secret);
    let raw = record(0x16, hello.record_version(), &encoded);
    let mut client = Client::on(wire, &raw, shares);
    client.previous = Some(ticket.clone());
    client.psk = ticket.secret.clone();
    client.psk_hash = hash;
    client.wire.send_raw(&raw).await?;
    if let (Some(data), Some(suite)) = (early, Suite::new(ticket.cipher)) {
        let secret = crypto::expand_label(
            hash,
            &early_secret,
            "c e traffic",
            &hash.digest(&encoded),
            hash.size(),
        );
        client.wire.send_raw(&record(0x14, 0x0303, &[1])).await?;
        client.wire.version = 0x0303;
        client.wire.write = Some(Protector::tls13(suite, &secret, true));
        client.wire.send(0x17, data).await?;
    }
    client.complete().await?;
    Ok(client)
}

/// Заполняет подпись PSK в конце ClientHello. `before` содержит сообщения,
/// которые предшествовали ему в рукопожатии.
fn bind(hash: Hash, psk: &[u8], before: &[u8], mut hello: Vec<u8>) -> Vec<u8> {
    let cut = hello.len().saturating_sub(hash.size() + 3);
    let early = hash.hmac(&vec![0; hash.size()], psk);
    let key = crypto::expand_label(hash, &early, "res binder", &hash.digest(&[]), hash.size());
    let finished = crypto::expand_label(hash, &key, "finished", &[], hash.size());
    let text = [before, hello.get(..cut).unwrap_or_default()].concat();
    let binder = hash.hmac(&finished, &hash.digest(&text));
    hello.truncate(cut + 3);
    hello.extend(&binder);
    hello
}

fn fill_shares(hello: &mut Hello, compute: bool, shares: &mut Vec<Share>) {
    for group in hello.share_groups() {
        if compute && crypto::computable(group) {
            if let Some(share) = Share::generate(group) {
                hello.shares.push((group, share.public.clone()));
                shares.push(share);
            }
        } else if let Some(key) = data::key_share(group) {
            hello.shares.push((group, key.to_vec()));
        }
    }
}

impl Client {
    async fn start(endpoint: &Endpoint, hello: &Hello, depth: Depth) -> Result<Self, Fail> {
        let mut hello = hello.clone();
        let mut shares = Vec::new();
        if hello.version >= 0x0304 && hello.shares.is_empty() {
            fill_shares(&mut hello, depth == Depth::Full, &mut shares);
        }
        if depth == Depth::Full {
            hello.any_cert_compression = false;
        }
        let wire = endpoint.open().await?;
        let raw = record(0x16, hello.record_version(), &hello.encode());
        let mut client = Self::on(wire, &raw, shares);
        client.wire.send_raw(&raw).await?;
        Ok(client)
    }

    fn on(wire: Wire, raw: &[u8], shares: Vec<Share>) -> Self {
        let hello = match raw.first() {
            Some(0x16) => raw.get(5..).map(<[u8]>::to_vec),
            _ => from_ssl2(raw),
        }
        .unwrap_or_default();
        let offered = pairs(hello.get(4..6).unwrap_or_default())
            .first()
            .copied()
            .unwrap_or(0x0303);
        Self {
            wire,
            reply: Reply::default(),
            resumed: false,
            tickets: Vec::new(),
            early_accepted: false,
            identity: None,
            offered,
            transcript: hello.clone(),
            hello,
            shares,
            psk: Vec::new(),
            psk_hash: Hash::Sha256,
            previous: None,
            suite: None,
            master: Vec::new(),
            ems: false,
            ticket_message: Vec::new(),
            verify_client: Vec::new(),
            verify_server: Vec::new(),
            secrets: None,
        }
    }

    /// Следующее сообщение рукопожатия; предупреждения и лишние CCS
    /// пропускаются.
    async fn message(&mut self) -> Result<Vec<u8>, Event> {
        loop {
            match self.wire.next().await {
                Event::Message(bytes) => return Ok(bytes),
                // Отказ от пересогласования приходит предупреждением.
                Event::Alert(1, code) if code != 0 && code != 100 => {
                    self.reply.warnings.push(code);
                }
                Event::ChangeCipher if self.reply.version >= 0x0304 || self.reply.retried => {}
                // При пересогласовании сервер может дослать свои данные:
                // почтовые серверы сразу присылают приветствие.
                Event::Data(_) if self.wire.read.is_some() && self.reply.version < 0x0304 => {}
                Event::Heartbeat(_) => {}
                other => return Err(other),
            }
        }
    }

    async fn read_reply(&mut self, depth: Depth) -> Result<(), Fail> {
        self.server_hello().await?;
        let done = match depth {
            Depth::Hello => true,
            Depth::Key => self.reply.version >= 0x0304 || !self.expects_key(),
            Depth::Full => false,
        };
        if done {
            return Ok(());
        }
        if self.reply.version >= 0x0304 {
            // Нечем расшифровать: ответ остаётся неполным, но ServerHello
            // уже разобран.
            if self.handshake_keys().is_none() {
                return Ok(());
            }
        }
        match self.server_flight(depth).await {
            Ok(()) => {
                self.reply.complete = true;
                Ok(())
            }
            // Сервер прислал часть ответа: testssl.sh использует и её.
            Err(_) if depth == Depth::Key => Ok(()),
            Err(fail) if self.reply.certs.is_empty() => Err(fail),
            Err(_) => Ok(()),
        }
    }

    fn expects_key(&self) -> bool {
        data::cipher(self.reply.cipher).is_none_or(|cipher| {
            matches!(cipher.kx.split('(').next(), Some("ECDH" | "DH")) && !cipher.au.contains("DH")
        })
    }

    async fn server_hello(&mut self) -> Result<(), Fail> {
        let first = self
            .message()
            .await
            .map_err(|event| self.wire.failure(&event))?;
        if self.parse_hello(&first).ok_or(Fail::Malformed)? {
            return self.offered_check();
        }
        // HelloRetryRequest: ключ для другой группы, cookie или оба сразу.
        self.reply.retried = true;
        let share = match self.reply.key_share().map(pairs) {
            Some(group) => {
                let group = group.first().copied().ok_or(Fail::Malformed)?;
                let made = (!self.shares.is_empty() || !self.psk.is_empty())
                    .then(|| Share::generate(group))
                    .flatten();
                let public = match &made {
                    Some(share) => share.public.clone(),
                    None => data::key_share(group).ok_or(Fail::Malformed)?.to_vec(),
                };
                self.shares = made.into_iter().collect();
                Some([group.to_be_bytes().to_vec(), vec16(&public)].concat())
            }
            None => None,
        };
        let cookie = self.reply.extension(ext::COOKIE).map(<[u8]>::to_vec);
        let raw = record(0x16, 0x0303, &self.hello);
        let second = retried(&raw, share.as_deref(), cookie.as_deref()).ok_or(Fail::Malformed)?;
        let hash = Suite::new(self.reply.cipher).map_or(Hash::Sha256, |suite| suite.hash);
        let digest = hash.digest(&self.hello);
        self.transcript = [message(254, &digest), first].concat();
        self.hello = second.get(5..).unwrap_or_default().to_vec();
        if !self.psk.is_empty() {
            let hello = std::mem::take(&mut self.hello);
            self.hello = bind(self.psk_hash, &self.psk, &self.transcript, hello);
        }
        self.transcript.extend(&self.hello);
        self.wire.write = None;
        self.wire.send_raw(&record(0x14, 0x0303, &[1])).await?;
        self.wire
            .send_raw(&record(0x16, 0x0303, &self.hello))
            .await?;
        let next = self
            .message()
            .await
            .map_err(|event| self.wire.failure(&event))?;
        if !self.parse_hello(&next).ok_or(Fail::Malformed)? {
            return Err(Fail::Malformed);
        }
        self.reply.retried = true;
        self.offered_check()
    }

    /// Сервер обязан выбрать предложенный набор и предложенную версию.
    fn offered_check(&self) -> Result<(), Fail> {
        let mut input = Reader::new(&self.hello);
        let parsed = (|| {
            input.take(38)?;
            input.vec8()?;
            let ciphers = pairs(input.vec16()?);
            input.vec8()?;
            let mut versions = None;
            if !input.is_empty() {
                let mut list = Reader::new(input.vec16()?);
                while !list.is_empty() {
                    let kind = list.u16()?;
                    let body = list.vec16()?;
                    if kind == ext::VERSIONS {
                        versions = Some(pairs(body.get(1..)?));
                    }
                }
            }
            Some((ciphers, versions))
        })();
        let (ciphers, versions) = parsed.ok_or(Fail::Malformed)?;
        if !ciphers.contains(&self.reply.cipher) {
            Err(Fail::Foreign)
        } else if versions.is_some_and(|list| !list.contains(&self.reply.raw_version)) {
            Err(Fail::Malformed)
        } else {
            Ok(())
        }
    }

    /// Разбирает ServerHello; `Some(false)` означает HelloRetryRequest.
    fn parse_hello(&mut self, bytes: &[u8]) -> Option<bool> {
        let mut input = Reader::new(bytes);
        let kind = input.u8()?;
        input.take(3)?;
        let reply = &mut self.reply;
        reply.extensions.clear();
        reply.raw_version = input.u16()?;
        if !matches!(reply.raw_version >> 8, 3 | 0x7f) || !matches!(kind, 2 | 6) {
            return None;
        }
        let draft = reply.raw_version >> 8 == 0x7f;
        if kind == 6 {
            // HelloRetryRequest черновиков до 21-го.
            if reply.raw_version >= 0x7f13 {
                reply.cipher = input.u16()?;
            }
        } else {
            reply.random = input.take(32)?.to_vec();
            if !draft {
                reply.session_id = input.vec8()?.to_vec();
            }
            reply.cipher = input.u16()?;
            if !draft {
                reply.compression = input.u8()?;
            }
        }
        if !input.is_empty() {
            let mut list = Reader::new(input.vec16()?);
            while !list.is_empty() {
                let kind = list.u16()?;
                let body = list.vec16()?.to_vec();
                reply.extensions.push((kind, body));
            }
        }
        if let Some(version) = reply.extension(ext::VERSIONS) {
            reply.raw_version = pairs(version).first().copied()?;
        }
        reply.version = if reply.raw_version >> 8 == 0x7f {
            0x0304
        } else {
            reply.raw_version
        };
        let retry = kind == 6 || reply.random == RETRY_RANDOM;
        if retry {
            return Some(false);
        }
        self.transcript.extend(bytes);
        if reply.version >= 0x0304 {
            if let Some(body) = reply.key_share() {
                let mut share = Reader::new(body);
                let group = share.u16()?;
                let public = share.vec16()?.to_vec();
                let (name, bits, family) = group_13(group);
                reply.key = Some(TempKey {
                    group,
                    bits,
                    name,
                    family,
                    public,
                    ..TempKey::default()
                });
            }
        } else {
            self.wire.version = reply.version;
        }
        self.suite = Suite::new(self.reply.cipher);
        self.ems = self.reply.extension(ext::EMS).is_some();
        Some(true)
    }

    fn hash(&self) -> Hash {
        match self.suite {
            Some(suite) if self.reply.version >= 0x0303 => suite.hash,
            _ => Hash::Md5Sha1,
        }
    }

    /// Ключи рукопожатия TLS 1.3.
    fn handshake_keys(&mut self) -> Option<()> {
        let suite = self.suite.filter(|suite| suite.kx == Kx::Tls13)?;
        let hash = suite.hash;
        let zero = vec![0; hash.size()];
        let accepted = self.reply.extension(ext::PSK).is_some();
        self.resumed = accepted;
        let psk = if accepted && self.psk_hash == hash {
            self.psk.clone()
        } else {
            zero.clone()
        };
        let shared = match self.reply.key.clone() {
            Some(key) => {
                let index = self
                    .shares
                    .iter()
                    .position(|share| share.group == key.group)?;
                self.shares.swap_remove(index).agree(&key.public, false)?
            }
            None => zero.clone(),
        };
        let empty = hash.digest(&[]);
        let early = hash.hmac(&zero, &psk);
        let salt = crypto::expand_label(hash, &early, "derived", &empty, hash.size());
        let secret = hash.hmac(&salt, &shared);
        let digest = hash.digest(&self.transcript);
        let client = crypto::expand_label(hash, &secret, "c hs traffic", &digest, hash.size());
        let server = crypto::expand_label(hash, &secret, "s hs traffic", &digest, hash.size());
        let salt = crypto::expand_label(hash, &secret, "derived", &empty, hash.size());
        self.master = hash.hmac(&salt, &zero);
        let aad = self.with_aad();
        self.wire.version = 0x0303;
        self.wire.read = Some(Protector::tls13(suite, &server, aad));
        self.secrets = Some((client, server));
        Some(())
    }

    /// До 25-го черновика заголовок записи не входил в проверку целостности.
    const fn with_aad(&self) -> bool {
        self.reply.raw_version >> 8 != 0x7f || self.reply.raw_version >= 0x7f19
    }

    async fn server_flight(&mut self, depth: Depth) -> Result<(), Fail> {
        let tls13 = self.reply.version >= 0x0304;
        loop {
            let bytes = match self.message().await {
                Ok(bytes) => bytes,
                // Сокращённое рукопожатие: сервер сразу меняет ключи.
                Err(Event::ChangeCipher) if !tls13 && self.previous.is_some() => {
                    self.resumed = true;
                    return Ok(());
                }
                Err(event) => return Err(self.wire.failure(&event)),
            };
            let kind = bytes.first().copied().unwrap_or(0);
            let body = bytes.get(4..).unwrap_or_default();
            if tls13 && kind == 20 {
                self.transcript.extend(&bytes);
                self.verify_server = body.to_vec();
                return Ok(());
            }
            self.server_message(kind, body).ok_or(Fail::Malformed)?;
            self.transcript.extend(&bytes);
            if !tls13 && (kind == 14 || (kind == 12 && depth == Depth::Key)) {
                return Ok(());
            }
        }
    }

    fn server_message(&mut self, kind: u8, body: &[u8]) -> Option<()> {
        let mut input = Reader::new(body);
        let tls13 = self.reply.version >= 0x0304;
        match kind {
            4 => self.ticket_message = body.to_vec(),
            8 => {
                let mut list = Reader::new(input.vec16()?);
                while !list.is_empty() {
                    let kind = list.u16()?;
                    let value = list.vec16()?.to_vec();
                    self.early_accepted |= kind == ext::EARLY_DATA;
                    self.reply.extensions.push((kind, value));
                }
            }
            11 => self.certificates(body)?,
            12 => self.server_key(body)?,
            13 => {
                let mut request = CertRequest::default();
                let mut list = if tls13 {
                    request.context = input.vec8()?.to_vec();
                    let mut names: &[u8] = &[];
                    let mut extensions = Reader::new(input.vec16()?);
                    while !extensions.is_empty() {
                        match (extensions.u16()?, extensions.vec16()?) {
                            (ext::SIGALGS, value) => request.sigalgs = pairs(value.get(2..)?),
                            (0x002f, value) => names = value.get(2..)?,
                            _ => {}
                        }
                    }
                    Reader::new(names)
                } else {
                    input.vec8()?;
                    if self.reply.version == 0x0303 {
                        request.sigalgs = pairs(input.vec16()?);
                    }
                    Reader::new(input.vec16()?)
                };
                while !list.is_empty() {
                    request.authorities.push(list.vec16()?.to_vec());
                }
                self.reply.cert_request = Some(request);
            }
            15 => {
                let code = input.u16()?.to_be_bytes();
                self.reply.signature = Some((code[0], code[1]));
            }
            22 => {
                if input.u8()? == 1 {
                    self.reply.staple = Some(input.vec24()?.to_vec());
                } else {
                    let mut list = Reader::new(input.vec24()?);
                    self.reply.staple = Some(list.vec24()?.to_vec()).filter(|r| !r.is_empty());
                }
            }
            25 => {
                let method = input.u16()?;
                self.reply.cert_compression = Some(method);
                self.reply.extensions.push((ext::COMPRESS_CERT, Vec::new()));
                let len = input.int(3)?;
                let packed = input.vec24()?;
                if method == 1 {
                    let plain =
                        miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(packed, len);
                    self.certificates(&plain.ok()?)?;
                }
            }
            _ => {}
        }
        Some(())
    }

    fn certificates(&mut self, body: &[u8]) -> Option<()> {
        let mut input = Reader::new(body);
        let tls13 = self.reply.version >= 0x0304;
        if tls13 {
            input.vec8()?;
        }
        let mut list = Reader::new(input.vec24()?);
        while !list.is_empty() {
            let cert = list.vec24()?.to_vec();
            if tls13 {
                let mut extensions = Reader::new(list.vec16()?);
                while !extensions.is_empty() {
                    let kind = extensions.u16()?;
                    let value = extensions.vec16()?.to_vec();
                    if kind == ext::STATUS && self.reply.certs.is_empty() {
                        let mut status = Reader::new(&value);
                        status.u8()?;
                        self.reply.staple = status.vec24().map(<[u8]>::to_vec);
                    }
                    self.reply.extensions.push((kind, value));
                }
            }
            self.reply.certs.push(cert);
        }
        Some(())
    }

    fn server_key(&mut self, body: &[u8]) -> Option<()> {
        let cipher = data::cipher(self.reply.cipher)?;
        let mut input = Reader::new(body);
        match cipher.kx.split('(').next()? {
            "ECDH" => {
                if input.u8()? != 3 {
                    return Some(());
                }
                let group = input.u16()?;
                let public = input.vec8()?.to_vec();
                let (name, bits, family) = group_12(group);
                self.reply.key = Some(TempKey {
                    group,
                    bits,
                    name,
                    family,
                    public,
                    ..TempKey::default()
                });
            }
            "DH" => {
                let prime = input.vec16()?.to_vec();
                let generator = input.vec16()?.to_vec();
                let public = input.vec16()?.to_vec();
                let trimmed: Vec<u8> = prime.iter().copied().skip_while(|b| *b == 0).collect();
                let lead = trimmed.first()?.leading_zeros();
                let bits = u16::try_from(trimmed.len() * 8).ok()? - u16::try_from(lead).ok()?;
                let named = (0x100..=0x104u16).find(|group| {
                    crypto::ffdhe_name(*group)
                        .and_then(crypto::ffdhe_prime)
                        .is_some_and(|known| known == trimmed)
                });
                self.reply.key = Some(TempKey {
                    group: named.unwrap_or(0),
                    bits,
                    name: named.and_then(crypto::ffdhe_name).unwrap_or(""),
                    family: "DH",
                    prime,
                    public,
                    generator,
                });
            }
            _ => return Some(()),
        }
        if self.reply.version == 0x0303 && cipher.au != "None" {
            let code = input.take(2)?;
            self.reply.signature = Some((*code.first()?, *code.get(1)?));
        }
        Some(())
    }

    /// Доводит рукопожатие до конца.
    async fn complete(&mut self) -> Result<(), Fail> {
        self.server_hello().await?;
        if self.reply.version >= 0x0304 {
            self.handshake_keys().ok_or(Fail::Malformed)?;
            self.server_flight(Depth::Full).await?;
            self.reply.complete = true;
            return self.finish_13().await;
        }
        let suite = self.suite.ok_or(Fail::Malformed)?;
        self.server_flight(Depth::Full).await?;
        self.reply.complete = true;
        if self.resumed {
            let previous = self.previous.clone().ok_or(Fail::Malformed)?;
            self.master = previous.secret;
            let (read, write) = self.legacy_keys(suite);
            self.wire.read = Some(read);
            self.server_finished().await?;
            self.wire.send(0x14, &[1]).await?;
            self.wire.write = Some(write);
            let done = self.finished("client finished", *b"CLNT");
            self.verify_client = done.clone();
            let bytes = message(20, &done);
            self.transcript.extend(&bytes);
            self.wire.send(0x16, &bytes).await?;
        } else {
            self.finish_12(suite).await?;
        }
        self.keep_session();
        Ok(())
    }

    /// Запоминает сессию TLS 1.0–1.2 для возобновления.
    fn keep_session(&mut self) {
        let mut input = Reader::new(&self.ticket_message);
        let lifetime = input
            .int(4)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let ticket = input.vec16().unwrap_or_default().to_vec();
        self.tickets.push(Ticket {
            version: self.reply.version,
            cipher: self.reply.cipher,
            ticket,
            session_id: self.reply.session_id.clone(),
            lifetime,
            early_data: 0,
            age_add: 0,
            secret: self.master.clone(),
            ems: self.ems,
        });
    }

    fn legacy_keys(&self, suite: Suite) -> (Protector, Protector) {
        let version = self.reply.version;
        let explicit = version >= 0x0302;
        let (mac, key, iv) = (suite.mac.size(), suite.key, suite.iv(explicit));
        let client_random = self.hello.get(6..38).unwrap_or_default();
        let seed = [self.reply.random.as_slice(), client_random].concat();
        let block = crypto::prf(
            version == 0x0300,
            self.hash(),
            &self.master,
            "key expansion",
            &seed,
            2 * (mac + key + iv),
        );
        let mut input = Reader::new(&block);
        let mut part = |len| input.take(len).unwrap_or_default().to_vec();
        let (client_mac, server_mac) = (part(mac), part(mac));
        let (client_key, server_key) = (part(key), part(key));
        let (client_iv, server_iv) = (part(iv), part(iv));
        (
            Protector::legacy(suite, version, server_mac, server_key, server_iv),
            Protector::legacy(suite, version, client_mac, client_key, client_iv),
        )
    }

    fn finished(&self, label: &str, sender: [u8; 4]) -> Vec<u8> {
        if self.reply.version == 0x0300 {
            let part = |hash: fn(&[u8]) -> Vec<u8>, pad: usize| {
                let inner = [
                    &self.transcript,
                    &sender[..],
                    &self.master,
                    &vec![0x36; pad],
                ]
                .concat();
                hash(&[&self.master, &vec![0x5c; pad][..], &hash(&inner)].concat())
            };
            return [part(crypto::md5, 48), part(crypto::sha1, 40)].concat();
        }
        let hash = self.hash();
        crypto::prf(
            false,
            hash,
            &self.master,
            label,
            &hash.digest(&self.transcript),
            12,
        )
    }

    async fn server_finished(&mut self) -> Result<(), Fail> {
        let want = self.finished("server finished", *b"SRVR");
        let bytes = self
            .message()
            .await
            .map_err(|event| self.wire.failure(&event))?;
        if bytes.get(4..) != Some(&want) {
            return Err(Fail::Malformed);
        }
        self.transcript.extend(&bytes);
        self.verify_server = want;
        Ok(())
    }

    async fn finish_12(&mut self, suite: Suite) -> Result<(), Fail> {
        let version = self.reply.version;
        let ssl3 = version == 0x0300;
        let identity = self
            .reply
            .cert_request
            .is_some()
            .then(|| self.identity.clone())
            .flatten();
        if self.reply.cert_request.is_some() {
            if ssl3 && identity.is_none() {
                self.wire.send(0x15, &[1, 41]).await?;
            } else {
                let chain = identity.as_ref().map_or(&[][..], |id| &id.chain);
                let list: Vec<u8> = chain.iter().flat_map(|der| vec24(der)).collect();
                self.send_handshake(11, &vec24(&list)).await?;
            }
        }
        let (secret, exchange) = self.exchange(suite, ssl3).ok_or(Fail::Malformed)?;
        self.send_handshake(16, &exchange).await?;
        let client_random = self.hello.get(6..38).unwrap_or_default().to_vec();
        self.master = if self.ems {
            let digest = self.hash().digest(&self.transcript);
            crypto::prf(
                ssl3,
                self.hash(),
                &secret,
                "extended master secret",
                &digest,
                48,
            )
        } else {
            let seed = [client_random, self.reply.random.clone()].concat();
            crypto::prf(ssl3, self.hash(), &secret, "master secret", &seed, 48)
        };
        if let (Some(id), Some(request)) = (&identity, &self.reply.cert_request)
            && version == 0x0303
        {
            let (code, signature) = id
                .key
                .sign(version, &request.sigalgs, &self.transcript)
                .ok_or(Fail::Malformed)?;
            let body = [code.to_be_bytes().to_vec(), vec16(&signature)].concat();
            self.send_handshake(15, &body).await?;
        }
        let (read, write) = self.legacy_keys(suite);
        self.wire.send(0x14, &[1]).await?;
        self.wire.write = Some(write);
        let done = self.finished("client finished", *b"CLNT");
        self.verify_client = done.clone();
        self.send_handshake(20, &done).await?;
        loop {
            match self.message().await {
                // NewSessionTicket приходит до смены ключей.
                Ok(bytes) if bytes.first() == Some(&4) => {
                    self.ticket_message = bytes.get(4..).unwrap_or_default().to_vec();
                    self.transcript.extend(&bytes);
                }
                Err(Event::ChangeCipher) => break,
                Ok(_) => return Err(Fail::Malformed),
                Err(event) => return Err(self.wire.failure(&event)),
            }
        }
        self.wire.read = Some(read);
        self.server_finished().await
    }

    fn exchange(&self, suite: Suite, ssl3: bool) -> Option<(Vec<u8>, Vec<u8>)> {
        if suite.kx == Kx::Rsa {
            let cert = self.reply.certs.first()?;
            let (modulus, exponent) = crate::x509::rsa_public(cert)?;
            let mut secret = self.offered.to_be_bytes().to_vec();
            secret.extend(crypto::random(46));
            let sealed = crypto::rsa_encrypt(&modulus, &exponent, &secret)?;
            let body = if ssl3 { sealed } else { vec16(&sealed) };
            return Some((secret, body));
        }
        let key = self.reply.key.as_ref()?;
        if suite.kx == Kx::Dhe {
            let share = Share::dh(0, &key.prime, &key.generator)?;
            let public = share.public.clone();
            return Some((share.agree(&key.public, true)?, vec16(&public)));
        }
        let share = Share::generate(key.group)?;
        let public = share.public.clone();
        Some((share.agree(&key.public, false)?, vec8(&public)))
    }

    async fn send_handshake(&mut self, kind: u8, body: &[u8]) -> Result<(), Fail> {
        let bytes = message(kind, body);
        self.transcript.extend(&bytes);
        self.wire.send(0x16, &bytes).await
    }

    async fn finish_13(&mut self) -> Result<(), Fail> {
        let suite = self.suite.ok_or(Fail::Malformed)?;
        let hash = suite.hash;
        let (client, _) = self.secrets.clone().ok_or(Fail::Malformed)?;
        let aad = self.with_aad();
        let digest = hash.digest(&self.transcript);
        let expand = |secret: &[u8], label: &str, context: &[u8]| {
            crypto::expand_label(hash, secret, label, context, hash.size())
        };
        let client_app = expand(&self.master, "c ap traffic", &digest);
        let server_app = expand(&self.master, "s ap traffic", &digest);
        self.wire.read = Some(Protector::tls13(suite, &server_app, aad));
        if self.early_accepted {
            self.send_handshake(5, &[]).await?;
        } else if self.wire.write.is_none() {
            self.wire.send_raw(&record(0x14, 0x0303, &[1])).await?;
        }
        self.wire.write = Some(Protector::tls13(suite, &client, aad));
        if let Some(request) = self.reply.cert_request.clone() {
            let identity = self.identity.clone();
            let chain = identity.as_ref().map_or(&[][..], |id| &id.chain);
            let list: Vec<u8> = chain
                .iter()
                .flat_map(|der| [vec24(der), vec![0, 0]].concat())
                .collect();
            let body = [vec8(&request.context), vec24(&list)].concat();
            self.send_handshake(11, &body).await?;
            if let Some(id) = identity {
                let text = [
                    &[0x20; 64][..],
                    b"TLS 1.3, client CertificateVerify\0",
                    &hash.digest(&self.transcript),
                ]
                .concat();
                let (code, signature) = id
                    .key
                    .sign(0x0304, &request.sigalgs, &text)
                    .ok_or(Fail::Malformed)?;
                let body = [code.to_be_bytes().to_vec(), vec16(&signature)].concat();
                self.send_handshake(15, &body).await?;
            }
        }
        let key = expand(&client, "finished", &[]);
        let verify = hash.hmac(&key, &hash.digest(&self.transcript));
        self.send_handshake(20, &verify).await?;
        self.wire.write = Some(Protector::tls13(suite, &client_app, aad));
        // Секрет возобновления считается от полного рукопожатия.
        self.verify_client = expand(&self.master, "res master", &hash.digest(&self.transcript));
        Ok(())
    }

    /// Принимает NewSessionTicket TLS 1.3.
    fn accept_ticket(&mut self, body: &[u8]) -> Option<()> {
        let suite = self.suite?;
        let mut input = Reader::new(body);
        let lifetime = u32::try_from(input.int(4)?).ok()?;
        let age_add = u32::try_from(input.int(4)?).ok()?;
        let nonce = input.vec8()?.to_vec();
        let ticket = input.vec16()?.to_vec();
        let mut early_data = 0;
        let mut list = Reader::new(input.vec16()?);
        while !list.is_empty() {
            if let (ext::EARLY_DATA, value) = (list.u16()?, list.vec16()?) {
                early_data = u32::try_from(Reader::new(value).int(4)?).ok()?;
            }
        }
        let secret = crypto::expand_label(
            suite.hash,
            &self.verify_client,
            "resumption",
            &nonce,
            suite.hash.size(),
        );
        self.tickets.push(Ticket {
            version: 0x0304,
            cipher: self.reply.cipher,
            ticket,
            session_id: Vec::new(),
            lifetime,
            early_data,
            age_add,
            secret,
            ems: true,
        });
        Some(())
    }

    /// Следующая порция данных приложения. Билеты и запросы пересогласования
    /// обрабатываются по пути.
    pub async fn recv(&mut self) -> Result<Vec<u8>, Event> {
        loop {
            match self.wire.next().await {
                Event::Data(bytes) if !bytes.is_empty() => return Ok(bytes),
                Event::Message(bytes) if self.reply.version >= 0x0304 => {
                    if bytes.first() == Some(&4) {
                        let _ = self.accept_ticket(bytes.get(4..).unwrap_or_default());
                    }
                }
                Event::Alert(1, code) if code != 0 => self.reply.warnings.push(code),
                Event::Data(_) | Event::Message(_) | Event::ChangeCipher | Event::Heartbeat(_) => {}
                other => return Err(other),
            }
        }
    }

    /// Отправляет данные приложения.
    ///
    /// # Errors
    ///
    /// Соединение закрыто.
    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), Fail> {
        self.wire.send(0x17, bytes).await
    }

    /// Пересогласование по инициативе клиента: новое рукопожатие внутри
    /// соединения. После ошибки соединение непригодно.
    ///
    /// # Errors
    ///
    /// Сервер отказал или закрыл соединение.
    pub async fn renegotiate(&mut self, hello: &Hello) -> Result<(), Fail> {
        let mut hello = hello.clone();
        hello.random = crypto::random(32);
        if self.reply.extension(ext::RENEGOTIATION).is_some() {
            hello
                .extras
                .push((ext::RENEGOTIATION, vec8(&self.verify_client)));
        }
        let encoded = hello.encode();
        self.hello.clone_from(&encoded);
        self.transcript.clone_from(&encoded);
        self.reply = Reply {
            version: self.reply.version,
            ..Reply::default()
        };
        self.previous = None;
        self.resumed = false;
        self.wire.send(0x16, &encoded).await?;
        self.complete().await
    }

    /// Прощается и закрывает соединение.
    pub async fn close(self) {
        self.wire.close().await;
    }
}

/// Поле с трёхбайтовой длиной.
fn vec24(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
    [&len[1..], body].concat()
}

/// Билет возобновления совместим с расширенным мастер-секретом.
impl Ticket {
    /// Требовать ли расширенный мастер-секрет при возобновлении.
    #[must_use]
    pub const fn needs_ems(&self) -> bool {
        self.ems
    }
}

/// Имя, биты и семейство группы в ServerKeyExchange.
#[must_use]
pub const fn group_12(group: u16) -> (&'static str, u16, &'static str) {
    match group {
        1 => ("K-163", 163, "ECDH"),
        2 => ("sect163r1", 162, "ECDH"),
        3 => ("B-163", 163, "ECDH"),
        4 => ("sect193r1", 193, "ECDH"),
        5 => ("sect193r2", 193, "ECDH"),
        6 => ("K-233", 232, "ECDH"),
        7 => ("B-233", 233, "ECDH"),
        8 => ("sect239k1", 238, "ECDH"),
        9 => ("K-283", 281, "ECDH"),
        10 => ("B-283", 282, "ECDH"),
        11 => ("K-409", 407, "ECDH"),
        12 => ("B-409", 409, "ECDH"),
        13 => ("K-571", 570, "ECDH"),
        14 => ("B-571", 570, "ECDH"),
        15 => ("secp160k1", 161, "ECDH"),
        16 => ("secp160r1", 161, "ECDH"),
        17 => ("secp160r2", 161, "ECDH"),
        18 => ("secp192k1", 192, "ECDH"),
        19 => ("P-192", 192, "ECDH"),
        20 => ("secp224k1", 225, "ECDH"),
        21 => ("P-224", 224, "ECDH"),
        22 => ("secp256k1", 256, "ECDH"),
        23 => ("P-256", 256, "ECDH"),
        24 => ("P-384", 384, "ECDH"),
        25 => ("P-521", 521, "ECDH"),
        26 => ("brainpoolP256r1", 256, "ECDH"),
        27 => ("brainpoolP384r1", 384, "ECDH"),
        28 => ("brainpoolP512r1", 512, "ECDH"),
        29 => ("X25519", 253, ""),
        30 => ("X448", 448, ""),
        _ => ("", 0, ""),
    }
}

/// Имя, биты и семейство группы в key_share TLS 1.3.
#[must_use]
pub const fn group_13(group: u16) -> (&'static str, u16, &'static str) {
    match group {
        21 | 23..=25 | 29 | 30 => group_12(group),
        31 => ("brainpoolP256r1tls13", 256, "ECDH"),
        32 => ("brainpoolP384r1tls13", 384, "ECDH"),
        33 => ("brainpoolP512r1tls13", 512, "ECDH"),
        0x100 => ("ffdhe2048", 2048, "DH"),
        0x101 => ("ffdhe3072", 3072, "DH"),
        0x102 => ("ffdhe4096", 4096, "DH"),
        0x103 => ("ffdhe6144", 6144, "DH"),
        0x104 => ("ffdhe8192", 8192, "DH"),
        0x200 => ("MLKEM512", 128, ""),
        0x201 => ("MLKEM768", 192, ""),
        0x202 => ("MLKEM1024", 256, ""),
        0x11eb => ("SecP256r1MLKEM768", 192, ""),
        0x11ec => ("X25519MLKEM768", 192, ""),
        0x11ed => ("SecP384r1MLKEM1024", 256, ""),
        0x6399 => ("X25519Kyber768Draft00", 128, ""),
        _ => ("", 0, ""),
    }
}

/// Алгоритмы подписи, которые предлагает обычный клиент.
#[must_use]
pub fn default_sigalgs() -> Vec<u8> {
    u16s(&[
        0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
    ])
}
