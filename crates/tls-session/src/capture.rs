//! Получение цепочки сертификатов с живого TLS-узла.
//!
//! Назначение: провести TLS-рукопожатие поверх уже открытого транспорта и
//! вернуть цепочку сертификатов ровно в том виде, в котором её прислал
//! сервер (лист первым). Подпись, доверие и отзыв не проверяются: цепочка
//! фиксируется как наблюдение, а не как вердикт, — так же, как и весь
//! остальной разбор сертификатов в certscan.
//!
//! Реализация — библиотека `rustls` (провайдер `ring`). Собственный
//! минимальный handshake из ARCHITECTURE.md, раздел 3.5 (вариант C),
//! остаётся задачей P1-21 для сканерских проверок: здесь rustls работает
//! как обычный TLS-клиент «на чтение» — TLS 1.2 и 1.3, без ALPN и без
//! клиентского сертификата. Транспорт открывает вызывающий код; этот крейт
//! соединений не создаёт и от крейта `net` не зависит.
//!
//! Замечания о безопасности:
//!
//! * Верификатор принимает любой сертификат, чтобы увидеть цепочку даже у
//!   узла с истёкшим или самоподписанным сертификатом. Активный
//!   перехватчик (MITM) может подменить наблюдаемую цепочку; отчёт
//!   показывает то, что прислал узел, и явно не утверждает доверие.
//! * Провайдер `ring` выбран осознанно: он уже есть в дереве зависимостей
//!   (через `rustls-webpki`) и не требует сборки C. Его единственный
//!   публичный конструктор помечен `#[deprecated]` — из-за отсутствия
//!   постквантовых алгоритмов, которые этому использованию не нужны.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Размер буфера одного чтения из транспорта.
const READ_CHUNK: usize = 16 * 1024;

/// Ошибка получения цепочки сертификатов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// Строка не является ни DNS-именем, ни IP-литералом.
    InvalidServerName,
    /// Ошибка транспорта во время рукопожатия.
    Io(String),
    /// Соединение закрыто до завершения рукопожатия.
    Closed,
    /// Рукопожатие TLS не удалось: узел не говорит TLS или прислал
    /// неприемлемые параметры.
    Tls(String),
    /// Рукопожатие не уложилось в отведённое время.
    Timeout,
    /// Ответ не разобран как HTTP/1.x.
    Http(String),
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidServerName => f.write_str("цель — не имя и не адрес"),
            Self::Io(message) => write!(f, "транспорт: {message}"),
            Self::Closed => f.write_str("соединение закрыто до конца рукопожатия"),
            Self::Tls(message) => write!(f, "TLS: {message}"),
            Self::Timeout => f.write_str("рукопожатие не уложилось в таймаут"),
            Self::Http(message) => write!(f, "HTTP: {message}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// Провайдер `ring` для конфигурации rustls.
///
/// `default_provider()` помечен устаревшим из-за отсутствия постквантовых
/// алгоритмов у ring; для захвата цепочки это не имеет значения, а другой
/// публичной точки входа у ring-провайдера нет (см. документацию модуля).
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Верификатор, принимающий любой сертификат.
///
/// Отключает проверку подписи и пути доверия, но сохраняет сам обмен
/// рукопожатия: так цепочка доходит даже от узла с невалидным или
/// самоподписанным сертификатом. Результат помечается как наблюдение
/// (`chain_verified: null` в отчёте), а не как доверие.
#[derive(Debug)]
struct ReportOnlyVerifier {
    /// Наборы подписей, заявленные провайдером: rustls вызывает метод при
    /// согласовании подписей рукопожатия даже с «пустым» верификатором.
    supported_schemes: Vec<SignatureScheme>,
    /// Скреплённый OCSP, если сервер его прислал. Пустой вектор — не присылал.
    ocsp: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl ServerCertVerifier for ReportOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !ocsp_response.is_empty()
            && let Ok(mut slot) = self.ocsp.lock()
        {
            slot.clear();
            slot.extend_from_slice(ocsp_response);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_schemes.clone()
    }
}

/// Слот, куда верификатор кладёт скреплённый OCSP.
type OcspSlot = Arc<std::sync::Mutex<Vec<u8>>>;

/// Клиент rustls, который принимает любой сертификат и не объявляет ALPN.
pub(crate) fn client_connection(host: &str) -> Result<(ClientConnection, OcspSlot), CaptureError> {
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| CaptureError::InvalidServerName)?;
    let provider = Arc::new(ring_provider());
    let ocsp = Arc::new(std::sync::Mutex::new(Vec::new()));
    let verifier = ReportOnlyVerifier {
        supported_schemes: provider
            .signature_verification_algorithms
            .supported_schemes(),
        ocsp: Arc::clone(&ocsp),
    };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| CaptureError::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| CaptureError::Tls(error.to_string()))?;
    Ok((connection, ocsp))
}

/// Цепочка и скреплённый OCSP, если сервер его прислал.
pub struct Presented {
    /// DER, лист первым.
    pub chain: Vec<Vec<u8>>,
    /// Сырой OCSP response. Пусто, если скрепления не было.
    pub ocsp: Vec<u8>,
}

/// Выгружает готовый к отправке TLS в транспорт.
pub(crate) async fn flush_tls<S>(
    stream: &mut S,
    conn: &mut ClientConnection,
) -> Result<(), CaptureError>
where
    S: AsyncWrite + Unpin,
{
    while conn.wants_write() {
        let mut flight = Vec::new();
        conn.write_tls(&mut flight)
            .map_err(|error| CaptureError::Io(error.to_string()))?;
        if flight.is_empty() {
            break;
        }
        stream
            .write_all(&flight)
            .await
            .map_err(|error| CaptureError::Io(error.to_string()))?;
    }
    Ok(())
}

/// Доводит рукопожатие до конца. Данные приложения не читает.
pub(crate) async fn drive_handshake<S>(
    stream: &mut S,
    conn: &mut ClientConnection,
) -> Result<(), CaptureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = vec![0_u8; READ_CHUNK];
    loop {
        flush_tls(stream, conn).await?;
        if !conn.is_handshaking() {
            return Ok(());
        }
        let read = stream
            .read(&mut wire)
            .await
            .map_err(|error| CaptureError::Io(error.to_string()))?;
        if read == 0 {
            return Err(CaptureError::Closed);
        }
        let mut chunk: &[u8] = wire
            .get(..read)
            .ok_or_else(|| CaptureError::Io("read beyond buffer".to_owned()))?;
        conn.read_tls(&mut chunk)
            .map_err(|error| CaptureError::Io(error.to_string()))?;
        conn.process_new_packets()
            .map_err(|error| CaptureError::Tls(error.to_string()))?;
    }
}

/// Проводит рукопожатие TLS над готовым транспортом и возвращает
/// присланную сервером цепочку сертификатов (DER, лист первым).
///
/// `host` — имя или IP-литерал цели: имя уходит в SNI, литерал — нет
/// (RFC 6066, раздел 3). `timeout` ограничивает весь обмен после открытия
/// транспорта; время установления TCP-соединения оплачивает вызывающий.
///
/// # Errors
///
/// [`CaptureError`]: некорректное имя цели, отказ транспорта, разрыв до
/// конца рукопожатия, ошибка TLS или истёкший таймаут.
pub async fn presented_chain<S>(
    stream: &mut S,
    host: &str,
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, CaptureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    presented_material(stream, host, timeout)
        .await
        .map(|presented| presented.chain)
}

/// То же, что [`presented_chain`], плюс скреплённый OCSP.
pub async fn presented_material<S>(
    stream: &mut S,
    host: &str,
    timeout: Duration,
) -> Result<Presented, CaptureError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut conn, ocsp) = client_connection(host)?;
    let handshake = async {
        drive_handshake(stream, &mut conn).await?;
        let Some(chain) = conn.peer_certificates() else {
            return Err(CaptureError::Tls(
                "the server presented no certificate".to_owned(),
            ));
        };
        let staple = ocsp.lock().map(|slot| slot.clone()).unwrap_or_default();
        Ok(Presented {
            chain: chain.iter().map(|cert| cert.to_vec()).collect(),
            ocsp: staple,
        })
    };
    tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| CaptureError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::ServerConnection;
    use tokio::io::{DuplexStream, duplex};

    /// Буфер duplex-пары: с запасом больше любого обмена рукопожатия.
    const CAPACITY: usize = 256 * 1024;

    /// Самоподписанный сертификат с SAN `capture.test` для локального
    /// TLS-сервера rustls — без сети и без файлов.
    fn endpoint() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().expect("key");
        let params =
            rcgen::CertificateParams::new(vec!["capture.test".to_owned()]).expect("params");
        let cert = params.self_signed(&key).expect("self-signed");
        (
            cert.der().clone(),
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// Конфиг сервера на том же провайдере, что и клиент.
    fn server_config(
        cert: &CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<ServerConfig> {
        let config = ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .expect("server config");
        Arc::new(config)
    }

    /// Серверная сторона рукопожатия: тот же цикл записи и чтения.
    async fn serve(mut server: ServerConnection, mut stream: DuplexStream) {
        let mut wire = vec![0_u8; READ_CHUNK];
        loop {
            while server.wants_write() {
                let mut flight = Vec::new();
                server.write_tls(&mut flight).expect("server write");
                if flight.is_empty() {
                    break;
                }
                stream
                    .write_all(&flight)
                    .await
                    .expect("server stream write");
            }
            if !server.is_handshaking() {
                return;
            }
            let read = stream.read(&mut wire).await.expect("server stream read");
            if read == 0 {
                return;
            }
            let mut chunk: &[u8] = wire.get(..read).expect("server chunk");
            server.read_tls(&mut chunk).expect("server read");
            server.process_new_packets().expect("server packets");
        }
    }

    fn spawn_server(cert: &CertificateDer<'static>, key: PrivateKeyDer<'static>) -> DuplexStream {
        let server = ServerConnection::new(server_config(cert, key)).expect("server connection");
        let (client_end, server_end) = duplex(CAPACITY);
        tokio::spawn(serve(server, server_end));
        client_end
    }

    #[tokio::test]
    async fn captures_the_presented_chain_for_a_dns_name() {
        let (cert, key) = endpoint();
        let mut client = spawn_server(&cert, key);
        let chain = presented_chain(&mut client, "capture.test", Duration::from_secs(10))
            .await
            .expect("chain");
        assert_eq!(chain, vec![cert.to_vec()]);
    }

    #[tokio::test]
    async fn ip_literal_targets_do_not_send_sni_but_capture_the_chain() {
        let (cert, key) = endpoint();
        let mut client = spawn_server(&cert, key);
        let chain = presented_chain(&mut client, "127.0.0.1", Duration::from_secs(10))
            .await
            .expect("chain");
        assert_eq!(chain, vec![cert.to_vec()]);
    }

    #[tokio::test]
    async fn invalid_names_are_rejected_before_any_io() {
        let (held, mut client) = duplex(CAPACITY);
        let _kept_open = held;
        for bad in ["", "not a name", "bad/name", "подсказка.испытание"] {
            assert_eq!(
                presented_chain(&mut client, bad, Duration::from_secs(1))
                    .await
                    .unwrap_err(),
                CaptureError::InvalidServerName,
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_silent_peer_times_out() {
        let (held, mut client) = duplex(CAPACITY);
        let _kept_open = held;
        let error = presented_chain(&mut client, "capture.test", Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(error, CaptureError::Timeout);
    }

    #[tokio::test]
    async fn a_closed_or_broken_peer_is_reported() {
        let (held, mut client) = duplex(CAPACITY);
        drop(held);
        let error = presented_chain(&mut client, "capture.test", Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(error, CaptureError::Closed | CaptureError::Io(_)));
    }
}
