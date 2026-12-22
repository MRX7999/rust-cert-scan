//! Поля одного сертификата. Отпечатки считаются от исходного DER, не от текста PEM.

use std::net::{Ipv4Addr, Ipv6Addr};

use data_encoding::{BASE64, HEXUPPER};
use rustls_pki_types::{CertificateDer, ServerName};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::extensions::{ExtendedKeyUsage, GeneralName};
use x509_parser::objects::{oid_registry, oid2sn};
use x509_parser::parse_x509_certificate;
use x509_parser::public_key::PublicKey;

/// Извлечённые данные не доказывают подлинность подписи и не заменяют
/// валидацию пути до доверенного корня.
pub struct CertFacts {
    /// Distinguished Name субъекта.
    pub subject: String,
    /// Distinguished Name издателя.
    pub issuer: String,
    /// Организация издателя, если указана.
    pub issuer_org: Option<String>,
    /// Первый CN издателя для текстового представления цепочки.
    pub issuer_common_name: Option<String>,
    /// Первый CN в subject, не источник проверки имени.
    pub common_name: Option<String>,
    /// Имена из SAN в порядке сертификата.
    pub names: Vec<String>,
    /// Шестнадцатеричный номер без служебного байта знака.
    pub serial: String,
    /// Отпечаток для сопоставления со старыми отчётами, не проверка подписи.
    pub sha1: String,
    /// SHA-256 от DER.
    pub sha256: String,
    /// Начало действия, Unix UTC.
    pub not_before: i64,
    /// Конец действия, Unix UTC.
    pub not_after: i64,
    /// Алгоритм открытого ключа или его OID.
    pub key_algorithm: String,
    /// Длина модуля или размер поля, если известны.
    pub key_bits: Option<usize>,
    /// Идентификатор алгоритма подписи.
    pub signature_algorithm: String,
    /// Разрешённые назначения ключа.
    pub key_usage: Option<String>,
    /// Расширенные назначения ключа.
    pub extended_key_usage: Vec<String>,
    der: Vec<u8>,
}

impl CertFacts {
    pub(super) fn from_der(der: &[u8]) -> Result<Self, &'static str> {
        if der.is_empty() || der.len() > super::MAX_DER {
            return Err("expected 1 to 32768 bytes per DER certificate");
        }
        let (remaining, cert) =
            parse_x509_certificate(der).map_err(|_| "invalid X.509 certificate")?;
        if !remaining.is_empty() {
            return Err("trailing data after DER certificate");
        }
        cert.extensions_map()
            .map_err(|_| "duplicate X.509 extension")?;
        if cert
            .iter_extensions()
            .any(|ext| ext.parsed_extension().error().is_some())
        {
            return Err("malformed X.509 extension");
        }
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if not_before > not_after {
            return Err("invalid certificate validity interval");
        }
        let mut names = Vec::new();
        if let Some(san) = cert.subject_alternative_name().map_err(|_| "invalid SAN")? {
            for name in &san.value.general_names {
                names.push(match name {
                    GeneralName::DNSName(s) => (*s).to_owned(),
                    GeneralName::IPAddress(bytes) => ip_string(bytes)?,
                    GeneralName::Invalid(..) => return Err("invalid SAN entry"),
                    _ => name.to_string(),
                });
            }
        }
        let key = cert.public_key();
        let key_oid = key.algorithm.algorithm.to_id_string();
        let (key_algorithm, key_bits) = match key.parsed().map_err(|_| "invalid public key")? {
            PublicKey::RSA(key) => {
                let modulus = key.modulus.strip_prefix(&[0]).unwrap_or(key.modulus);
                let first = modulus.first().ok_or("empty RSA modulus")?;
                (
                    "RSA".to_owned(),
                    Some(modulus.len() * 8 - first.leading_zeros() as usize),
                )
            }
            PublicKey::EC(point) => {
                let curve = key
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.as_oid().ok())
                    .map(|oid| oid.to_id_string());
                let bits = match curve.as_deref() {
                    Some("1.3.132.0.35") => 521,
                    _ => point.key_size(),
                };
                ("EC".to_owned(), (bits > 0).then_some(bits))
            }
            _ if key_oid == "1.3.101.112" => ("Ed25519".to_owned(), Some(256)),
            _ if key_oid == "1.3.101.113" => ("Ed448".to_owned(), Some(448)),
            _ => (key_oid, None),
        };
        let sig_oid = &cert.signature_algorithm.algorithm;
        let signature_algorithm = oid2sn(sig_oid, oid_registry())
            .map(str::to_owned)
            .unwrap_or_else(|_| sig_oid.to_id_string());
        let serial = match cert.raw_serial() {
            [0, rest @ ..] if !rest.is_empty() => rest,
            [] => return Err("missing certificate serial number"),
            value => value,
        };
        Ok(Self {
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            issuer_org: cert
                .issuer()
                .iter_organization()
                .find_map(|v| v.as_str().ok())
                .map(str::to_owned),
            issuer_common_name: cert
                .issuer()
                .iter_common_name()
                .find_map(|v| v.as_str().ok())
                .map(str::to_owned),
            common_name: cert
                .subject()
                .iter_common_name()
                .find_map(|v| v.as_str().ok())
                .map(str::to_owned),
            names,
            serial: HEXUPPER.encode(serial),
            sha1: HEXUPPER.encode(&Sha1::digest(der)),
            sha256: HEXUPPER.encode(&Sha256::digest(der)),
            not_before,
            not_after,
            key_algorithm,
            key_bits,
            signature_algorithm,
            key_usage: cert
                .key_usage()
                .map_err(|_| "invalid key usage")?
                .map(|ku| ku.value.to_string()),
            extended_key_usage: cert
                .extended_key_usage()
                .map_err(|_| "invalid extended key usage")?
                .map(|eku| usages(eku.value))
                .unwrap_or_default(),
            der: der.to_owned(),
        })
    }

    /// Сопоставление DNS/IP с SAN через WebPKI, без сети, доверия к ЦС и проверки срока.
    pub fn matches_name(&self, name: &str) -> Result<bool, &'static str> {
        let name = ServerName::try_from(name).map_err(|_| "expected a DNS name or IP address")?;
        let der = CertificateDer::from(self.der.as_slice());
        let end =
            webpki::EndEntityCert::try_from(&der).map_err(|_| "invalid end-entity certificate")?;
        match end.verify_is_valid_for_subject_name(&name) {
            Ok(()) => Ok(true),
            Err(webpki::Error::CertNotValidForName(_)) => Ok(false),
            Err(_) => Err("cannot check certificate name"),
        }
    }

    /// Представление testssl.sh: одна строка base64 между заголовком и концом PEM.
    #[must_use]
    pub fn pem(&self) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            BASE64.encode(&self.der)
        )
    }
}

fn ip_string(bytes: &[u8]) -> Result<String, &'static str> {
    if let Ok(bytes) = <[u8; 4]>::try_from(bytes) {
        Ok(Ipv4Addr::from(bytes).to_string())
    } else if let Ok(bytes) = <[u8; 16]>::try_from(bytes) {
        Ok(Ipv6Addr::from(bytes).to_string())
    } else {
        Err("invalid IP address in SAN")
    }
}

fn usages(eku: &ExtendedKeyUsage<'_>) -> Vec<String> {
    let names = [
        (eku.any, "Any Extended Key Usage"),
        (eku.server_auth, "TLS Web Server Authentication"),
        (eku.client_auth, "TLS Web Client Authentication"),
        (eku.code_signing, "Code Signing"),
        (eku.email_protection, "E-mail Protection"),
        (eku.time_stamping, "Time Stamping"),
        (eku.ocsp_signing, "OCSP Signing"),
    ];
    names
        .into_iter()
        .filter(|(set, _)| *set)
        .map(|(_, name)| name.to_owned())
        .chain(eku.other.iter().map(|oid| oid.to_id_string()))
        .collect()
}
