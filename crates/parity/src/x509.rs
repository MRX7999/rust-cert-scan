//! Разбор сертификатов.

use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// Модуль и показатель ключа RSA из сертификата.
#[must_use]
pub fn rsa_public(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    match cert.public_key().parsed().ok()? {
        PublicKey::RSA(key) => Some((key.modulus.to_vec(), key.exponent.to_vec())),
        _ => None,
    }
}
