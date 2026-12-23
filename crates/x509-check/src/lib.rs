//! Локальный разбор сертификатов X.509. Не открывает соединений, не загружает
//! ссылки из расширений и не делает выводов о доверии к цепочке.

#![forbid(unsafe_code)]

mod facts;
mod revocation;
pub use facts::CertFacts;
pub use revocation::{LeafHints, count_scts, leaf_hints};

use data_encoding::BASE64;

/// Лимиты сертификата и цепочки соответствуют D-15.
pub const MAX_DER: usize = 32 * 1024;
/// Максимальное число блоков в одном PEM.
pub const MAX_CERTIFICATES: usize = 32;
/// Включает заголовки, base64 и пробельные символы.
pub const MAX_INPUT: usize = 2 * 1024 * 1024;

/// Принимает ли WebPKI строку в качестве проверяемого DNS-имени или IP.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    rustls_pki_types::ServerName::try_from(name).is_ok()
}

/// Один DER или PEM с листовым сертификатом в первом блоке.
/// Ничего не пропускаем: примесь ключа, мусор и неполный последний блок
/// делают некорректным весь ввод, даже если первый сертификат разобран.
pub fn parse(input: &[u8]) -> Result<Vec<CertFacts>, &'static str> {
    if input.len() > MAX_INPUT {
        return Err("certificate input exceeds 2 MiB");
    }
    if input.first() == Some(&0x30) {
        return CertFacts::from_der(input).map(|cert| vec![cert]);
    }
    let text = std::str::from_utf8(input).map_err(|_| "expected PEM or DER certificate")?;
    let mut certs = Vec::new();
    let mut body = String::new();
    let mut inside = false;
    for line in text
        .lines()
        .map(str::trim_ascii)
        .filter(|line| !line.is_empty())
    {
        match (inside, line) {
            (false, "-----BEGIN CERTIFICATE-----") => {
                if certs.len() >= MAX_CERTIFICATES {
                    return Err("more than 32 certificates in one file");
                }
                inside = true;
            }
            (true, "-----END CERTIFICATE-----") => {
                let der = BASE64
                    .decode(body.as_bytes())
                    .map_err(|_| "invalid PEM base64")?;
                certs.push(CertFacts::from_der(&der)?);
                body.clear();
                inside = false;
            }
            (true, data) if !data.starts_with("-----") => {
                if body.len() + data.len() > BASE64.encode_len(MAX_DER) {
                    return Err("certificate exceeds 32 KiB");
                }
                body.push_str(data);
            }
            _ => return Err("expected only CERTIFICATE blocks, without keys or extra text"),
        }
    }
    if inside || certs.is_empty() {
        return Err("empty input or incomplete certificate");
    }
    Ok(certs)
}

/// Разбирает цепочку DER-блоков, полученную с живого узла: лист первым,
/// в том порядке, в котором её прислал сервер. Лимиты те же, что и для
/// PEM, чтобы живой и файловый пути не расходились в строгости.
pub fn parse_der_chain(blocks: &[Vec<u8>]) -> Result<Vec<CertFacts>, &'static str> {
    if blocks.is_empty() {
        return Err("empty certificate chain");
    }
    if blocks.len() > MAX_CERTIFICATES {
        return Err("more than 32 certificates in one chain");
    }
    blocks.iter().map(|der| CertFacts::from_der(der)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAF: &[u8] = include_bytes!("../../../tests/certs/leaf.pem");
    const EXPIRED: &[u8] = include_bytes!("../../../tests/certs/expired.pem");
    const RSA: &[u8] = include_bytes!("../../../tests/certs/rsa.pem");

    #[test]
    fn independently_checked_with_openssl() {
        let cert = &parse(LEAF).unwrap()[0];
        assert_eq!(cert.serial, "80123456789ABCDE");
        assert_eq!(cert.sha1, "57E2A7BB3B54D00FA0E7A1CD75894C03A60E4EF1");
        assert_eq!(
            cert.sha256,
            "7B470C7EE3E61329D3C15F64B5DEE0D3BEEBA729ECDE2ECF51A33B37ABEB59F3"
        );
        assert_eq!(cert.common_name.as_deref(), Some("api.example.test"));
        assert_eq!(cert.key_bits, Some(256));
        assert_eq!(cert.not_before, 1767225600);
        assert_eq!(cert.not_after, 1893456000);
        assert_eq!(
            cert.names,
            [
                "api.example.test",
                "*.svc.example.test",
                "192.0.2.27",
                "2001:db8::27"
            ]
        );
        assert_eq!(cert.key_usage.as_deref(), Some("Digital Signature"));
        assert!(
            cert.extended_key_usage
                .contains(&"TLS Web Server Authentication".to_string())
        );
        assert_eq!(parse(cert.pem().as_bytes()).unwrap()[0].sha256, cert.sha256);
    }

    #[test]
    fn identities_are_checked_as_dns_names_or_ip_addresses_not_cn_substrings() {
        let cert = &parse(LEAF).unwrap()[0];
        for name in [
            "API.example.test",
            "x.svc.example.test",
            "192.0.2.27",
            "2001:db8::27",
        ] {
            assert_eq!(cert.matches_name(name), Ok(true), "{name}");
        }
        for name in ["other.example.test", "a.b.svc.example.test", "192.0.2.28"] {
            assert_eq!(cert.matches_name(name), Ok(false), "{name}");
        }
        assert!(cert.matches_name("invalid/").is_err());
    }

    #[test]
    fn different_key_types_and_der_roundtrip() {
        let certs = parse(&[LEAF, EXPIRED, RSA].concat()).unwrap();
        assert_eq!(certs[1].key_algorithm, "Ed25519");
        assert!(certs[1].common_name.is_none());
        assert_eq!(certs[2].key_bits, Some(2048));
        assert_eq!(certs[2].key_algorithm, "RSA");
        let der = BASE64
            .decode(
                std::str::from_utf8(LEAF)
                    .unwrap()
                    .lines()
                    .filter(|s| !s.starts_with('-'))
                    .collect::<String>()
                    .as_bytes(),
            )
            .unwrap();
        assert_eq!(parse(&der).unwrap()[0].sha256, certs[0].sha256);
        for end in 0..der.len() {
            assert!(parse(&der[..end]).is_err());
        }
        assert!(parse(&[&der[..], b"trailing"].concat()).is_err());
    }

    #[test]
    fn der_chains_keep_the_presented_order_and_limits() {
        let der = |pem: &[u8]| -> Vec<u8> {
            BASE64
                .decode(
                    std::str::from_utf8(pem)
                        .unwrap()
                        .lines()
                        .filter(|s| !s.starts_with('-'))
                        .collect::<String>()
                        .as_bytes(),
                )
                .unwrap()
        };
        let leaf = der(LEAF);
        let expired = der(EXPIRED);
        let chain = parse_der_chain(&[leaf.clone(), expired.clone()]).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].sha256, parse(LEAF).unwrap()[0].sha256);
        assert_eq!(chain[1].key_algorithm, "Ed25519");
        assert!(parse_der_chain(&[]).is_err());
        let many = vec![leaf.clone(); MAX_CERTIFICATES];
        assert_eq!(parse_der_chain(&many).unwrap().len(), MAX_CERTIFICATES);
        assert!(parse_der_chain(&vec![leaf; MAX_CERTIFICATES + 1]).is_err());
        assert!(parse_der_chain(&[vec![0x30; MAX_DER + 1]]).is_err());
    }

    #[test]
    fn refuses_mixed_inputs_and_enforces_limits() {
        for bad in [
            b"".as_slice(),
            b"-----BEGIN CERTIFICATE-----\nYQ==\n",
            b"-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n",
            b"-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n",
        ] {
            assert!(parse(bad).is_err());
            if !bad.is_empty() {
                assert!(parse(&[LEAF, bad].concat()).is_err());
            }
        }
        assert_eq!(
            parse(&LEAF.repeat(MAX_CERTIFICATES)).unwrap().len(),
            MAX_CERTIFICATES
        );
        assert!(parse(&LEAF.repeat(MAX_CERTIFICATES + 1)).is_err());
        assert!(parse(&vec![0x30; MAX_DER + 1]).is_err());
        assert!(parse(&vec![b' '; MAX_INPUT + 1]).is_err());
    }
}
