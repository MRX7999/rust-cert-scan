//! Наблюдения из расширений листа: OCSP URI, CRL DP, must-staple, SCT.
//!
//! Функции не ходят в сеть и не проверяют отзыв. Скреплённый OCSP приходит
//! отдельно, из рукопожатия.

/// То, что видно в самом сертификате.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LeafHints {
    /// URI из AIA с методом OCSP.
    pub ocsp_uris: Vec<String>,
    /// URI из CRL Distribution Points.
    pub crl_uris: Vec<String>,
    /// Расширение TLS Feature содержит status_request (5).
    pub must_staple: bool,
    /// В сертификате есть расширение SCT.
    pub has_sct: bool,
    /// Число SCT, если список разобрался.
    pub sct_count: Option<usize>,
}

/// Читает расширения листа. Ошибка — только если DER не сертификат.
pub fn leaf_hints(der: &[u8]) -> Result<LeafHints, &'static str> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| "invalid X.509 certificate")?;
    let mut hints = LeafHints::default();
    for ext in cert.extensions() {
        match ext.oid.to_id_string().as_str() {
            "1.3.6.1.5.5.7.1.1" => hints.ocsp_uris.extend(ascii_uris(ext.value)),
            "2.5.29.31" => hints.crl_uris.extend(ascii_uris(ext.value)),
            "1.3.6.1.5.5.7.1.24" => {
                hints.must_staple = ext
                    .value
                    .windows(3)
                    .any(|window| window == [0x02, 0x01, 0x05]);
            }
            "1.3.6.1.4.1.11129.2.4.2" => {
                hints.has_sct = true;
                hints.sct_count = count_scts(ext.value);
            }
            _ => {}
        }
    }
    Ok(hints)
}

/// Ищет `http://` и `https://` в значении расширения.
pub fn ascii_uris(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("http://").or_else(|| rest.find("https://")) {
        let tail = rest.get(start..).unwrap_or("");
        let end = tail
            .find(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '\0' | '"' | ',' | ')' | ' '))
            .unwrap_or(tail.len());
        let uri = tail
            .get(..end)
            .unwrap_or("")
            .trim_end_matches('.')
            .to_owned();
        if uri.len() > 8 {
            found.push(uri);
        }
        rest = tail.get(end..).unwrap_or("");
    }
    found
}

/// Список SCT из RFC 6962: 2 байта длины списка, затем пары длина/тело.
pub fn count_scts(value: &[u8]) -> Option<usize> {
    let body = value.strip_prefix(&[0x04]).unwrap_or(value);
    let (length, rest) = read_len(body)?;
    let list = rest.get(..length)?;
    if list.len() < 2 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([*list.first()?, *list.get(1)?]));
    let mut cursor = list.get(2..2 + total)?;
    let mut count = 0;
    while !cursor.is_empty() {
        if cursor.len() < 2 {
            return None;
        }
        let item = usize::from(u16::from_be_bytes([*cursor.first()?, *cursor.get(1)?]));
        cursor = cursor.get(2 + item..)?;
        count += 1;
        if count > 32 {
            return None;
        }
    }
    Some(count)
}

fn read_len(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let first = *bytes.first()?;
    if first < 0x80 {
        return Some((usize::from(first), bytes.get(1..)?));
    }
    let width = usize::from(first & 0x7f);
    if width == 0 || width > 2 {
        return None;
    }
    let mut length = 0;
    for byte in bytes.get(1..1 + width)? {
        length = (length << 8) | usize::from(*byte);
    }
    Some((length, bytes.get(1 + width..)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_an_ocsp_uri_and_counts_one_sct() {
        assert_eq!(
            ascii_uris(b"\x16\x1ahttp://ocsp.example.test/abc"),
            vec!["http://ocsp.example.test/abc".to_owned()]
        );
        let sct = {
            let item = [0x00, 0x03, 1, 2, 3];
            let mut list = vec![0x00, u8::try_from(item.len()).unwrap()];
            list.extend_from_slice(&item);
            let mut value = vec![0x04, u8::try_from(list.len()).unwrap()];
            value.extend_from_slice(&list);
            value
        };
        assert_eq!(count_scts(&sct), Some(1));
    }
}
