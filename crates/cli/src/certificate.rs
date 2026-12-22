//! Отображение локальных фактов X.509 на идентификаторы testssl.sh 3.2.5.
//! Имя проверяется только при явном запросе; построение цепочки не имитируется.

use output::{CheckResult, Finding, Severity, Status, certificate_date};
use serde_json::{Value, json};
use x509_check::CertFacts;

use crate::Options;

#[derive(Clone, Copy)]
struct Field {
    id: &'static str,
    testssl: &'static str,
    title: &'static str,
}

// Один источник для --only, --list-checks и самих результатов.
macro_rules! fields {
    ($($name:ident: $id:literal, $testssl:literal, $title:literal;)+) => {
        $(const $name: Field = Field { id: $id, testssl: $testssl, title: $title };)+
        const FIELDS: &[Field] = &[$($name),+];
    };
}

fields! {
    NUMBER: "cert.count", "cert_numbers", "Leaf certificates per input";
    SIGNATURE: "cert.signature", "cert_signatureAlgorithm", "Signature algorithm";
    KEY: "cert.key", "cert_keySize", "Public key";
    USAGE: "cert.key_usage", "cert_keyUsage", "Key usage";
    EKU: "cert.extended_key_usage", "cert_extKeyUsage", "Extended key usage";
    SERIAL: "cert.serial", "cert_serialNumber", "Serial number";
    LENGTH: "cert.serial_length", "cert_serialNumberLen", "Serial length in bytes";
    SHA1: "cert.sha1", "cert_fingerprintSHA1", "SHA-1 fingerprint";
    SHA256: "cert.sha256", "cert_fingerprintSHA256", "SHA-256 fingerprint";
    PEM: "cert.pem", "cert", "Public certificate in PEM";
    CN: "cert.common_name", "cert_commonName", "Common name";
    SAN: "cert.san", "cert_subjectAltName", "Subject alternative names";
    NAME: "cert.name", "cert_trust", "SAN name match only (requires --check-name)";
    EXPIRY: "cert.validity", "cert_expirationStatus", "Certificate validity";
    BEFORE: "cert.not_before", "cert_notBefore", "Valid from (UTC)";
    AFTER: "cert.not_after", "cert_notAfter", "Valid until (UTC)";
    CHAIN_PEM: "cert.chain.pem", "intermediate_cert", "Additional certificate in PEM";
    CHAIN_SHA: "cert.chain.sha256", "intermediate_cert_fingerprintSHA256", "Additional certificate SHA-256";
    CHAIN_START: "cert.chain.not_before", "intermediate_cert_notBefore", "Additional certificate valid from (UTC)";
    CHAIN_END: "cert.chain.not_after", "intermediate_cert_notAfter", "Additional certificate valid until (UTC)";
    CHAIN_EXPIRY: "cert.chain.validity", "intermediate_cert_expiration", "Additional certificate validity";
    CHAIN_NAMES: "cert.chain.names", "intermediate_cert_chain", "Additional certificate subject and issuer";
}

pub(super) fn catalog() -> Value {
    Value::Array(
        FIELDS
            .iter()
            .map(|f| {
                json!({
                    "id": f.id, "testssl_id": f.testssl, "title": f.title
                })
            })
            .collect(),
    )
}

pub(super) fn validate_filter(options: &Options) -> Result<(), String> {
    // cert_trust доступен при явном --check-name и у живых целей: там имя
    // проверки по умолчанию — сама цель.
    let name_available = options.check_name.is_some() || !options.targets.is_empty();
    for id in &options.only {
        let field = FIELDS
            .iter()
            .find(|f| f.testssl == id || f.id == id)
            .ok_or_else(|| format!("unknown field {id:?}; run certscan --list-checks"))?;
        if options.no_pem && [PEM.id, CHAIN_PEM.id].contains(&field.id) {
            return Err("cannot request PEM fields with --no-pem".to_owned());
        }
        if !name_available && field.id == NAME.id {
            return Err("cert_trust requires --check-name or a live target".to_owned());
        }
    }
    Ok(())
}

impl Field {
    fn info(self, text: impl Into<String>) -> CheckResult {
        self.result(Severity::Info, text, json!({}))
    }

    fn result(self, severity: Severity, text: impl Into<String>, raw: Value) -> CheckResult {
        CheckResult {
            id: self.id.to_owned(),
            testssl_id: Some(self.testssl.to_owned()),
            group: "cert".to_owned(),
            title: self.title.to_owned(),
            status: Status::Ok,
            severity: Some(severity),
            finding: Finding(text.into()),
            cve: vec![],
            cwe: vec![],
            hint: None,
            raw,
            duration_ms: None,
            connections: None,
            error: None,
        }
    }
}

const DAY: i64 = 86_400;

// Пороги по умолчанию из certificate_info. Отдельно отмечаем будущую дату начала:
// срок до окончания в этом случае не доказывает, что сертификат уже действует.
fn validity(start: i64, end: i64, now: i64, issuer_org: Option<&str>) -> (Severity, String) {
    if now < start {
        return (Severity::High, "not yet valid".to_owned());
    }
    if end <= now {
        return (Severity::Critical, "expired".to_owned());
    }
    let remaining = end - now;
    let days = remaining / DAY;
    let lifetime = end - start;
    if lifetime > 0 && lifetime <= 10 * DAY {
        if lifetime > DAY && remaining < DAY {
            return (Severity::High, "short-lived cert, expires < 24h".to_owned());
        }
        return (Severity::Ok, format!("short-lived cert ({days} days)"));
    }
    let (warn, urgent) = if issuer_org.is_some_and(|s| s.starts_with("Let's Encrypt")) {
        (30, 15)
    } else {
        (60, 30)
    };
    if remaining < urgent * DAY {
        (Severity::High, format!("expires < {urgent} days ({days})"))
    } else if remaining < warn * DAY {
        (Severity::Medium, format!("expires < {warn} days ({days})"))
    } else {
        (Severity::Ok, format!("{days} >= {warn} days"))
    }
}

// Для остальных блоков используются отдельные пороги testssl.sh, а не пороги
// листового сертификата. Порядок в PEM не доказывает связь ключей.
fn chain_validity(start: i64, end: i64, now: i64) -> (Severity, &'static str) {
    if now < start {
        (Severity::High, "not yet valid")
    } else if end <= now {
        (Severity::Critical, "expired!")
    } else if end - now <= 20 * DAY {
        (Severity::High, "expires <= 20 days")
    } else if end - now <= 40 * DAY {
        (Severity::Medium, "expires <= 40 days")
    } else {
        (Severity::Ok, "ok > 40 days")
    }
}

pub(super) fn results(
    certs: &[CertFacts],
    now: i64,
    options: &Options,
) -> Result<Vec<CheckResult>, &'static str> {
    let leaf = certs.first().ok_or("no certificates")?;
    let mut rows = Vec::new();
    let mut push = |mut result: CheckResult, index: Option<usize>| {
        if !options.only.is_empty()
            && !options
                .only
                .iter()
                .any(|s| s == &result.id || result.testssl_id.as_ref() == Some(s))
        {
            return;
        }
        if let Some(n) = index {
            if let Some(id) = &mut result.testssl_id {
                id.push_str(&format!(" <#{n}>"));
            }
            if let Some(fields) = result.raw.as_object_mut() {
                fields.insert("index".to_owned(), json!(n));
            }
        }
        rows.push(result);
    };
    let info = Severity::Info;
    let key = match leaf.key_bits {
        Some(bits) => format!("{} {bits} bits", leaf.key_algorithm),
        None => leaf.key_algorithm.clone(),
    };
    push(NUMBER.info("1"), None);
    push(SIGNATURE.info(&leaf.signature_algorithm), None);
    push(
        KEY.result(
            info,
            key,
            json!({"algorithm": leaf.key_algorithm, "bits": leaf.key_bits}),
        ),
        None,
    );
    push(USAGE.info(leaf.key_usage.as_deref().unwrap_or("--")), None);
    let eku = if leaf.extended_key_usage.is_empty() {
        "--".to_owned()
    } else {
        leaf.extended_key_usage.join(", ")
    };
    push(
        EKU.result(info, eku, json!({"usages": leaf.extended_key_usage})),
        None,
    );
    push(SERIAL.info(&leaf.serial), None);
    let len = leaf.serial.len() / 2;
    let length = if len > 20 {
        LENGTH.result(
            Severity::Low,
            format!("{len} is too long"),
            json!({"bytes": len}),
        )
    } else {
        LENGTH.info(len.to_string())
    };
    push(length, None);
    push(SHA1.info(&leaf.sha1), None);
    push(SHA256.info(&leaf.sha256), None);
    if !options.no_pem {
        push(PEM.info(leaf.pem()), None);
    }
    let cn = leaf.common_name.as_deref();
    push(
        CN.result(
            if cn.is_some() { Severity::Ok } else { info },
            cn.unwrap_or("no CN field in subject"),
            json!({"subject": leaf.subject, "issuer": leaf.issuer}),
        ),
        None,
    );
    let names = if leaf.names.is_empty() {
        "--".to_owned()
    } else {
        leaf.names.join(" ")
    };
    push(SAN.result(info, names, json!({"names": leaf.names})), None);

    if let Some(name) = &options.check_name {
        let matches = leaf.matches_name(name)?;
        let (severity, text) = if matches {
            (Severity::Ok, "matches SAN")
        } else {
            (Severity::High, "does not match SAN")
        };
        push(
            NAME.result(
                severity,
                format!("{name} {text}; chain not verified"),
                json!({"name": name, "matches": matches, "chain_verified": null}),
            ),
            None,
        );
    }
    let (level, status) = validity(
        leaf.not_before,
        leaf.not_after,
        now,
        leaf.issuer_org.as_deref(),
    );
    push(
        EXPIRY.result(
            level,
            status,
            json!({"remaining_seconds": leaf.not_after - now}),
        ),
        None,
    );
    for (idx, cert) in certs.iter().enumerate() {
        let (start, end, index, end_level, assessment) = if idx == 0 {
            (BEFORE, AFTER, None, level, None)
        } else {
            let index = Some(idx);
            if !options.no_pem {
                push(CHAIN_PEM.info(cert.pem()), index);
            }
            push(CHAIN_SHA.info(&cert.sha256), index);
            let (end_level, status) = chain_validity(cert.not_before, cert.not_after, now);
            (CHAIN_START, CHAIN_END, index, end_level, Some(status))
        };
        let start_level = if cert.not_before > now {
            Severity::High
        } else {
            info
        };
        push(
            start.result(
                start_level,
                certificate_date(cert.not_before)?,
                json!({"unix": cert.not_before}),
            ),
            index,
        );
        push(
            end.result(
                end_level,
                certificate_date(cert.not_after)?,
                json!({"unix": cert.not_after}),
            ),
            index,
        );
        if let Some(status) = assessment {
            push(
                CHAIN_EXPIRY.result(
                    end_level,
                    status,
                    json!({"remaining_seconds": cert.not_after - now}),
                ),
                index,
            );
            let subject = cert.common_name.as_deref().unwrap_or(&cert.subject);
            let issuer = cert.issuer_common_name.as_deref().unwrap_or(&cert.issuer);
            push(
                CHAIN_NAMES.result(
                    info,
                    format!("{subject} <-- {issuer}"),
                    json!({
                        "subject": cert.subject, "issuer": cert.issuer,
                    }),
                ),
                index,
            );
        }
    }
    if rows.is_empty() {
        return Err("none of the requested fields apply to this file");
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_has_its_own_cutoffs() {
        let end = 365 * DAY;
        for (now, expected) in [
            (-1, Severity::High),
            (end - 40 * DAY - 1, Severity::Ok),
            (end - 40 * DAY, Severity::Medium),
            (end - 20 * DAY, Severity::High),
            (end, Severity::Critical),
        ] {
            assert_eq!(chain_validity(0, end, now).0, expected);
        }
    }

    #[test]
    fn expiry_boundaries_and_short_lived_profiles() {
        let end = 365 * DAY;
        for (now, expected) in [
            (-1, Severity::High),
            (0, Severity::Ok),
            (end - 60 * DAY, Severity::Ok),
            (end - 60 * DAY + 1, Severity::Medium),
            (end - 30 * DAY, Severity::Medium),
            (end - 30 * DAY + 1, Severity::High),
            (end, Severity::Critical),
        ] {
            assert_eq!(validity(0, end, now, None).0, expected);
        }
        assert_eq!(
            validity(0, end, end - 20 * DAY, Some("Let's Encrypt")).0,
            Severity::Medium
        );
        assert_eq!(validity(0, 10 * DAY, 9 * DAY, None).0, Severity::Ok);
        assert_eq!(validity(0, 10 * DAY, 9 * DAY + 1, None).0, Severity::High);
        assert_eq!(validity(0, DAY, DAY - 1, None).0, Severity::Ok);
    }
}
