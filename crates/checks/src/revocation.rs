//! OCSP stapling, must-staple, CRL DP и SCT в сертификате.
//!
//! Скрепление видно только если rustls дошёл до CertificateStatus. CRL и
//! OCSP-ответчик не запрашиваются: URI сообщаются, статус отзыва — нет.
//! Журналы CT тоже не опрашиваются.

use net::Target;
use output::Severity;
use tls_session::capture::presented_material;

use crate::check::{BoxFuture, Check, CheckOutcome};
use crate::ctx::CheckCtx;
use crate::facts::TargetFacts;
use crate::meta::{CheckMeta, Cost, Preset};
use crate::report::row;

const PRESETS: [Preset; 3] = [Preset::Fast, Preset::Default, Preset::Full];

const META: CheckMeta = CheckMeta {
    id: "cert.revocation",
    testssl_id: Some("OCSP_stapling"),
    group: "serverDefaults",
    title: "OCSP, CRL and certificate transparency",
    cve: &[],
    cwe: &[],
    offensive: false,
    presets: &PRESETS,
};

/// Одно рукопожатие и разбор расширений листа.
pub struct Revocation;

/// Экземпляр для реестра.
pub static REVOCATION: Revocation = Revocation;

impl Check for Revocation {
    fn meta(&self) -> &'static CheckMeta {
        &META
    }

    fn cost(&self, _: &TargetFacts) -> Cost {
        Cost::exact(1)
    }

    fn run<'a>(&'a self, ctx: &'a CheckCtx<'a>) -> BoxFuture<'a, CheckOutcome> {
        Box::pin(async move {
            let Some(connector) = ctx.connector else {
                return CheckOutcome::not_tested(&META, "network is disabled");
            };
            let target = Target::new(ctx.target.host.clone(), ctx.target.port);
            let mut conn = match connector.connect(&target, ctx.stats).await {
                Ok(conn) => conn,
                Err(error) => return CheckOutcome::not_tested(&META, &error.to_string()),
            };
            let timeout = conn.timeouts().handshake;
            if let Some(protocol) = ctx.target.starttls
                && let Err(error) =
                    net::upgrade(conn.stream_mut(), protocol, &ctx.target.host, timeout).await
            {
                return CheckOutcome::not_tested(&META, &error);
            }
            let presented =
                match presented_material(conn.stream_mut(), &ctx.target.host, timeout).await {
                    Ok(presented) => presented,
                    Err(error) => return CheckOutcome::not_tested(&META, &error.to_string()),
                };
            let Some(leaf) = presented.chain.first() else {
                return CheckOutcome::not_tested(&META, "the server presented no certificate");
            };
            let hints = match x509_check::leaf_hints(leaf) {
                Ok(hints) => hints,
                Err(error) => return CheckOutcome::not_tested(&META, error),
            };
            CheckOutcome::ok(assess(&hints, !presented.ocsp.is_empty()))
        })
    }
}

fn assess(hints: &x509_check::LeafHints, stapled: bool) -> Vec<output::CheckResult> {
    let mut rows = Vec::new();
    let staple_text = if stapled { "offered" } else { "not offered" };
    let mut staple = row(
        &META,
        "stapling",
        "OCSP_stapling",
        "serverDefaults",
        if stapled {
            Severity::Ok
        } else {
            Severity::Info
        },
        staple_text,
    );
    if !hints.ocsp_uris.is_empty() {
        staple.finding = output::Finding(format!(
            "{staple_text}; URI {}; not retrieved",
            hints.ocsp_uris.join(" ")
        ));
    }
    rows.push(staple);
    let (must_severity, must_text) = if hints.must_staple && stapled {
        (Severity::Ok, "supported")
    } else if hints.must_staple {
        (
            Severity::High,
            "extension detected but no OCSP stapling provided",
        )
    } else {
        (Severity::Info, "--")
    };
    rows.push(row(
        &META,
        "must_staple",
        "cert_mustStapleExtension",
        "serverDefaults",
        must_severity,
        must_text,
    ));
    let crl = if hints.crl_uris.is_empty() {
        "--".to_owned()
    } else {
        format!("{}; not retrieved", hints.crl_uris.join(" "))
    };
    rows.push(row(
        &META,
        "crl",
        "cert_crlDistributionPoints",
        "serverDefaults",
        Severity::Info,
        &crl,
    ));
    let (ct_severity, ct_text) = if hints.has_sct {
        let text = match hints.sct_count {
            Some(count) => format!("yes ({count} embedded SCTs), logs not queried"),
            None => "yes (embedded SCTs), logs not queried".to_owned(),
        };
        (Severity::Ok, text)
    } else {
        (Severity::Info, "no".to_owned())
    };
    rows.push(row(
        &META,
        "ct",
        "certificate_transparency",
        "serverDefaults",
        ct_severity,
        &ct_text,
    ));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_check::LeafHints;

    #[test]
    fn must_staple_without_a_staple_is_high() {
        let hints = LeafHints {
            must_staple: true,
            ..LeafHints::default()
        };
        let rows = assess(&hints, false);
        let must = rows
            .iter()
            .find(|row| row.id.ends_with("must_staple"))
            .unwrap();
        assert_eq!(must.severity, Some(Severity::High));
        assert!(must.finding.0.contains("no OCSP stapling"));
    }
}
