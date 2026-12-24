//! Порядок разделов (`lets_roll`): проверки идут параллельно, отчёт
//! собирается в порядке testssl.sh.

use std::pin::Pin;

use crate::ctx::{Ctx, join_all, size_limit};
use crate::opts::{Check, VULNERABILITIES};
use crate::report::{Report, Section};
use crate::sections::{
    ciphers, defaults, fs, grease, headers, protocols, rating, simulation, vulns,
};

type Part<'a> = Pin<Box<dyn Future<Output = Report> + Send + 'a>>;

/// Прогоняет все включённые проверки.
pub async fn sections(ctx: &Ctx) -> Report {
    let mut parts: Vec<(Section, Part<'_>)> = Vec::new();
    if let Some(pattern) = &ctx.opts.single_cipher {
        parts.push((
            Section::SingleCipher,
            Box::pin(ciphers::matching(ctx, pattern)),
        ));
    } else {
        let on = |check| ctx.opts.runs(check);
        parts.push((Section::Pretest, Box::pin(async { size_limit(ctx) })));
        if on(Check::Protocols) {
            parts.push((
                Section::Protocols,
                Box::pin(async { protocols::versions(ctx) }),
            ));
            parts.push((Section::Protocols, Box::pin(protocols::negotiation(ctx))));
        }
        if on(Check::Grease) {
            parts.push((Section::Grease, Box::pin(grease::run(ctx))));
        }
        if on(Check::CipherLists) {
            parts.push((Section::Ciphers, Box::pin(ciphers::categories(ctx))));
        }
        if on(Check::ServerPreference) {
            parts.push((
                Section::ServerPreferences,
                Box::pin(ciphers::preference(ctx)),
            ));
        }
        if on(Check::Fs) {
            parts.push((Section::Fs, Box::pin(fs::run(ctx))));
        }
        if on(Check::ServerDefaults) {
            parts.push((Section::ServerDefaults, Box::pin(defaults::run(ctx))));
        }
        if on(Check::Header) {
            parts.push((Section::HeaderResponse, Box::pin(headers::run(ctx))));
        }
        if VULNERABILITIES.into_iter().any(on) {
            parts.push((Section::Vulnerabilities, Box::pin(vulns::run(ctx))));
        }
        parts.push((Section::Vulnerabilities, Box::pin(async { blank() })));
        if on(Check::AllCiphers) {
            parts.push((Section::CipherTests, Box::pin(ciphers::each(ctx))));
        }
        if on(Check::CipherPerProto) {
            parts.push((Section::CipherTests, Box::pin(ciphers::per_protocol(ctx))));
        }
        if on(Check::ClientSimulation) {
            parts.push((Section::BrowserSimulations, Box::pin(simulation::run(ctx))));
        }
    }
    let (kinds, tasks): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
    let mut all = Report::default();
    for (kind, mut part) in kinds.into_iter().zip(join_all(tasks).await) {
        part.assign(kind);
        all.append(part);
    }
    if ctx.opts.runs(Check::Rating) && ctx.opts.single_cipher.is_none() {
        let mut part = rating::run(ctx, all.grade.clone());
        part.assign(Section::Rating);
        all.append(part);
    }
    all
}

/// Пустая строка после раздела уязвимостей.
fn blank() -> Report {
    let mut r = Report::default();
    r.out("\n");
    r
}
