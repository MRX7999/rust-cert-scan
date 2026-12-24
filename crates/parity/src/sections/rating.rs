//! Итоговая оценка (`run_rating`): баллы и буква по методике SSL Labs.

use crate::ctx::{Ctx, Proto};
use crate::opts::OFFENSIVE;
use crate::report::{Grade, Report, Sev, Style};

const SPECS: &str = "SSL Labs's 'SSL Server Rating Guide' (version 2009r from 2025-05-16)";
const GUIDE: &str = "https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide";
const STARTTLS: &str = "STARTTLS is prone to MITM downgrade attacks. A secure TLS upgrade can \
    only be ensured client-side. As per RFC 8314 you should use implicit TLS rather than \
    STARTTLS. For SMTP (port 25) and SIEVE this is not possible.";

/// Раздел «Rating (experimental)». `grade` собран остальными разделами.
#[must_use]
pub fn run(ctx: &Ctx, mut grade: Grade) -> Report {
    let mut r = Report::default();
    r.out("\n\n");
    r.headline(" Rating (experimental) ");
    r.out("\n\n");
    if ctx.ep.starttls.is_some() {
        grade.cap('T', STARTTLS);
    }
    r.bold(" Rating specs");
    r.outln(format!(" (not complete)  {SPECS}"));
    r.bold(" Specification documentation  ");
    r.pr(Style::Url, GUIDE);
    r.out("\n");
    r.fileout("rating_spec", Sev::Info, SPECS);
    r.fileout("rating_doc", Sev::Info, GUIDE);

    let hopeless = matches!(ceiling(&grade), Some('F' | 'M' | 'T'));
    let [protocols, keys, ciphers] = if hopeless {
        [0; 3]
    } else {
        [
            protocol_score(ctx, &mut grade),
            key_score(&mut grade),
            cipher_score(&grade.ciphers),
        ]
    };
    let weighted = [protocols * 30 / 100, keys * 30 / 100, ciphers * 40 / 100];
    for (label, id, score, weight) in [
        (
            " Protocol Support",
            "protocol_support_score",
            protocols,
            weighted[0],
        ),
        (" Key Exchange", "key_exchange_score", keys, weighted[1]),
        (
            " Cipher Strength",
            "cipher_strength_score",
            ciphers,
            weighted[2],
        ),
    ] {
        // Граница жирного шрифта в testssl.sh зависит от ветки.
        let label = format!("{label}{}", if hopeless { "" } else { " " });
        r.bold(&label);
        r.outln(format!(
            "{:>width$}  {score} ({weight})",
            "(weighted)",
            width = 28 - label.len()
        ));
        r.fileout(id, Sev::Info, score.to_string());
        r.fileout(format!("{id}_weighted"), Sev::Info, weight.to_string());
    }
    let total: u32 = if [protocols, keys, ciphers].contains(&0) {
        0
    } else {
        weighted.iter().sum()
    };
    r.bold(" Final Score                  ");
    r.outln(total.to_string());
    r.fileout("final_score", Sev::Info, total.to_string());

    let letter = letter(total, ceiling(&grade), grade.warnings.is_empty());
    let (style, severity) = match letter.as_bytes().first() {
        Some(b'A') => (Style::Best, Sev::Ok),
        Some(b'B' | b'C') => (Style::Medium, Sev::Medium),
        Some(b'D' | b'E') => (Style::High, Sev::High),
        _ => (Style::Critical, Sev::Critical),
    };
    r.bold(" Overall Grade                ");
    r.prln(style, &letter);
    r.fileout("overall_grade", severity, letter);
    explain(&mut r, grade);
    if !ctx.opts.ids_friendly {
        let skipped = OFFENSIVE.join(", ");
        r.bold(" Not part of the grade        ");
        r.outln(format!("{skipped}: not sent"));
        r.fileout(
            "rating_note",
            Sev::Info,
            format!("{skipped} are not part of this grade: those probes are not sent"),
        );
    }
    r
}

/// Причины ограничения и предупреждения.
fn explain(r: &mut Report, grade: Grade) {
    let mut reasons: Vec<String> = grade
        .caps
        .into_iter()
        .map(|(cap, reason)| format!("Grade capped to {cap}. {reason}"))
        .collect();
    reasons.sort_unstable();
    reasons.dedup();
    let indent = " ".repeat(32);
    for (index, reason) in reasons.iter().rev().enumerate() {
        let text = if index == 0 {
            r.bold(" Grade cap reasons            ");
            r.wrap(reason, &indent)
        } else {
            // Отступ входит в ширину строки, как в testssl.sh.
            r.wrap(&format!("{}{reason}", " ".repeat(30)), &indent)
        };
        r.outln(text);
        r.fileout(format!("grade_cap_reason_{}", index + 1), Sev::Info, reason);
    }
    let mut warnings = grade.warnings;
    warnings.sort_unstable();
    warnings.dedup();
    for (index, warning) in warnings.iter().enumerate() {
        if index == 0 {
            r.bold(" Grade warning                ");
            r.prln(Style::Medium, warning);
        } else {
            r.prln(Style::Medium, format!("{}{warning}", " ".repeat(30)));
        }
        r.fileout(
            format!("grade_cap_warning_{}", index + 1),
            Sev::Info,
            warning,
        );
    }
}

/// Наименьшая допустимая буква. `T` и `M` перекрывают всё остальное, и из
/// них действует последняя.
fn ceiling(grade: &Grade) -> Option<char> {
    grade.caps.iter().fold(None, |now, (cap, _)| match cap {
        'T' | 'M' => Some(*cap),
        _ => now.max(Some(*cap)),
    })
}

fn protocol_score(ctx: &Ctx, grade: &mut Grade) -> u32 {
    let offers = |proto| ctx.facts.offers(proto);
    let best = if offers(Proto::Tls13) || offers(Proto::Tls12) {
        100
    } else if offers(Proto::Tls11) {
        95
    } else if offers(Proto::Tls10) {
        90
    } else if offers(Proto::Ssl3) {
        grade.cap('F', "SSLv3 is the best protocol offered");
        80
    } else {
        0
    };
    let worst = if ctx.facts.ssl2.offered() {
        0
    } else if offers(Proto::Ssl3) {
        80
    } else if offers(Proto::Tls10) {
        90
    } else if offers(Proto::Tls11) {
        95
    } else {
        100
    };
    (best + worst) / 2
}

fn key_score(grade: &mut Grade) -> u32 {
    let score = grade.key.unwrap_or(100);
    if score <= 40 {
        grade.cap('F', "Using an insecure public key and/or ephemeral key");
    } else if score <= 80 {
        grade.cap('B', "Using a weak public key and/or ephemeral key");
    }
    score
}

/// Среднее баллов самого стойкого и самого слабого шифра.
fn cipher_score(bits: &[u32]) -> u32 {
    let best = match bits.iter().max() {
        Some(256..) => 100,
        Some(128..) => 80,
        _ => 20,
    };
    let worst = match bits.iter().min() {
        Some(1..128) => 20,
        Some(128..256) => 80,
        Some(256..) | None => 100,
        Some(0) => 0,
    };
    (best + worst) / 2
}

fn letter(score: u32, cap: Option<char>, spotless: bool) -> String {
    let earned = match score {
        80.. => 'A',
        65.. => 'B',
        50.. => 'C',
        35.. => 'D',
        20.. => 'E',
        _ => 'F',
    };
    match cap {
        Some(cap) => cap.max(earned).to_string(),
        None if earned == 'A' => if spotless { "A+" } else { "A-" }.to_owned(),
        None => earned.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_keep_the_lowest_letter() {
        let mut grade = Grade::default();
        assert_eq!(ceiling(&grade), None);
        for (cap, expected) in [('B', 'B'), ('A', 'B'), ('F', 'F'), ('M', 'M'), ('F', 'M')] {
            grade.cap(cap, "");
            assert_eq!(ceiling(&grade), Some(expected));
        }
        grade.cap('T', "");
        grade.cap('M', "");
        assert_eq!(ceiling(&grade), Some('M'));
    }

    #[test]
    fn letters_follow_the_guide() {
        assert_eq!(letter(100, None, true), "A+");
        assert_eq!(letter(100, None, false), "A-");
        assert_eq!(letter(100, Some('A'), true), "A");
        assert_eq!(letter(94, Some('B'), true), "B");
        assert_eq!(letter(52, Some('B'), true), "C");
        assert_eq!(letter(70, None, true), "B");
        assert_eq!(letter(0, None, true), "F");
        assert_eq!(cipher_score(&[256, 128]), 90);
        assert_eq!(cipher_score(&[256, 0]), 50);
        assert_eq!(cipher_score(&[112, 56]), 20);
    }
}
