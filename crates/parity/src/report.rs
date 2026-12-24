//! Отчёт: стилизованный текст для терминала, HTML и журнала плюс находки для
//! JSON и CSV. Стили и цвета совпадают с функциями `pr_*` из testssl.sh.

use std::fmt::Write as _;

/// Уровень находки в терминах testssl.sh.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sev {
    /// Отладочная запись, показывается всегда.
    Debug,
    /// Справка.
    Info,
    /// Хорошо.
    Ok,
    /// Низкий риск.
    Low,
    /// Средний риск.
    Medium,
    /// Высокий риск.
    High,
    /// Критический риск.
    Critical,
    /// Проверку не удалось выполнить.
    Warn,
    /// Сканирование прервано.
    Fatal,
}

impl Sev {
    /// Имя уровня, как в файлах testssl.sh.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Ok => "OK",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
            Self::Warn => "WARN",
            Self::Fatal => "FATAL",
        }
    }

    /// Показывать ли находку при пороге `min` (`--severity`). WARN, FATAL и
    /// DEBUG порогом не отсекаются, как `show_finding()` в testssl.sh.
    #[must_use]
    pub fn shown(self, min: Self) -> bool {
        matches!(self, Self::Debug | Self::Warn | Self::Fatal) || self >= min
    }
}

/// Стиль фрагмента текста.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Style {
    Plain,
    Blue,
    Warning,
    Magenta,
    LiteCyan,
    Cyan,
    LiteGrey,
    Grey,
    Good,
    Best,
    Low,
    Medium,
    High,
    Critical,
    Deemph,
    Bold,
    Italic,
    Strike,
    Underline,
    Reverse,
    ReverseBold,
    Headline,
    Url,
    BoldUrl,
    /// Цифра в баннере.
    Digit,
    /// Приметное слово в баннере.
    Token,
}

impl Style {
    /// Стиль, которым testssl.sh печатает находку данного уровня.
    #[must_use]
    pub const fn for_sev(sev: Sev) -> Self {
        match sev {
            Sev::Low => Self::Low,
            Sev::Medium => Self::Medium,
            Sev::High => Self::High,
            Sev::Critical => Self::Critical,
            Sev::Ok => Self::Best,
            Sev::Warn => Self::Warning,
            Sev::Fatal => Self::Magenta,
            Sev::Info | Sev::Debug => Self::Plain,
        }
    }

    /// Стиль качества шифра от 1 до 7 (`pr_cipher_quality`).
    #[must_use]
    pub const fn quality(quality: u8) -> Self {
        match quality {
            1 => Self::Critical,
            2 => Self::High,
            3 => Self::Medium,
            4 => Self::Low,
            6 => Self::Good,
            7 => Self::Best,
            _ => Self::Plain,
        }
    }

    /// Стиль длины группы DH (`pr_dh_quality`).
    #[must_use]
    pub const fn dh(bits: u32) -> Self {
        match bits {
            0..=600 => Self::Critical,
            601..=800 => Self::High,
            801..=1280 => Self::Medium,
            1281..=2047 => Self::Plain,
            _ => Self::Good,
        }
    }

    /// Стиль длины кривой (`pr_ecdh_quality`).
    #[must_use]
    pub const fn ecdh(bits: u32) -> Self {
        match bits {
            0..=80 => Self::Critical,
            81..=108 => Self::High,
            109..=163 => Self::Medium,
            164..=193 => Self::Low,
            194..=224 => Self::Plain,
            _ => Self::Good,
        }
    }

    /// Код без `ESC[` и `m`. Пустой код означает, что testssl.sh без цвета
    /// печатает текст как есть, но сброс после него всё равно ставит.
    fn ansi(self, color: u8, colorblind: bool) -> Option<&'static str> {
        if color == 0 {
            return None;
        }
        let rich = color >= 2;
        Some(match self {
            Self::Plain | Self::Deemph | Self::Url => return None,
            Self::Blue if rich => {
                if colorblind {
                    "1;32"
                } else {
                    "1;34"
                }
            }
            Self::Warning if rich => "0;35",
            Self::Magenta if rich => "1;35",
            Self::Warning | Self::Magenta | Self::Underline => "4",
            Self::LiteCyan if rich => "0;36",
            Self::Cyan if rich => "1;36",
            Self::LiteGrey => "0;37",
            Self::Grey => "1;30",
            Self::Good if rich => {
                if colorblind {
                    "0;34"
                } else {
                    "0;32"
                }
            }
            Self::Best if rich => {
                if colorblind {
                    "1;34"
                } else {
                    "1;32"
                }
            }
            Self::Low if rich => "1;33",
            Self::Medium if rich => "0;33",
            Self::Digit if rich => "33",
            Self::Token if rich => "33;1",
            Self::High if rich => "0;31",
            Self::Critical if rich => "1;31",
            Self::High | Self::Critical | Self::Bold | Self::BoldUrl => "1",
            Self::Italic => "3",
            Self::Strike => "9",
            Self::Reverse => "7",
            Self::ReverseBold => "7m\u{1b}[1",
            Self::Headline => "1m\u{1b}[4",
            Self::Blue
            | Self::LiteCyan
            | Self::Cyan
            | Self::Good
            | Self::Best
            | Self::Low
            | Self::Medium
            | Self::Digit
            | Self::Token => "",
        })
    }

    fn css(self, color: u8, colorblind: bool) -> Option<&'static str> {
        let rich = color >= 2;
        Some(match self {
            Self::Deemph => "color:#71767a;",
            _ if color == 0 => return None,
            Self::Blue if rich => {
                if colorblind {
                    "color:#008817;font-weight:bold;"
                } else {
                    "color:#5c5cff;font-weight:bold;"
                }
            }
            Self::Warning if rich => "color:#cd00cd;",
            Self::Magenta if rich => "color:#be32d0;font-weight:bold;",
            Self::LiteCyan if rich => "color:#168092;",
            Self::Cyan if rich => "color:#0d7ea2;font-weight:bold;",
            Self::LiteGrey => "color:#71767a;",
            Self::Grey => "color:#757575;font-weight:bold;",
            Self::Good if rich => {
                if colorblind {
                    "color:#0000ee;"
                } else {
                    "color:#008817;"
                }
            }
            Self::Best if rich => {
                if colorblind {
                    "color:#5c5cff;font-weight:bold;"
                } else {
                    "color:#008817;font-weight:bold;"
                }
            }
            Self::Digit if rich => "color:#8a7237;",
            Self::Token if rich => "color:#8a7237;font-weight:bold;",
            Self::Low if rich => "color:#a86437;",
            Self::Medium if rich => "color:#c05600;",
            Self::High if rich => "color:#e52207;",
            Self::Critical if rich => "color:#e52207;font-weight:bold;",
            Self::High | Self::Critical | Self::Bold => "font-weight:bold;",
            Self::Reverse => "color:white;background-color:black;",
            Self::ReverseBold => "color:white;background-color:black;font-weight:bold;",
            Self::Headline => "text-decoration:underline;font-weight:bold;",
            _ => return None,
        })
    }
}

/// Фрагмент текста с одним стилем.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// Стиль.
    pub style: Style,
    /// Текст, переводы строк внутри допустимы.
    pub text: String,
}

/// Раздел «красивого» JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(missing_docs)]
pub enum Section {
    ClientProblem,
    Pretest,
    SingleCipher,
    Protocols,
    Grease,
    Ciphers,
    ServerPreferences,
    Fs,
    ServerDefaults,
    HeaderResponse,
    Vulnerabilities,
    CipherTests,
    BrowserSimulations,
    Rating,
}

impl Section {
    /// Имя массива в «красивом» JSON testssl.sh.
    #[must_use]
    pub const fn json_name(self) -> &'static str {
        match self {
            Self::ClientProblem => "clientProblem",
            Self::Pretest => "pretest",
            Self::SingleCipher => "singleCipher",
            Self::Protocols => "protocols",
            Self::Grease => "grease",
            Self::Ciphers => "ciphers",
            Self::ServerPreferences => "serverPreferences",
            Self::Fs => "fs",
            Self::ServerDefaults => "serverDefaults",
            Self::HeaderResponse => "headerResponse",
            Self::Vulnerabilities => "vulnerabilities",
            Self::CipherTests => "cipherTests",
            Self::BrowserSimulations => "browserSimulations",
            Self::Rating => "rating",
        }
    }

    /// Строка открытия массива, как `fileout_json_section`.
    #[must_use]
    pub const fn pretty_header(self) -> &'static str {
        match self {
            Self::Pretest => "                    \"pretest\"           : [",
            Self::SingleCipher => "                    \"singleCipher\"      : [",
            Self::Protocols => "                    \"protocols\"         : [",
            Self::Grease => "                    \"grease\"            : [",
            Self::Ciphers => "                    \"ciphers\"           : [",
            Self::ServerPreferences => "                    \"serverPreferences\" : [",
            Self::Fs => "                    \"fs\"                : [",
            Self::ServerDefaults => "                    \"serverDefaults\"    : [",
            Self::HeaderResponse => "                    \"headerResponse\"    : [",
            Self::Vulnerabilities => "                    \"vulnerabilities\"   : [",
            Self::CipherTests => "                    \"cipherTests\"       : [",
            Self::BrowserSimulations => "                    \"browserSimulations\": [",
            Self::Rating => "                    \"rating\"            : [",
            Self::ClientProblem => "          \"clientProblem\" : [",
        }
    }
}

/// Одна находка: строка JSON или CSV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Идентификатор testssl.sh, например `cert_chain_of_trust`.
    pub id: String,
    /// Уровень.
    pub severity: Sev,
    /// Текст находки.
    pub finding: String,
    /// CVE через пробел или пусто.
    pub cve: String,
    /// CWE или пусто.
    pub cwe: String,
    /// Подсказка (`--hints`) или пусто.
    pub hint: String,
    /// Раздел «красивого» JSON.
    pub section: Section,
}

/// Вклад раздела в итоговую оценку (`set_grade_*`, `set_*_str_score`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grade {
    /// Ограничения оценки: буква и причина.
    pub caps: Vec<(char, String)>,
    /// Предупреждения, из-за которых `A+` превращается в `A-`.
    pub warnings: Vec<String>,
    /// Наименьший балл за обмен ключами.
    pub key: Option<u32>,
    /// Длины ключей предложенных шифров.
    pub ciphers: Vec<u32>,
}

impl Grade {
    /// Ограничивает оценку (`set_grade_cap`).
    pub fn cap(&mut self, grade: char, reason: impl Into<String>) {
        self.caps.push((grade, reason.into()));
    }

    /// Добавляет предупреждение (`set_grade_warning`).
    pub fn warn(&mut self, reason: &str) {
        self.warnings.push(reason.to_owned());
    }

    /// Учитывает стойкость ключа (`set_key_str_score`).
    pub fn key_strength(&mut self, kind: &str, size: u32) {
        let score = match kind {
            "EC" | "EdDSA" => match size {
                0..=109 => 20,
                110..=122 => 40,
                123..=162 => 80,
                163..=224 => 90,
                _ => 100,
            },
            "RSA" | "DSA" | "DH" => match size {
                0..=511 => 20,
                512..=1023 => 40,
                1024..=2047 => 80,
                2048..=4095 => 90,
                _ => 100,
            },
            "ML-DSA" if size < 4032 => 90,
            _ => 100,
        };
        self.key = Some(self.key.map_or(score, |old| old.min(score)));
    }

    /// Учитывает длину ключа шифра (`set_ciph_str_score`).
    pub fn cipher_strength(&mut self, bits: u32) {
        self.ciphers.push(bits);
        if bits < 112 {
            self.cap('F', "Using cipher suites weaker than 112 bits");
        }
    }
}

/// Накопитель отчёта по одной цели.
#[derive(Clone, Debug)]
pub struct Report {
    spans: Vec<Span>,
    printed: usize,
    /// Находки в порядке появления.
    pub findings: Vec<Finding>,
    section: Section,
    /// Ширина терминала для переносов (`TERM_WIDTH`).
    pub width: usize,
    /// Вклад в итоговую оценку.
    pub grade: Grade,
}

impl Default for Report {
    fn default() -> Self {
        Self::new(80)
    }
}

impl Report {
    /// Пустой отчёт для терминала шириной `width` колонок.
    #[must_use]
    pub fn new(width: usize) -> Self {
        Self {
            spans: Vec::new(),
            printed: 0,
            findings: Vec::new(),
            section: Section::ClientProblem,
            width,
            grade: Grade::default(),
        }
    }

    /// Открывает раздел «красивого» JSON (`fileout_section_header`).
    pub fn section(&mut self, section: Section) {
        self.section = section;
    }

    /// Относит все находки к одному разделу «красивого» JSON.
    pub fn assign(&mut self, section: Section) {
        self.section = section;
        for finding in &mut self.findings {
            finding.section = section;
        }
    }

    /// Печатает текст без стиля.
    pub fn out(&mut self, text: impl AsRef<str>) {
        self.pr(Style::Plain, text);
    }

    /// Печатает текст без стиля и перевод строки.
    pub fn outln(&mut self, text: impl AsRef<str>) {
        self.out(text);
        self.out("\n");
    }

    /// Печатает текст заданным стилем.
    pub fn pr(&mut self, style: Style, text: impl AsRef<str>) {
        let text = text.as_ref();
        if text.is_empty() {
            return;
        }
        if self.spans.len() > self.printed
            && style == Style::Plain
            && let Some(last) = self.spans.last_mut()
            && last.style == style
        {
            last.text.push_str(text);
            return;
        }
        self.spans.push(Span {
            style,
            text: text.to_owned(),
        });
    }

    /// Печатает текст заданным стилем и перевод строки.
    pub fn prln(&mut self, style: Style, text: impl AsRef<str>) {
        self.pr(style, text);
        self.out("\n");
    }

    /// Жирный текст: так testssl.sh печатает названия проверок.
    pub fn bold(&mut self, text: impl AsRef<str>) {
        self.pr(Style::Bold, text);
    }

    /// Заголовок раздела.
    pub fn headline(&mut self, text: impl AsRef<str>) {
        self.pr(Style::Headline, text);
    }

    /// Находка без CVE и CWE.
    pub fn fileout(&mut self, id: impl Into<String>, severity: Sev, finding: impl AsRef<str>) {
        self.fileout_cve(id, severity, finding, "", "", "");
    }

    /// Находка с CVE, CWE и подсказкой.
    pub fn fileout_cve(
        &mut self,
        id: impl Into<String>,
        severity: Sev,
        finding: impl AsRef<str>,
        cve: &str,
        cwe: &str,
        hint: &str,
    ) {
        self.findings.push(Finding {
            id: id.into(),
            severity,
            finding: clean(finding.as_ref()),
            cve: cve.to_owned(),
            cwe: cwe.to_owned(),
            hint: hint.to_owned(),
            section: self.section,
        });
    }

    /// Фрагменты, ещё не выданные вызывающему коду. Нужны, чтобы печатать
    /// отчёт по мере готовности разделов.
    pub fn drain(&mut self) -> Vec<Span> {
        let fresh = self.spans.get(self.printed..).unwrap_or_default().to_vec();
        self.printed = self.spans.len();
        fresh
    }

    /// Все фрагменты отчёта.
    #[must_use]
    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    /// Дописывает другой отчёт целиком: разделы, посчитанные параллельно,
    /// склеиваются в исходном порядке.
    pub fn append(&mut self, other: Self) {
        self.spans.extend(other.spans);
        self.findings.extend(other.findings);
        self.grade.caps.extend(other.grade.caps);
        self.grade.warnings.extend(other.grade.warnings);
        self.grade.ciphers.extend(other.grade.ciphers);
        self.grade.key = self.grade.key.into_iter().chain(other.grade.key).min();
    }

    /// Текст с переносом по словам (`out_row_aligned_max_width`).
    #[must_use]
    pub fn wrap(&self, text: &str, indent: &str) -> String {
        wrap(text, indent, self.width)
    }

    /// Печатает текст с переносом по словам, строка начинается сразу.
    pub fn out_wrapped(&mut self, text: &str, indent: &str) {
        let wrapped = self.wrap(text, indent);
        self.out(wrapped);
    }

    /// Печатает слова с переносом, выбирая стиль каждого слова
    /// (`out_row_aligned_max_width_by_entry`). После каждого слова ставится
    /// пробел, как в testssl.sh.
    pub fn out_words(&mut self, text: &str, indent: &str, style: impl Fn(&str) -> Style) {
        let wrapped = self.wrap(text, indent);
        for (index, line) in wrapped.split('\n').enumerate() {
            if index > 0 {
                self.out("\n");
                self.out(indent);
            }
            for word in line.split_whitespace() {
                self.pr(style(word), word);
                self.out(" ");
            }
        }
    }

    /// Текст в колонке фиксированной ширины плюс один пробел.
    pub fn fixed(&mut self, style: Style, text: &str, width: usize) {
        self.pr(style, text);
        self.out(" ".repeat((width + 1).saturating_sub(text.chars().count())));
    }
}

/// Перенос по словам. Поведение повторяет `out_row_aligned_max_width`:
/// ширина считается вместе с отступом, слово длиннее строки не режется.
#[must_use]
pub fn wrap(text: &str, indent: &str, width: usize) -> String {
    let max = width.saturating_sub(indent.chars().count()).max(1);
    let mut rest: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut first = true;
    loop {
        let len = rest.len();
        let cut = if len < max {
            len
        } else {
            let line = rest.get(..max).unwrap_or(&rest);
            match line.iter().rposition(|c| *c == ' ') {
                Some(pos) => pos,
                None => rest.iter().position(|c| *c == ' ').unwrap_or(len),
            }
        };
        if !first {
            out.push('\n');
            out.push_str(indent);
        }
        out.extend(rest.iter().take(cut));
        first = false;
        if cut >= len || cut + 1 >= len {
            return out;
        }
        rest = rest.split_off(cut + 1);
    }
}

/// Строка для файлов: без управляющих символов, цветов и двойных кавычек.
/// Повторяет цепочку `strip_quote | newline_to_spaces | strip_lf`.
#[must_use]
pub fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' if chars.peek() == Some(&'[') => {
                chars.next();
                while let Some(next) = chars.next_if(|n| n.is_ascii_digit() || *n == ';') {
                    let _ = next;
                }
                let _ = chars.next_if(char::is_ascii_alphabetic);
            }
            '"' => out.push('\''),
            '\n' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim_matches(' ').to_owned()
}

/// Как показывать цвета.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paint {
    /// Уровень `--color`: 0 без escape-последовательностей, 1 ч/б, 2 и 3 цвет.
    pub color: u8,
    /// Палитра для дальтоников (`--colorblind`).
    pub colorblind: bool,
}

/// Текст для терминала.
#[must_use]
pub fn to_ansi(spans: &[Span], paint: Paint) -> String {
    let mut out = String::new();
    for span in spans {
        match span.style.ansi(paint.color, paint.colorblind) {
            Some("") => {
                let _ = write!(out, "{}\u{1b}[m", span.text);
            }
            Some(code) => {
                let _ = write!(out, "\u{1b}[{code}m{}\u{1b}[m", span.text);
            }
            None => out.push_str(&span.text),
        }
    }
    out
}

/// Фрагмент HTML, как пишет `--htmlfile`.
#[must_use]
pub fn to_html(spans: &[Span], paint: Paint) -> String {
    let mut out = String::new();
    for span in spans {
        let text = html_escape(&span.text);
        let _ = match span.style {
            Style::Italic if paint.color > 0 => write!(out, "<i>{text}</i>"),
            Style::Strike if paint.color > 0 => write!(out, "<strike>{text}</strike>"),
            Style::Underline if paint.color > 0 => write!(out, "<u>{text}</u>"),
            Style::Warning | Style::Magenta if paint.color == 1 => write!(out, "<u>{text}</u>"),
            Style::Url => write!(
                out,
                "<a href=\"{text}\" style=\"color:black;text-decoration:none;\">{text}</a>"
            ),
            Style::BoldUrl => {
                write!(
                    out,
                    "<a href=\"{text}\" style=\"font-weight:bold;color:black;text-decoration:none;\">{text}</a>"
                )
            }
            style => match style.css(paint.color, paint.colorblind) {
                Some(css) => write!(out, "<span style=\"{css}\">{text}</span>"),
                None => write!(out, "{text}"),
            },
        };
    }
    out
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_like_testssl() {
        let text = "aaa bbb ccc ddd";
        assert_eq!(wrap(text, "  ", 9), "aaa\n  bbb\n  ccc\n  ddd");
        assert_eq!(wrap(text, "  ", 80), text);
        assert_eq!(wrap("one", "", 2), "one");
        assert_eq!(wrap("longword x", "", 4), "longword\nx");
        assert_eq!(wrap("", "  ", 10), "");
    }

    #[test]
    fn cleans_quotes_and_controls() {
        assert_eq!(clean("\"a\"\nb\u{1b}[1;31mc\u{1b}[m\r"), "'a' bc");
    }

    #[test]
    fn severity_threshold_keeps_warnings() {
        assert!(Sev::Warn.shown(Sev::Critical));
        assert!(Sev::Fatal.shown(Sev::Critical));
        assert!(!Sev::Medium.shown(Sev::High));
        assert!(Sev::Critical.shown(Sev::High));
    }

    #[test]
    fn renders_ansi_and_html() {
        let mut report = Report::default();
        report.bold(" SSLv2 ");
        report.prln(Style::Best, "not offered (OK)");
        let color = Paint {
            color: 2,
            colorblind: false,
        };
        assert_eq!(
            to_ansi(report.spans(), color),
            "\u{1b}[1m SSLv2 \u{1b}[m\u{1b}[1;32mnot offered (OK)\u{1b}[m\n"
        );
        assert_eq!(
            to_ansi(
                report.spans(),
                Paint {
                    color: 0,
                    colorblind: false
                }
            ),
            " SSLv2 not offered (OK)\n"
        );
        assert_eq!(
            to_html(report.spans(), color),
            "<span style=\"font-weight:bold;\"> SSLv2 </span><span style=\"color:#008817;font-weight:bold;\">not offered (OK)</span>\n"
        );
    }

    #[test]
    fn drain_returns_only_new_text() {
        let mut report = Report::default();
        report.out("a");
        assert_eq!(report.drain().len(), 1);
        report.out("b");
        let fresh = report.drain();
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].text, "b");
        assert!(report.drain().is_empty());
    }
}
