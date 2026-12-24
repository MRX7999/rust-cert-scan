//! Категории шифров, порядок предпочтений сервера и перебор отдельных
//! наборов (`-s`, `-P`, `-e`, `-E`, `-x`).

use std::sync::atomic::Ordering;

use net::Starttls;

use crate::ctx::{Ctx, Proto, join_all};
use crate::data::{self, Cipher};
use crate::opts::{Check, Mapping};
use crate::report::{Report, Sev, Style};
use crate::tls::client::Attempt;

/// Категория раздела «cipher categories».
struct Category {
    title: &'static str,
    id: &'static str,
    /// Насколько плохо предлагать такие наборы: 1 критично, 7 обязательно.
    level: u8,
    cwe: &'static str,
    codes: &'static str,
    ssl2: &'static [u32],
}

const CATEGORIES: [Category; 8] = [
    Category {
        title: " NULL ciphers (no encryption)                    ",
        id: "NULL",
        level: 1,
        cwe: "CWE-327",
        codes: "c010c006c015c00bc001c03bc03ac03900b900b800b500b4002e002d00b100b0002c003b00020001\
                00820083c0b4c0b5ff87",
        ssl2: &[0xff_8010, 0],
    },
    Category {
        title: " Anonymous NULL Ciphers (no authentication)      ",
        id: "aNULL",
        level: 1,
        cwe: "CWE-327",
        codes: "c01900a7006d003a00c50089c047c05bc085c01800a6006c003400bf009b0046c046c05ac084c016\
                0018c017001b001a00190017c015",
        ssl2: &[0xff_8010],
    },
    Category {
        title: " Export ciphers (w/o ADH+NULL)                   ",
        id: "EXPORT",
        level: 1,
        cwe: "CWE-327",
        codes: "0063006200610065006400600014001100190008000600270026002a0029000b000e001700030028\
                002b",
        ssl2: &[0x04_0080, 0x02_0080, 0],
    },
    Category {
        title: " LOW: 64 Bit + DES, RC[2,4], MD5 (w/o export)    ",
        id: "LOW",
        level: 2,
        cwe: "CWE-327",
        codes: "000400050009000c000f00120015001e00200022002300240025 0066008a008e0092c002c007c00c\
                c011c033ff00fefeffe1",
        ssl2: &[
            0x01_0080, 0x03_0080, 0x05_0080, 0x06_0040, 0x06_0140, 0x07_00c0, 0x08_0080, 0xff_8000,
        ],
    },
    Category {
        title: " Triple DES Ciphers / IDEA                       ",
        id: "3DES_IDEA",
        level: 3,
        cwe: "CWE-310",
        codes: "0007000a000d001000130016001f0021008b008f0093c003c008c00dc012c01ac01bc01cc034feff\
                ffe0",
        ssl2: &[0x07_01c0],
    },
    Category {
        title: " Obsoleted CBC ciphers (AES, ARIA etc.)          ",
        id: "OBSOLETED",
        level: 4,
        cwe: "CWE-310",
        codes: "002f00300031003200330035003600370038003900 3c003d003e003f004000410042004300440045\
                006700680069006a006b00840085008600870088008c008d009000910094009500960097009800 99\
                009a00ae00af00b200b300b600b700ba00bb00bc00bd00be00c000c100c200c300c4c004c005c009\
                c00ac00ec00fc013c014c01dc01ec01fc020c021c022c023c024c025c026c027c028c029c02ac035\
                c036c037c038c03cc03dc03ec03fc040c041c042c043c044c045c048c049c04ac04bc04cc04dc04e\
                c04fc066c067c068c069c070c071c072c073c074c075c076c077c078c079c094c095c096c097c098\
                c099c09ac09bc064c06500800081ff01ff02ff03ff85",
        ssl2: &[],
    },
    Category {
        title: " Strong encryption (AEAD ciphers) with no FS     ",
        id: "STRONG_NOFS",
        level: 6,
        cwe: "",
        codes: "009c009d00a000a100a400a500a800a900ac00adc02dc02ec031c032c050c051c054c055c058c059\
                c05ec05fc062c063c06ac06bc06ec06fc07ac07bc07ec07fc082c083c088c089c08cc08dc08ec08f\
                c092c093c09cc09dc0a0c0a1c0a4c0a5c0a8c0a9ccabccae",
        ssl2: &[],
    },
    Category {
        title: " Forward Secrecy strong encryption (AEAD ciphers)",
        id: "STRONG_FS",
        level: 7,
        cwe: "",
        codes: "009e009f00a200a300aa00ab1301130213031304130516b716b816b916bac02bc02cc02fc030c052\
                c053c056c057c05cc05dc060c061c06cc06dc07cc07dc080c081c086c087c08ac08bc090c091c09e\
                c09fc0a2c0a3c0a6c0a7c0aac0abc0acc0adc0aec0afcc13cc14cc15cca8cca9ccaaccacccad",
        ssl2: &[],
    },
];

/// Сколько редких шифров в конце списка OBSOLETED пропускается, если сервер
/// не переносит больше 128 шифров.
const RARE: usize = 8;

/// Раздел о категориях шифров (`run_cipherlists`).
pub async fn categories(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    r.out("\n");
    r.headline(" Testing cipher categories ");
    r.out("\n\n");
    let offered = join_all(CATEGORIES.iter().map(|category| category.offered(ctx))).await;
    let broken = ctx.foreign.load(Ordering::Relaxed);
    for (category, offered) in CATEGORIES.iter().zip(offered) {
        if broken && !offered {
            category.inconclusive(&mut r, ctx.ep.starttls);
        } else {
            category.print(&mut r, offered);
        }
    }
    r.out("\n");
    r
}

impl Category {
    async fn offered(&self, ctx: &Ctx) -> bool {
        let mut codes = data::codes(self.codes);
        if ctx.facts.size_limit_bug && self.id == "OBSOLETED" {
            codes.truncate(codes.len().saturating_sub(RARE));
        }
        for proto in ctx.facts.offered() {
            if ctx.accepts(proto, &codes).await {
                return true;
            }
        }
        ctx.facts
            .ssl2
            .ciphers()
            .iter()
            .any(|code| self.ssl2.contains(code))
    }

    /// Сервер выбирает шифры, которых ему не предлагали: отказ ничего не
    /// значит.
    fn inconclusive(&self, r: &mut Report, starttls: Option<Starttls>) {
        let reason = if starttls == Some(Starttls::Mysql) {
            " due to MySQL Community Edition (yaSSL) bug"
        } else {
            ""
        };
        r.bold(format!("{}  ", self.title));
        r.prln(
            Style::Warning,
            format!("SERVER_ERROR: test inconclusive{reason}."),
        );
        r.fileout_cve(
            format!("cipherlist_{}", self.id),
            Sev::Warn,
            format!("SERVER_ERROR, test inconclusive{reason}."),
            "",
            self.cwe,
            "",
        );
    }

    fn print(&self, r: &mut Report, offered: bool) {
        let (style, text, severity) = match (self.level, offered) {
            (1, true) => (Style::Critical, "offered (NOT ok)", Sev::Critical),
            (1, false) => (Style::Best, "not offered (OK)", Sev::Ok),
            (2, true) => (Style::High, "offered (NOT ok)", Sev::High),
            (2, false) => (Style::Good, "not offered (OK)", Sev::Ok),
            (3, true) => (Style::Medium, "offered", Sev::Medium),
            (4, true) => (Style::Low, "offered", Sev::Low),
            (6, true) => (Style::Good, "offered (OK)", Sev::Ok),
            (7, true) => (Style::Best, "offered (OK)", Sev::Ok),
            (7, false) => (Style::Medium, "not offered", Sev::Medium),
            _ => (Style::Plain, "not offered", Sev::Info),
        };
        r.bold(format!("{}  ", self.title));
        r.prln(style, text);
        let finding = if offered { "offered" } else { "not offered" };
        r.fileout_cve(
            format!("cipherlist_{}", self.id),
            severity,
            finding,
            "",
            self.cwe,
            "",
        );
        if offered && self.id == "EXPORT" {
            r.grade.cap('F', "Export suite offered");
        }
    }
}

/// Шапка таблицы шифров (`neat_header`).
pub fn header(r: &mut Report, names: Mapping) {
    let (title, other, line, more) = if names.prefers_rfc() {
        (
            "Hexcode  Cipher Suite Name (IANA/RFC)                      KeyExch.   Encryption  Bits",
            "     Cipher Suite Name (OpenSSL)",
            90,
            39,
        )
    } else {
        (
            "Hexcode  Cipher Suite Name (OpenSSL)       KeyExch.   Encryption  Bits",
            "     Cipher Suite Name (IANA/RFC)",
            74,
            51,
        )
    };
    let both = matches!(names, Mapping::OpenSsl | Mapping::Rfc);
    r.outln(format!("{title}{}", if both { other } else { "" }));
    r.outln("-".repeat(line + if both { more } else { 0 }));
}

/// Строка таблицы шифров (`neat_list`).
pub struct Row {
    /// Набор.
    pub cipher: &'static Cipher,
    /// Обмен ключами с длиной.
    pub kx: String,
    /// Какие имена показывать.
    pub names: Mapping,
}

impl Row {
    fn rfc(&self) -> &'static str {
        if self.cipher.rfc == "-" {
            ""
        } else {
            self.cipher.rfc
        }
    }

    /// Шифр и длина ключа.
    fn strength(&self) -> (String, String) {
        let enc = match self.cipher.enc {
            "ChaCha20-Poly1305" => "CHACHA20(256)",
            "GOST-28178-89-CNT" => "GOST(256)",
            other => other,
        };
        let bits = enc
            .split_once('(')
            .map_or(enc, |(_, bits)| bits)
            .replace(')', "");
        let name = enc
            .split('(')
            .next()
            .unwrap_or(enc)
            .replace("POLY1305", "")
            .replace('/', "");
        (
            name,
            if self.cipher.export {
                format!("{bits},exp")
            } else {
                bits
            },
        )
    }

    /// Первая и вторая колонки с именами, их ширина.
    fn columns(&self) -> ((&'static str, usize), Option<(&'static str, usize)>) {
        let (rfc, openssl) = ((self.rfc(), 49), (self.cipher.openssl, 33));
        match self.names {
            Mapping::OpenSsl => (openssl, Some(rfc)),
            Mapping::OpenSslOnly => (openssl, None),
            Mapping::Rfc => (rfc, Some(openssl)),
            Mapping::RfcOnly => (rfc, None),
        }
    }

    /// Строка для файла.
    #[must_use]
    pub fn text(&self) -> String {
        let ((first, width), second) = self.columns();
        let (enc, bits) = self.strength();
        let mut line = format!(
            " {:<7} {first:<width$} {:<10} {enc:<12}{bits:<8}",
            self.cipher.label(),
            self.kx
        );
        if let Some((name, width)) = second {
            line += &format!(" {name:<width$}  ");
        }
        line
    }

    /// Печатает строку набора, который предлагает сервер.
    pub fn print(&self, r: &mut Report, color: u8) {
        r.grade.cipher_strength(self.cipher.bits().unwrap_or(0));
        let ((first, width), second) = self.columns();
        let (enc, bits) = self.strength();
        let quality = if color > 2 {
            Style::quality(self.cipher.quality())
        } else {
            Style::Plain
        };
        r.out(format!(" {:<7} ", self.cipher.label()));
        r.fixed(quality, first, width);
        match self.kx.split_once(' ') {
            Some((family, size)) => {
                r.out(family);
                let size_bits = size.parse().unwrap_or(0);
                let style = if family == "ECDH" {
                    Style::ecdh(size_bits)
                } else {
                    Style::dh(size_bits)
                };
                r.pr(style, format!(" {size}"));
            }
            None => r.out(&self.kx),
        }
        r.out(" ".repeat(10usize.saturating_sub(self.kx.len())));
        r.out(format!(" {enc:<12}{bits:<8} "));
        if let Some((name, width)) = second {
            r.pr(quality, name);
            r.out(" ".repeat(width.saturating_sub(name.len()) + 2));
        }
    }
}

/// Строка таблицы вместе с находкой. `found` пуст, если набор не
/// предлагается, а показать его просит `--show-each`.
fn entry(r: &mut Report, ctx: &Ctx, id: String, prefix: &str, row: &Row, found: bool, sev: Sev) {
    let mut note = "";
    if found {
        row.print(r, ctx.opts.color);
    } else {
        r.pr(Style::Deemph, row.text());
    }
    if ctx.opts.show_each {
        note = if found { "available" } else { "not a/v" };
        r.pr(if found { Style::Cyan } else { Style::Deemph }, note);
    }
    r.out("\n");
    r.fileout(id, sev, format!("{prefix}{} {note}", row.text()));
}

/// Прочерк вместо таблицы. testssl.sh печатает его с пробелом в конце, если
/// заранее знает, что версии нет, а без `-p` старые версии он не проверяет.
fn dash(r: &mut Report, ctx: &Ctx, proto: Proto) {
    let known = ctx.opts.runs(Check::Protocols)
        || !matches!(proto, Proto::Ssl3 | Proto::Tls10 | Proto::Tls11);
    r.out(if known { "\n - \n" } else { "\n -\n" });
}

/// Имена наборов через пробел для сводной находки.
fn joined(names: impl IntoIterator<Item = &'static str>) -> String {
    names.into_iter().map(|name| format!("{name} ")).collect()
}

/// Наборы одной версии по убыванию стойкости (`ciphers_by_strength`).
/// `known` означает, что порядок сервера выяснен и его нет; `level`
/// накапливает худший уровень находки о порядке.
async fn by_strength(ctx: &Ctx, r: &mut Report, proto: Proto, order: Option<(bool, &mut u8)>) {
    let names = ctx.opts.mapping;
    let mut rows: Vec<(Row, bool)> = Vec::new();
    if proto == Proto::Ssl2 {
        if !ctx.facts.offers(proto) {
            dash(r, ctx, proto);
            return;
        }
        let offered = ctx.facts.ssl2.ciphers();
        for cipher in data::ciphers().iter().filter(|c| c.is_ssl2()) {
            let row = Row {
                cipher,
                kx: cipher.kx.to_owned(),
                names,
            };
            rows.push((row, offered.contains(&cipher.code)));
        }
        if offered.is_empty() {
            r.out("\n protocol supported with no cipher \n");
        }
    } else {
        if !ctx.facts.offers(proto) {
            dash(r, ctx, proto);
            return;
        }
        let found = ctx.found(proto).await;
        for cipher in data::ciphers().iter().filter(|c| c.fits(proto.version())) {
            let hit = found.iter().find(|f| f.cipher.code == cipher.code);
            let kx = hit.map_or_else(|| cipher.kx.to_owned(), |f| f.kx());
            rows.push((Row { cipher, kx, names }, hit.is_some()));
        }
    }
    let supported = rows.iter().any(|(_, found)| *found);
    match order {
        Some((false, _)) if supported => r.outln(" (listed by strength)"),
        Some((true, level)) if supported => {
            let offered = rows.iter().filter(|(_, found)| *found);
            let quality: Vec<u8> = offered.map(|(row, _)| row.cipher.quality()).collect();
            let rating = spread(&quality);
            *level = rating.min(*level);
            let (style, severity) = order_level(rating);
            r.prln(style, " (no server order, thus listed by strength)");
            let id = format!("cipher_order-{}", proto.id());
            r.fileout(id, severity, "NOT a cipher order configured");
        }
        _ if supported || proto != Proto::Ssl2 => r.out("\n"),
        _ => {}
    }
    for (row, found) in rows
        .iter()
        .filter(|(_, found)| *found || ctx.opts.show_each)
    {
        let id = format!("cipher-{}_{}", proto.id(), row.cipher.label());
        let severity = row.cipher.severity();
        entry(
            r,
            ctx,
            id,
            &format!("{}  ", proto.name()),
            row,
            *found,
            severity,
        );
    }
    if !supported && proto != Proto::Ssl2 {
        r.outln(" -");
    }
    let rfc = names.prefers_rfc();
    let list = joined(rows.iter().filter(|(_, found)| *found).map(|(row, _)| {
        if rfc && row.cipher.rfc != "-" {
            row.cipher.rfc
        } else {
            row.cipher.openssl
        }
    }));
    if !list.is_empty() {
        r.fileout(
            format!("supportedciphers_{}", proto.name().replace('.', "_")),
            Sev::Info,
            list,
        );
    }
}

/// Насколько плохо, что клиент может выбрать любой из наборов: разброс
/// качества от лучшего к худшему, 5 — разницы нет.
fn spread(quality: &[u8]) -> u8 {
    let worst = quality.iter().copied().min().unwrap_or(8);
    let best = quality.iter().copied().max().unwrap_or(0);
    match best {
        _ if worst == best => 5,
        3 | 5..=7 => worst.min(5),
        4 if worst == 3 => 4,
        4 => worst,
        2 => 2,
        _ => 5,
    }
}

/// Стиль и уровень находки об отсутствии порядка.
const fn order_level(rating: u8) -> (Style, Sev) {
    match rating {
        1 => (Style::Critical, Sev::Critical),
        2 => (Style::High, Sev::High),
        3 => (Style::Medium, Sev::Medium),
        4 => (Style::Low, Sev::Low),
        _ => (Style::Plain, Sev::Info),
    }
}

/// Наборы одной версии в порядке предпочтения сервера
/// (`cipher_pref_check`).
async fn by_preference(ctx: &Ctx, r: &mut Report, proto: Proto) {
    let order = ctx.ordered(proto).await;
    let first = order.iter().position(|f| !f.cipher.is_chacha());
    let next = first.and_then(|at| order.iter().skip(at).find(|f| f.cipher.is_chacha()));
    let mut prioritized = None;
    if let (Some(at), Some(chacha)) = (first, next)
        && let Some(first) = order.get(at)
    {
        let list = [chacha.cipher.short(), first.cipher.short(), 0x00ff];
        let answer = ctx.try_ciphers(proto.version(), &list).await;
        prioritized = Some(
            answer
                .reply
                .is_some_and(|reply| reply.cipher == chacha.cipher.short()),
        );
    }
    let id = format!("cipher_order-{}", proto.id());
    if order.is_empty() {
        r.out("\n -\n");
        return;
    }
    if prioritized == Some(true) {
        let text = "server -- server prioritizes ChaCha ciphers when preferred by clients";
        r.outln(format!(
            " ({})",
            text.replace("server --", "server order --")
        ));
        r.fileout(id, Sev::Ok, text);
    } else {
        r.outln(" (server order)");
        r.fileout(id, Sev::Ok, "server");
    }
    for found in order {
        let row = Row {
            cipher: found.cipher,
            kx: found.kx(),
            names: ctx.opts.mapping,
        };
        let id = format!("cipher-{}_{}", proto.id(), row.cipher.label());
        row.print(r, ctx.opts.color);
        r.out("\n");
        r.fileout(
            id,
            row.cipher.severity(),
            format!("{}  {}", proto.name(), row.text()),
        );
    }
    let name = proto.name().replace('.', "_");
    let rfc = ctx.opts.mapping.prefers_rfc();
    let list = joined(order.iter().map(|f| f.cipher.name(rfc)));
    r.fileout(format!("cipherorder_{name}"), Sev::Info, list);
    if let Some(prioritized) = prioritized {
        r.fileout(
            format!("prioritize_chacha_{name}"),
            Sev::Info,
            prioritized.to_string(),
        );
    }
}

/// Списки для проверки порядка: прямой, обратный получается разворотом.
const FORWARD: &str = "DHE-RSA-SEED-SHA:SEED-SHA:DES-CBC3-SHA:RC4-MD5:DES-CBC-SHA:RC4-SHA:\
AES128-SHA:AES128-SHA256:AES256-SHA:ECDHE-RSA-AES128-SHA:DHE-RSA-AES128-SHA:DHE-RSA-AES256-SHA:\
ECDH-RSA-DES-CBC3-SHA:ECDH-RSA-AES128-SHA:ECDH-RSA-AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384:\
DHE-RSA-AES128-SHA256:DHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-SHA256:\
ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES256-SHA:\
DHE-DSS-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:\
AES256-SHA256:ECDHE-RSA-DES-CBC3-SHA:ECDHE-RSA-AES128-SHA256:AES256-GCM-SHA384:AES128-GCM-SHA256:\
DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA256:ADH-AES256-GCM-SHA384:AECDH-AES128-SHA:\
ECDHE-RSA-RC4-SHA:ECDHE-ECDSA-AES128-SHA";

const MIXED_13: &str = "c02c c030 009f cca9 cca8 ccaa c02b c02f 009a 0096 009e c024 c028 006b c023 \
c027 0067 c00a c014 0039 c009 c013 0033 009d 009c 1302 1303 1301 1304 1305 c0b4 c0b5 003d 003c \
0035 002f 00ff";

/// Выбранный набор и версия, если сервер ответил.
fn chosen(answer: &Attempt) -> Option<(u16, u16)> {
    answer
        .reply
        .as_ref()
        .filter(|_| answer.answered())
        .map(|r| (r.cipher, r.version))
}

/// Раздел о порядке шифров (`run_server_preference`).
pub async fn preference(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    r.out("\n");
    r.headline(" Testing server's cipher preferences ");
    r.out("\n\n");
    let facts = &ctx.facts;
    let default = data::list("OPENSSL_DEFAULT");
    let mut first = None;
    if facts.offers(Proto::Tls13) {
        first = chosen(&ctx.try_ciphers(0x0304, &data::codes(MIXED_13)).await);
    }
    if first.is_none() {
        first = chosen(&ctx.try_ciphers(0x0303, default).await);
    }
    if first.is_none()
        && let Some(best) = facts.best()
    {
        first = chosen(&ctx.try_ciphers(best.version().min(0x0303), default).await);
    }
    if first.is_none() {
        r.pr(Style::Warning, "Handshake error!");
    }
    let is_13 = first.is_some_and(|(_, version)| version == 0x0304);
    let mut order_13 = false;
    if is_13 {
        let mut list = vec![0xc0b5, 0xc0b4, 0x1305, 0x1304, 0x1303, 0x1302, 0x1301];
        let mut reverse: Vec<u16> = vec![0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0xc0b4, 0xc0b5];
        list.push(0x00ff);
        reverse.push(0x00ff);
        let (one, two) = tokio::join!(
            ctx.try_ciphers(0x0304, &list),
            ctx.try_ciphers(0x0304, &reverse)
        );
        order_13 = chosen(&one).is_some() && chosen(&one) == chosen(&two);
    }
    let older = [Proto::Ssl3, Proto::Tls10, Proto::Tls11, Proto::Tls12]
        .iter()
        .any(|p| facts.offers(*p));
    let mut order = false;
    let mut last = None;
    let mut lost = false;
    if older {
        let mut list: Vec<u16> = FORWARD
            .split(':')
            .filter_map(data::by_openssl)
            .map(Cipher::short)
            .collect();
        list.push(0x00ff);
        let one = chosen(&ctx.try_ciphers(0x0303, &list).await);
        list.pop();
        list.reverse();
        list.push(0x00ff);
        if one.is_none() {
            r.pr(
                Style::Warning,
                "no matching cipher in this list found (pls report this): ",
            );
            r.outln(format!("{FORWARD}  . "));
            let text = "Could not determine server cipher order, no matching cipher in list found (pls report this): ";
            r.fileout("cipher_order", Sev::Warn, format!("{text}{FORWARD}"));
            lost = true;
        } else {
            last = chosen(&ctx.try_ciphers(0x0303, &list).await);
            order = last.is_some_and(|two| one.is_some_and(|one| one.0 == two.0));
        }
    } else {
        order = order_13;
    }
    let mut level = 5;
    header(&mut r, ctx.opts.mapping);
    let parts = join_all(Proto::ALL.into_iter().map(|proto| async move {
        let mut part = Report::default();
        let mut level = 5;
        part.pr(Style::Underline, proto.name());
        if !facts.offers(proto) {
            dash(&mut part, ctx, proto);
        } else if proto == Proto::Ssl2
            || !(if proto == Proto::Tls13 {
                order_13
            } else {
                order
            })
        {
            let known = last.is_some() && proto != Proto::Ssl2;
            by_strength(ctx, &mut part, proto, Some((known, &mut level))).await;
        } else {
            by_preference(ctx, &mut part, proto).await;
        }
        (part, level)
    }))
    .await;
    for (part, rating) in parts {
        r.append(part);
        level = level.min(rating);
    }
    r.out("\n");
    let only_13 = facts.only(Proto::Tls13);
    verdict(
        &mut r,
        &Order {
            only_13,
            is_13,
            order,
            order_13,
            known: last.is_some(),
            level,
        },
    );
    r.out("\n");
    // Обрыв при поиске порядка обнуляет сравнение, как в testssl.sh.
    let same = is_13 || lost || last.map_or(only_13, |last| first.is_some_and(|f| f.0 == last.0));
    if !same {
        r.pr(
            Style::Warning,
            " -- inconclusive test, matching cipher in list missing",
        );
        r.outln(", better see above");
    } else if !order && !order_13 && (only_13 || last.is_some()) {
        r.outln(" (limited sense as client will pick)");
    } else {
        r.out("\n");
    }
    r
}

/// Что известно о порядке шифров.
struct Order {
    only_13: bool,
    is_13: bool,
    order: bool,
    order_13: bool,
    known: bool,
    level: u8,
}

/// Строка «Has server cipher order?».
fn verdict(r: &mut Report, o: &Order) {
    let id = "cipher_order";
    r.bold(" Has server cipher order?     ");
    let (style, severity) = order_level(o.level);
    let info = severity == Sev::Info;
    if o.only_13 && !o.order_13 {
        r.pr(style, "no (TLS 1.3 only)");
        r.fileout(
            id,
            severity,
            "not a server cipher order for TLS 1.3 configured",
        );
    } else if !o.only_13 && !o.known {
        r.pr(Style::Warning, "unable to determine");
    } else if !o.order && !o.order_13 {
        r.pr(style, if info { "no" } else { "no (NOT ok)" });
        r.fileout(id, severity, "NOT a server cipher order configured");
    } else if o.order && !o.order_13 && o.is_13 {
        let text = "server -- TLS 1.3 client determined";
        if info {
            r.pr(Style::Good, "yes (OK)");
            r.out(" -- only for < TLS 1.3");
            r.fileout(id, Sev::Ok, text);
        } else {
            r.pr(style, "only for < TLS 1.3");
            r.fileout(id, severity, text);
        }
    } else if !o.order {
        if info {
            r.out("only for TLS 1.3");
        } else {
            r.pr(style, "no (NOT ok)");
            r.out(" -- only for TLS 1.3");
        }
        r.fileout(id, severity, "server -- < TLS 1.3 client determined");
    } else if o.order_13 && o.only_13 {
        r.out("yes (TLS 1.3 only)");
        r.fileout(id, Sev::Info, "server (TLS 1.3)");
    } else {
        r.pr(Style::Best, "yes (OK)");
        if o.order_13 {
            r.out(" -- TLS 1.3 and below");
        }
        r.fileout(id, Sev::Ok, "server");
    }
}

/// Все наборы по версиям протокола (`run_cipher_per_proto`, `-E`).
pub async fn per_protocol(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    r.out("\n");
    r.headline(
        " Testing ciphers per protocol via OpenSSL plus sockets against the server, ordered by encryption strength ",
    );
    r.out("\n\n");
    header(&mut r, ctx.opts.mapping);
    let parts = join_all(Proto::ALL.into_iter().map(|proto| async move {
        let mut part = Report::default();
        part.pr(Style::Underline, proto.name());
        by_strength(ctx, &mut part, proto, None).await;
        part
    }))
    .await;
    for part in parts {
        r.append(part);
    }
    r
}

/// Каждый набор из таблицы (`run_allciphers`, `-e`).
pub async fn each(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    let all = data::ciphers();
    r.out("\n");
    r.headline(format!(
        " Testing {} ciphers via OpenSSL plus sockets against the server, ordered by encryption strength ",
        all.len()
    ));
    r.out("\n\n");
    header(&mut r, ctx.opts.mapping);
    let protos: Vec<_> = Proto::ALL
        .into_iter()
        .rev()
        .filter(|p| *p != Proto::Ssl2)
        .collect();
    let found = join_all(protos.iter().map(|proto| ctx.found(*proto))).await;
    rows(&mut r, ctx, all.iter(), &found);
    r.out("\n");
    r
}

/// Строки `-e` и `-x`: набор показывается один раз по самой новой версии, в
/// которой он нашёлся.
fn rows(
    r: &mut Report,
    ctx: &Ctx,
    ciphers: impl Iterator<Item = &'static Cipher>,
    found: &[&[crate::ctx::Found]],
) {
    for cipher in ciphers {
        let hit = found
            .iter()
            .flat_map(|part| part.iter())
            .find(|f| f.cipher.code == cipher.code);
        let offered =
            hit.is_some() || cipher.is_ssl2() && ctx.facts.ssl2.ciphers().contains(&cipher.code);
        if offered || ctx.opts.show_each {
            let kx = hit.map_or_else(|| cipher.kx.to_owned(), |f| f.kx());
            let row = Row {
                cipher,
                kx,
                names: ctx.opts.mapping,
            };
            entry(
                r,
                ctx,
                format!("cipher_{}", cipher.label()),
                "",
                &row,
                offered,
                Sev::Info,
            );
        }
    }
}

/// Наборы, подходящие под образец (`run_cipher_match`, `-x`). Несколько
/// образцов разделяются пробелами, запятая считается частью образца.
pub async fn matching(ctx: &Ctx, pattern: &str) -> Report {
    let mut r = Report::default();
    let is_number = |arg: &str| !arg.is_empty() && arg.chars().all(|c| c.is_ascii_hexdigit());
    let first = pattern.split_whitespace().next().unwrap_or_default();
    r.headline(" Testing ciphers with ");
    r.headline(if is_number(first) {
        format!("matching number pattern \"{first}\" ")
    } else {
        format!("word pattern \"{first}\" (ignore case) ")
    });
    r.out("\n\n");
    header(&mut r, ctx.opts.mapping);
    for arg in pattern.split_whitespace() {
        let needle = arg.to_lowercase();
        let fits = |cipher: &'static Cipher| {
            let row = Row {
                cipher,
                kx: cipher.kx.to_owned(),
                names: ctx.opts.mapping,
            };
            let text = row.text().to_lowercase();
            if is_number(arg) {
                text.contains(&needle)
            } else {
                has_word(&text, &needle)
            }
        };
        let picked: Vec<_> = data::ciphers().iter().filter(|c| fits(c)).collect();
        let found = join_all(
            ctx.facts
                .offered()
                .map(|proto| ctx.pick(proto, |c| picked.iter().any(|p| p.code == c.code))),
        )
        .await;
        let found: Vec<_> = found.iter().map(Vec::as_slice).collect();
        rows(&mut r, ctx, picked.into_iter(), &found);
    }
    r.out("\n");
    r
}

/// Есть ли в тексте слово целиком (`grep -w`).
#[must_use]
pub fn has_word(text: &str, word: &str) -> bool {
    let inside = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text.get(..at).and_then(|t| t.chars().next_back());
        let after = text.get(at + word.len()..).and_then(|t| t.chars().next());
        !before.is_some_and(inside) && !after.is_some_and(inside)
    })
}
