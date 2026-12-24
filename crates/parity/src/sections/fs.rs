//! Прямая секретность: шифры, KEM, кривые, группы DH и алгоритмы подписи
//! (`run_fs`).

use crate::ctx::{Ctx, Found, Proto, join_all};
use crate::data::{self, Cipher};
use crate::report::{Report, Sev, Style};
use crate::sections::ciphers::{Row, header};
use crate::tls::client::{Depth, TempKey, attempt};
use crate::tls::hello::{groups, sigalgs as sigalgs_ext};

/// Группа из списка testssl.sh.
pub struct Curve {
    /// Код группы.
    pub code: u16,
    /// Имя OpenSSL, как в отчёте.
    pub name: &'static str,
    bits: u32,
    /// В TLS 1.3 не предлагается.
    deprecated: bool,
}

const fn curve(code: u16, name: &'static str, bits: u32, deprecated: bool) -> Curve {
    Curve {
        code,
        name,
        bits,
        deprecated,
    }
}

/// Кривые и KEM в порядке testssl.sh.
pub const CURVES: [Curve; 40] = [
    curve(0x01, "sect163k1", 163, true),
    curve(0x02, "sect163r1", 162, true),
    curve(0x03, "sect163r2", 163, true),
    curve(0x04, "sect193r1", 193, true),
    curve(0x05, "sect193r2", 193, true),
    curve(0x06, "sect233k1", 232, true),
    curve(0x07, "sect233r1", 233, true),
    curve(0x08, "sect239k1", 238, true),
    curve(0x09, "sect283k1", 281, true),
    curve(0x0a, "sect283r1", 282, true),
    curve(0x0b, "sect409k1", 407, true),
    curve(0x0c, "sect409r1", 409, true),
    curve(0x0d, "sect571k1", 570, true),
    curve(0x0e, "sect571r1", 570, true),
    curve(0x0f, "secp160k1", 161, true),
    curve(0x10, "secp160r1", 161, true),
    curve(0x11, "secp160r2", 161, true),
    curve(0x12, "secp192k1", 192, true),
    curve(0x13, "prime192v1", 192, true),
    curve(0x14, "secp224k1", 225, true),
    curve(0x15, "secp224r1", 224, true),
    curve(0x16, "secp256k1", 256, true),
    curve(0x17, "prime256v1", 256, false),
    curve(0x18, "secp384r1", 384, false),
    curve(0x19, "secp521r1", 521, false),
    curve(0x1a, "brainpoolP256r1", 256, true),
    curve(0x1b, "brainpoolP384r1", 384, true),
    curve(0x1c, "brainpoolP512r1", 512, true),
    curve(0x1d, "X25519", 253, false),
    curve(0x1e, "X448", 448, false),
    curve(0x1f, "brainpoolP256r1tls13", 256, false),
    curve(0x20, "brainpoolP384r1tls13", 384, false),
    curve(0x21, "brainpoolP512r1tls13", 512, false),
    curve(0x0200, "MLKEM512", 128, false),
    curve(0x0201, "MLKEM768", 192, false),
    curve(0x0202, "MLKEM1024", 256, false),
    curve(0x11eb, "SecP256r1MLKEM768", 192, false),
    curve(0x11ec, "X25519MLKEM768", 192, false),
    curve(0x11ed, "SecP384r1MLKEM1024", 256, false),
    curve(0x6399, "X25519Kyber768Draft00", 128, false),
];

impl Curve {
    fn is_kem(&self) -> bool {
        self.name.contains("KEM") || self.name.contains("Kyber")
    }
}

const FFDHE: [(u16, &str); 5] = [
    (0x0100, "ffdhe2048"),
    (0x0101, "ffdhe3072"),
    (0x0102, "ffdhe4096"),
    (0x0103, "ffdhe6144"),
    (0x0104, "ffdhe8192"),
];

/// Алгоритмы подписи в порядке testssl.sh. Пустое имя у кодов, которые она
/// предлагает, но в ответе не распознаёт.
const SIGALGS: [(u16, &str); 36] = [
    (0x0101, "RSA+MD5"),
    (0x0102, "DSA+MD5"),
    (0x0103, "ECDSA+MD5"),
    (0x0201, "RSA+SHA1"),
    (0x0202, "DSA+SHA1"),
    (0x0203, "ECDSA+SHA1"),
    (0x0301, "RSA+SHA224"),
    (0x0302, "DSA+SHA224"),
    (0x0303, "ECDSA+SHA224"),
    (0x0401, "RSA+SHA256"),
    (0x0402, "DSA+SHA256"),
    (0x0403, "ECDSA+SHA256"),
    (0x0420, ""),
    (0x0501, "RSA+SHA384"),
    (0x0502, "DSA+SHA384"),
    (0x0503, "ECDSA+SHA384"),
    (0x0520, ""),
    (0x0601, "RSA+SHA512"),
    (0x0602, "DSA+SHA512"),
    (0x0603, "ECDSA+SHA512"),
    (0x0620, ""),
    (0x0708, ""),
    (0x0804, "RSA-PSS-RSAE+SHA256"),
    (0x0805, "RSA-PSS-RSAE+SHA384"),
    (0x0806, "RSA-PSS-RSAE+SHA512"),
    (0x0807, "Ed25519"),
    (0x0808, "Ed448"),
    (0x0809, "RSA-PSS-PSS+SHA256"),
    (0x080a, "RSA-PSS-PSS+SHA384"),
    (0x080b, "RSA-PSS-PSS+SHA512"),
    (0x081a, "ECDSA-BRAINPOOL+SHA256"),
    (0x081b, "ECDSA-BRAINPOOL+SHA384"),
    (0x081c, "ECDSA-BRAINPOOL+SHA512"),
    (0x0904, "ML-DSA-44"),
    (0x0905, "ML-DSA-65"),
    (0x0906, "ML-DSA-87"),
];

/// Отступ колонки со значениями.
const INDENT: &str = "                              ";

/// Набор с прямой секретностью без NULL, DES, RC4 и PSK.
fn is_fs(cipher: &Cipher) -> bool {
    let name = cipher.rfc;
    (name.starts_with("TLS_DHE_") || name.starts_with("TLS_ECDHE_") || cipher.code >> 8 == 0x13)
        && !["NULL", "DES", "RC4", "PSK"]
            .iter()
            .any(|bad| name.contains(bad))
}

fn is_13(cipher: &Cipher) -> bool {
    cipher.fits(0x0304)
}

fn is_ecdhe(cipher: &Cipher) -> bool {
    is_13(cipher) || cipher.openssl.starts_with("ECDHE-") || cipher.rfc.starts_with("TLS_ECDHE_")
}

fn is_dhe(cipher: &Cipher) -> bool {
    cipher.openssl.starts_with("DHE-") || cipher.rfc.starts_with("TLS_DHE_")
}

/// Коды наборов и признак безопасного пересогласования в конце.
fn codes<'a>(ciphers: impl Iterator<Item = &'a Cipher>) -> Vec<u16> {
    ciphers.map(Cipher::short).chain([0x00ff]).collect()
}

/// Раздел о прямой секретности.
pub async fn run(ctx: &Ctx) -> Report {
    let mut r = Report::default();
    r.out("\n");
    r.headline(" Testing robust forward secrecy (FS)");
    r.prln(
        Style::Underline,
        " -- omitting Null Authentication/Encryption, 3DES, RC4 ",
    );
    let older = ctx.facts.offered().find(|proto| *proto != Proto::Tls13);
    let (new, old) = tokio::join!(ctx.pick(Proto::Tls13, is_fs), async {
        match older {
            Some(proto) => ctx.pick(proto, is_fs).await,
            None => Vec::new(),
        }
    });
    let tls13 = !new.is_empty();
    let tls12 = !old.is_empty() && older == Some(Proto::Tls12);
    let found: Vec<(&'static Cipher, Option<Found>)> = data::ciphers()
        .iter()
        .filter(|cipher| is_fs(cipher))
        .map(|cipher| {
            (
                cipher,
                new.iter()
                    .chain(&old)
                    .find(|f| f.cipher.code == cipher.code)
                    .cloned(),
            )
        })
        .collect();
    let offered: Vec<&Cipher> = found
        .iter()
        .filter(|(_, f)| f.is_some())
        .map(|(c, _)| *c)
        .collect();
    r.out("\n");
    if offered.is_empty() {
        r.prln(
            Style::Medium,
            " No ciphers supporting Forward Secrecy (FS) offered",
        );
        r.fileout(
            "FS",
            Sev::Medium,
            "No ciphers supporting Forward Secrecy offered",
        );
        r.grade.cap('B', "Forward Secrecy (FS) is not supported");
        let _ = (ctx.curves.set(Vec::new()), ctx.dh.set(None));
        return r;
    }
    r.pr(Style::Good, " FS is offered (OK) ");
    r.fileout("FS", Sev::Ok, "offered");
    list(ctx, &mut r, &found);
    let (curves, (group, weak), schemes) = tokio::join!(
        curves(ctx, &offered, tls13),
        dh_group(ctx, &offered, tls13),
        signatures(ctx, &offered, tls13, tls12)
    );
    print_curves(&mut r, &curves);
    let _ = ctx.curves.set(
        curves
            .iter()
            .filter(|c| !c.is_kem())
            .map(|c| c.name)
            .collect(),
    );
    let _ = ctx.dh.set(weak);
    if let Some(group) = group {
        group.print(&mut r);
    }
    if tls12 {
        print_signatures(&mut r, "2", &schemes.0);
    }
    if tls13 {
        print_signatures(&mut r, "3", &schemes.1);
    }
    r
}

/// Список шифров: одной строкой или таблицей с `--wide`.
fn list(ctx: &Ctx, r: &mut Report, found: &[(&'static Cipher, Option<Found>)]) {
    let rfc = ctx.opts.mapping.prefers_rfc();
    let names: String = found
        .iter()
        .filter(|(_, hit)| hit.is_some())
        .map(|(cipher, _)| format!("{} ", cipher.name(rfc)))
        .collect();
    if ctx.opts.wide {
        r.outln(", ciphers follow (client/browser support is important here) \n");
        header(r, ctx.opts.mapping);
        for (cipher, hit) in found
            .iter()
            .filter(|(_, hit)| hit.is_some() || ctx.opts.show_each)
        {
            let kx = hit.as_ref().map_or_else(|| cipher.kx.to_owned(), Found::kx);
            let row = Row {
                cipher,
                kx,
                names: ctx.opts.mapping,
            };
            if hit.is_some() {
                row.print(r, ctx.opts.color);
            } else {
                r.pr(Style::Deemph, row.text());
            }
            if ctx.opts.show_each {
                let (style, note) = if hit.is_some() {
                    (Style::quality(cipher.quality()), "available")
                } else {
                    (Style::Deemph, "not a/v")
                };
                r.pr(style, note);
            }
            r.out("\n");
        }
    } else {
        r.out("          ");
        if ctx.opts.color <= 2 {
            r.out_wrapped(&names, INDENT);
        } else {
            r.out_words(&names, INDENT, |name| {
                let cipher = data::ciphers().iter().find(|c| c.name(rfc) == name);
                Style::quality(cipher.map_or(5, Cipher::quality))
            });
        }
    }
    r.out("\n");
    r.fileout("FS_ciphers", Sev::Info, names);
}

/// Группы из списка, которые сервер принимает по этой версии. Каждая
/// найденная убирается из следующего запроса.
async fn accepted(ctx: &Ctx, version: u16, ciphers: &[u16], mut left: Vec<u16>) -> Vec<u16> {
    let mut found = Vec::new();
    while !left.is_empty() {
        let Some(group) = answer(ctx, version, ciphers, &left)
            .await
            .map(|key| key.group)
        else {
            break;
        };
        let Some(at) = left.iter().position(|code| *code == group) else {
            break;
        };
        found.push(left.remove(at));
    }
    found
}

/// Эфемерный ключ в ответ на заданный список групп.
async fn answer(ctx: &Ctx, version: u16, ciphers: &[u16], list: &[u16]) -> Option<TempKey> {
    let hello = ctx.hello(version, ciphers).with(groups(list));
    let answer = attempt(&ctx.ep, &hello, Depth::Key).await;
    answer.reply.filter(|_| matches!(answer.code, 0 | 2))?.key
}

/// Кривые и KEM, которые сервер принимает, в порядке таблицы.
async fn curves(ctx: &Ctx, offered: &[&Cipher], tls13: bool) -> Vec<&'static Curve> {
    let ecdhe: Vec<_> = offered.iter().copied().filter(|c| is_ecdhe(c)).collect();
    let old: Vec<_> = ecdhe.iter().copied().filter(|c| !is_13(c)).collect();
    let all: Vec<u16> = CURVES.iter().map(|c| c.code).collect();
    let (new, old) = tokio::join!(
        async {
            if !tls13 {
                return Vec::new();
            }
            let list = CURVES
                .iter()
                .filter(|c| !c.deprecated)
                .map(|c| c.code)
                .collect();
            accepted(ctx, 0x0304, &codes(ecdhe.iter().copied()), list).await
        },
        async {
            if old.is_empty() {
                return Vec::new();
            }
            let ciphers = codes(old.iter().copied());
            let mut found = accepted(ctx, 0x0303, &ciphers, all.clone()).await;
            // Без RSA сервер требует и кривую своего сертификата, поэтому
            // найденные группы добавляются в конец списка.
            while !old.iter().any(|c| c.openssl.contains("RSA")) && found.len() < all.len() {
                let mut list: Vec<u16> = all
                    .iter()
                    .copied()
                    .filter(|code| !found.contains(code))
                    .collect();
                list.extend(all.iter().filter(|code| found.contains(code)));
                match answer(ctx, 0x0303, &ciphers, &list).await {
                    Some(key) if all.contains(&key.group) && !found.contains(&key.group) => {
                        found.push(key.group);
                    }
                    _ => break,
                }
            }
            found
        }
    );
    CURVES
        .iter()
        .filter(|c| new.contains(&c.code) || old.contains(&c.code))
        .collect()
}

fn print_curves(r: &mut Report, found: &[&Curve]) {
    if found.is_empty() {
        return;
    }
    let names = |kem: bool| -> String {
        found
            .iter()
            .filter(|c| c.is_kem() == kem)
            .map(|c| format!("{} ", c.name))
            .collect()
    };
    r.bold(" KEMs offered                 ");
    let kems = names(true);
    if kems.is_empty() {
        r.prln(Style::Low, "None");
        r.fileout("FS_KEMs", Sev::Low, "No KEMs offered");
    } else {
        r.out_words(&kems, INDENT, |_| Style::Good);
        r.out("\n");
        r.fileout("FS_KEMs", Sev::Ok, kems);
    }
    let curves = names(false);
    if curves.is_empty() {
        return;
    }
    let bits = |name: &str| CURVES.iter().find(|c| c.name == name).map_or(0, |c| c.bits);
    r.bold(" Elliptic curves offered:     ");
    r.out_words(&curves, INDENT, |name| Style::ecdh(bits(name)));
    r.out("\n");
    let severity = match curves.split_whitespace().map(bits).min().unwrap_or(1000) {
        0..=163 => Sev::Medium,
        164..=193 => Sev::Low,
        194..=224 => Sev::Info,
        _ => Sev::Ok,
    };
    r.fileout("FS_ECDHE_curves", severity, curves);
}

/// Группа DH, которую использует сервер.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhGroup {
    /// Имена через пробел или `Unknown DH group`.
    pub name: String,
    /// Длина простого числа.
    pub bits: u32,
}

impl DhGroup {
    /// Группа по простому числу (`get_common_prime`).
    #[must_use]
    pub fn from_prime(prime: &[u8]) -> Self {
        let digits = prime.strip_prefix(&[0]).unwrap_or(prime);
        Self {
            name: data::common_prime(prime)
                .unwrap_or("Unknown DH group")
                .to_owned(),
            bits: u32::try_from(digits.len() * 8).unwrap_or(u32::MAX),
        }
    }

    fn print(&self, r: &mut Report) {
        let named = self.name.contains("ffdhe");
        r.bold(if named && self.name.contains(' ') {
            " Finite field group:          "
        } else {
            " DH group offered:            "
        });
        let severity = if named {
            r.pr(Style::Good, &self.name);
            Sev::Ok
        } else {
            r.pr(Style::Italic, &self.name);
            r.out(" (");
            r.pr(Style::dh(self.bits), format!("{} bits", self.bits));
            r.out(")");
            match Style::dh(self.bits) {
                Style::Critical => Sev::Critical,
                Style::High => Sev::High,
                Style::Medium => Sev::Medium,
                Style::Plain => Sev::Info,
                _ => Sev::Ok,
            }
        };
        let finding = if self.name.contains("Unknown") {
            format!("{} ({} bits)", self.name, self.bits)
        } else {
            self.name.clone()
        };
        r.fileout("DH_groups", severity, finding);
        r.out("\n");
    }
}

/// Группы ffdhe или параметры DH, заданные сервером: первая — для этого
/// раздела, вторая, только из TLS 1.2 и старше, — для проверки LOGJAM.
async fn dh_group(
    ctx: &Ctx,
    offered: &[&Cipher],
    tls13: bool,
) -> (Option<DhGroup>, Option<DhGroup>) {
    let dhe: Vec<_> = offered.iter().copied().filter(|c| is_dhe(c)).collect();
    let list = codes(offered.iter().copied().filter(|c| is_dhe(c) || is_13(c)));
    let all: Vec<u16> = FFDHE.iter().map(|(code, _)| *code).collect();
    let (new, (old, custom)) = tokio::join!(
        async {
            if tls13 {
                accepted(ctx, 0x0304, &list, all.clone()).await
            } else {
                Vec::new()
            }
        },
        async {
            if dhe.is_empty() {
                return (Vec::new(), None);
            }
            let mut left = all.clone();
            let mut found = Vec::new();
            let mut custom = None;
            while !left.is_empty() {
                let Some(key) = answer(ctx, 0x0303, &list, &left).await else {
                    break;
                };
                let named = FFDHE
                    .iter()
                    .find(|(_, name)| *name == key.name)
                    .map(|(code, _)| *code);
                let Some(at) = left.iter().position(|code| Some(*code) == named) else {
                    custom = named.is_none().then_some(key);
                    break;
                };
                found.push(left.remove(at));
            }
            if found.is_empty() && custom.is_none() {
                let hello = ctx.hello(0x0303, &list);
                custom = attempt(&ctx.ep, &hello, Depth::Key)
                    .await
                    .reply
                    .and_then(|r| r.key);
            }
            (found, custom)
        }
    );
    let names: Vec<&str> = FFDHE
        .iter()
        .filter(|(code, _)| new.contains(code) || old.contains(code))
        .map(|(_, name)| *name)
        .collect();
    if names.is_empty() {
        let own = custom
            .filter(|key| !key.prime.is_empty())
            .map(|key| DhGroup::from_prime(&key.prime));
        return (own.clone(), own);
    }
    let weak = old
        .first()
        .and_then(|first| FFDHE.iter().find(|(code, _)| code == first));
    (
        Some(DhGroup {
            name: names.join(" "),
            bits: 0,
        }),
        weak.map(|(_, name)| DhGroup {
            name: format!("RFC7919/{name}"),
            bits: name.trim_start_matches("ffdhe").parse().unwrap_or(0),
        }),
    )
}

/// Алгоритмы подписи TLS 1.2 и TLS 1.3 в порядке предпочтения сервера.
async fn signatures(
    ctx: &Ctx,
    offered: &[&Cipher],
    tls13: bool,
    tls12: bool,
) -> (Vec<&'static str>, Vec<&'static str>) {
    let first = |rfc: &[&str], openssl: &str| {
        offered.iter().find(|c| {
            rfc.iter().any(|start| c.rfc.starts_with(start)) || c.openssl.starts_with(openssl)
        })
    };
    // Наборы по типу ключа сертификата и какие подписи к ним подходят.
    let rsa = |code: u16| code & 0xff == 1 || code >> 8 == 8;
    let ecdsa = |code: u16| code & 0xff == 3 || code >> 8 == 8;
    let dss = |code: u16| code & 0xff == 2;
    type Fits = fn(u16) -> bool;
    let kinds: [(Option<&&Cipher>, Fits); 3] = [
        (first(&["TLS_DHE_RSA", "TLS_ECDHE_RSA"], "ECDHE-RSA-"), rsa),
        (first(&["TLS_ECDHE_ECDSA"], "ECDHE-ECDSA-"), ecdsa),
        (first(&["TLS_DHE_DSS"], "DHE-DSS-"), dss),
    ];
    let old = kinds
        .into_iter()
        .filter(|_| tls12)
        .filter_map(|(cipher, fits)| {
            let list: Vec<u16> = SIGALGS
                .iter()
                .map(|(code, _)| *code)
                .filter(|c| fits(*c))
                .collect();
            Some(signed(
                ctx,
                0x0303,
                vec![cipher?.short(), 0x00ff],
                list,
                Depth::Key,
            ))
        });
    let (low, high) = SIGALGS.split_at(17);
    let new = [low, high].into_iter().filter(|_| tls13).map(|part| {
        let list = part.iter().map(|(code, _)| *code).collect();
        signed(
            ctx,
            0x0304,
            data::list("TLS13_CIPHER").to_vec(),
            list,
            Depth::Full,
        )
    });
    let (old, new) = tokio::join!(join_all(old), join_all(new));
    let mut names = Vec::new();
    for name in old.concat() {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    (names, new.concat())
}

/// Подписи из списка, которые сервер ставит, по одной за соединение.
async fn signed(
    ctx: &Ctx,
    version: u16,
    ciphers: Vec<u16>,
    mut left: Vec<u16>,
    depth: Depth,
) -> Vec<&'static str> {
    let mut found = Vec::new();
    while !left.is_empty() {
        let list: Vec<u16> = left.iter().rev().copied().collect();
        let hello = ctx.hello(version, &ciphers).with(sigalgs_ext(&list));
        let answer = attempt(&ctx.ep, &hello, depth).await;
        let Some((hash, kind)) = answer
            .reply
            .filter(|_| answer.code == 0)
            .and_then(|r| r.signature)
        else {
            break;
        };
        let code = u16::from_be_bytes([hash, kind]);
        let Some(at) = left.iter().position(|known| *known == code) else {
            break;
        };
        let Some((_, name)) = SIGALGS
            .iter()
            .find(|(c, name)| *c == code && !name.is_empty())
        else {
            break;
        };
        left.remove(at);
        found.push(*name);
    }
    found
}

fn print_signatures(r: &mut Report, version: &str, names: &[&str]) {
    let list = names.join(" ");
    let id = format!("FS_TLS1{version}_sig_algs");
    r.bold(format!(" TLS 1.{version} sig_algs offered:    "));
    if names
        .iter()
        .all(|name| name.ends_with("+SHA1") || name.ends_with("+MD5"))
    {
        let text = r.wrap(&format!("{list} "), INDENT);
        r.prln(Style::Critical, text);
        r.fileout(id, Sev::Critical, list);
        return;
    }
    r.out_words(&format!("{list} "), INDENT, |name| match name {
        name if name.contains("MD5") => Style::High,
        name if name.contains("SHA1") => Style::Low,
        _ => Style::Plain,
    });
    r.out("\n");
    let severity = match &list {
        list if list.contains("MD5") => Sev::High,
        list if list.contains("SHA1") => Sev::Low,
        _ => Sev::Info,
    };
    r.fileout(id, severity, list);
}
