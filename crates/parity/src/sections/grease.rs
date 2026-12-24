//! Ошибки реализации TLS на сервере (`run_grease`): неизвестные шифры,
//! расширения, группы и протоколы по RFC 8701.

use super::protocols::ALPN;
use crate::ctx::Ctx;
use crate::data;
use crate::report::{Report, Sev, Style};
use crate::tls::client::{Attempt, Depth, attempt};
use crate::tls::crypto::random;
use crate::tls::hello::{Hello, alpn, ext, groups};

/// Предел имени узла: с более длинным ClientHello не уложится в 511 байт.
const LONGEST_NAME: usize = 75;

/// Конец списка шифров: признак безопасного пересогласования.
const SCSV: u16 = 0x00ff;

/// Вторые байты известных шифров. С первым байтом `0xde` таких шифров нет.
const LOW_BYTES: [(u16, u16); 7] = [
    (0x01, 0x1b),
    (0x23, 0x46),
    (0x60, 0x6d),
    (0x72, 0x79),
    (0x84, 0x89),
    (0x96, 0xa7),
    (0xba, 0xc5),
];

/// Группы после неизвестной и после той, которую сервер не выбирал.
const GROUPS: [u16; 28] = [
    0x19, 0x1c, 0x1e, 0x0b, 0x0c, 0x1b, 0x18, 0x09, 0x0a, 0x1a, 0x16, 0x17, 0x1d, 0x08, 0x06, 0x07,
    0x14, 0x15, 0x04, 0x05, 0x12, 0x13, 0x01, 0x02, 0x03, 0x0f, 0x10, 0x11,
];

/// Приветствие, на которое сервер ответил: от него отличаются все пробы.
struct Normal {
    version: u16,
    ciphers: &'static [u16],
    /// Выбранный шифр; `None`, если сервер не ответил или шифр неизвестен.
    chosen: Option<u16>,
}

/// Раздел «Testing for server implementation bugs».
pub async fn run(ctx: &Ctx) -> Report {
    let normal = normal(ctx).await;
    let (ciphers, extensions, size, length, values, curves, protocols) = tokio::join!(
        unknown_ciphers(ctx, &normal),
        unknown_extensions(ctx, &normal),
        many_ciphers(ctx, &normal),
        awkward_length(ctx, &normal),
        grease_ciphers(ctx, &normal),
        grease_group(ctx, &normal),
        grease_alpn(ctx, &normal),
    );
    let mut r = Report::default();
    r.out("\n");
    r.headline(" Testing for server implementation bugs ");
    r.out("\n\n");
    let bugs = [ciphers, extensions, size, length, values, curves, protocols];
    for bug in bugs.iter().flatten() {
        r.prln(Style::Medium, format!(" {}", bug.text));
        let mut finding = bug.text.to_owned();
        if let Some(extension) = &bug.extension {
            r.outln(format!("    extension used in failed test: {extension}"));
            finding = format!("{}: {extension}", finding.trim_end_matches('.'));
        }
        r.fileout("GREASE", Sev::Medium, finding);
    }
    if bugs.iter().all(Option::is_none) {
        r.outln(" No bugs found.");
        r.fileout("GREASE", Sev::Ok, "No bugs found.");
    }
    r
}

/// Найденная ошибка.
struct Bug {
    text: String,
    /// Расширение, на котором сервер сломался.
    extension: Option<String>,
}

impl Bug {
    fn new(text: impl Into<String>) -> Option<Self> {
        Some(Self {
            text: text.into(),
            extension: None,
        })
    }
}

async fn send(ctx: &Ctx, hello: &Hello) -> Attempt {
    attempt(&ctx.ep, hello, Depth::Hello).await
}

/// Одно из 16 значений RFC 8701: `0x0a0a`, `0x1a1a` … `0xfafa`.
fn grease() -> u16 {
    let nibble = random(1).first().map_or(0, |byte| byte >> 4);
    u16::from_be_bytes([nibble << 4 | 0x0a; 2])
}

/// Подбирает версию, по которой сервер отвечает на обычное приветствие.
async fn normal(ctx: &Ctx) -> Normal {
    let legacy = data::list("TLS_CIPHER");
    // Пробу TLS 1.2 testssl.sh повторяет дважды.
    for (version, ciphers) in [
        (0x0303, ctx.facts.tls12_list),
        (0x0303, ctx.facts.tls12_list),
        (0x0302, legacy),
        (0x0301, legacy),
        (0x0300, legacy),
    ] {
        let answer = send(ctx, &ctx.hello(version, ciphers)).await;
        if answer.answered() {
            return Normal {
                version,
                ciphers,
                chosen: answer
                    .reply
                    .map(|reply| reply.cipher)
                    .filter(|code| data::cipher(*code).is_some()),
            };
        }
    }
    Normal {
        version: 0x0303,
        ciphers: ctx.facts.tls12_list,
        chosen: None,
    }
}

/// Ошибка yaSSL: сервер сравнивает только второй байт шифра.
///
/// testssl.sh ищет её по строке, которую сам же не сохраняет, и потому
/// никогда не находит. Здесь ответ с чужим шифром виден напрямую.
async fn unknown_ciphers(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    let claims = "Server claims to support non-existent cipher suite.";
    let absent = [0xded0, 0xded1, 0xd3d2, 0xded3, SCSV];
    let answer = send(ctx, &ctx.hello(normal.version, &absent)).await;
    if answer.answered() {
        return Bug::new(claims);
    }
    if answer.foreign {
        return Bug::new(
            "Server responded with a ServerHello rather than an alert even though it doesn't \
             support any of the client-offered cipher suites.",
        );
    }
    let similar: Vec<u16> = LOW_BYTES
        .iter()
        .flat_map(|(first, last)| *first..=*last)
        .map(|low| 0xde00 | low)
        .chain([SCSV])
        .collect();
    let answer = send(ctx, &ctx.hello(normal.version, &similar)).await;
    if answer.answered() {
        return Bug::new(claims);
    }
    if answer.foreign {
        return Bug::new(
            "Server only compares against second byte in each cipher suite in ClientHello.",
        );
    }
    None
}

/// Незнакомое расширение: четыре случайных, пустое и пустое последним.
async fn unknown_extensions(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    normal.chosen?;
    if normal.version == 0x0300 {
        return None;
    }
    let plain = || ctx.hello(normal.version, normal.ciphers);
    let mut last = 0;
    for turn in 0..5 {
        let kind = grease();
        let len = match (turn, random(2).as_slice()) {
            (0..4, [high, low]) => usize::from(u16::from_be_bytes([high & 3, *low])),
            _ => 0,
        };
        let body = random(len);
        if !send(ctx, &plain().with((kind, body.clone())))
            .await
            .answered()
        {
            let bytes: Vec<String> = [
                &kind.to_be_bytes()[..],
                &u16::try_from(len).unwrap_or(0).to_be_bytes(),
                &body,
            ]
            .concat()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
            return Some(Bug {
                text: "Server fails if ClientHello contains an unrecognized extension.".to_owned(),
                extension: Some(bytes.join(",")),
            });
        }
        last = kind;
    }
    let hello = plain()
        .with((ext::HEARTBEAT, vec![1]))
        .with((ext::PADDING, vec![0; 0x56]))
        .with((last, Vec::new()));
    if send(ctx, &hello).await.answered() {
        None
    } else {
        Bug::new("Server fails if last extension in ClientHello is empty.")
    }
}

/// Больше 128 шифров в одном приветствии.
async fn many_ciphers(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    normal.chosen?;
    if normal.version != 0x0303 {
        return None;
    }
    let mut ciphers = vec![
        0xc086, 0xc088, 0xc08a, 0xc08c, 0xc08e, 0xc090, 0xc092, 0xfeff, 0xffe0, 0x001e, 0x0022,
    ];
    ciphers.extend(normal.ciphers);
    if send(ctx, &ctx.hello(normal.version, &ciphers))
        .await
        .answered()
    {
        None
    } else {
        Bug::new("Server fails if ClientHello includes more than 128 cipher suites.")
    }
}

/// Приветствие длиной от 256 до 511 байт (RFC 7685).
async fn awkward_length(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    normal.chosen?;
    let long = |name: &str| name.len() > LONGEST_NAME;
    if normal.version == 0x0300 || ctx.ep.server_name().is_some_and(long) {
        return None;
    }
    let hello = ctx
        .hello(normal.version, normal.ciphers)
        .with((ext::PADDING, vec![0]));
    if send(ctx, &hello).await.answered() {
        None
    } else {
        Bug::new("Server fails if ClientHello is between 256 and 511 bytes in length.")
    }
}

/// Незнакомые шифры перед тем, который сервер уже выбирал.
async fn grease_ciphers(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    let chosen = normal.chosen?;
    let ciphers: Vec<u16> = (0..16)
        .map(|high| u16::from_be_bytes([high << 4 | 0x0a; 2]))
        .chain([chosen, SCSV])
        .collect();
    if send(ctx, &ctx.hello(normal.version, &ciphers))
        .await
        .answered()
    {
        None
    } else {
        Bug::new("Server fails if ClientHello contains unrecognized cipher suite values.")
    }
}

/// Незнакомая группа первой в списке.
async fn grease_group(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    if normal.version == 0x0300 {
        return None;
    }
    let hello = ctx.hello(normal.version, data::list("GREASE_ECDHE"));
    let answer = attempt(&ctx.ep, &hello, Depth::Key).await;
    if !answer.answered() {
        return None;
    }
    // Незнакомая группа встаёт на место одной из двух первых, но не той,
    // которую выбрал сервер.
    let used = answer
        .reply
        .and_then(|reply| reply.key)
        .map(|key| key.group);
    let kept = if used == Some(0x0e) { 0x0e } else { 0x0d };
    let unknown = grease();
    let list = [&[unknown, kept][..], &GROUPS].concat();
    if send(ctx, &hello.with(groups(&list))).await.answered() {
        return None;
    }
    let [high, low] = unknown.to_be_bytes();
    Bug::new(format!(
        "Server fails if ClientHello contains a supported_groups extension with an \
         unrecognized named group value ({high:02x},{low:02x})."
    ))
}

/// Незнакомый протокол ALPN первым в списке.
async fn grease_alpn(ctx: &Ctx, normal: &Normal) -> Option<Bug> {
    normal.chosen?;
    if normal.version == 0x0300 || ctx.ep.starttls.is_some() {
        return None;
    }
    let offer = |names: &[&str]| ctx.hello(normal.version, normal.ciphers).with(alpn(names));
    let answer = attempt(&ctx.ep, &offer(&ALPN), Depth::Full).await;
    if !answer.answered() {
        return Bug::new(
            "Server fails if ClientHello contains an application_layer_protocol_negotiation \
             extension.",
        );
    }
    let usual = answer.reply.and_then(|reply| reply.alpn());
    let unknown = "ZZ";
    let answer = attempt(
        &ctx.ep,
        &offer(&[&[unknown][..], &ALPN].concat()),
        Depth::Full,
    )
    .await;
    if !answer.answered() {
        return Bug::new(
            "Server fails if ClientHello contains an application_layer_protocol_negotiation \
             extension with an unrecognized ALPN value.",
        );
    }
    match answer.reply.and_then(|reply| reply.alpn()) {
        None if usual.is_some() => Bug::new(
            "Server did not ignore unrecognized ALPN value in the \
             application_layer_protocol_negotiation extension.",
        ),
        Some(name) if name == unknown => Bug::new(format!(
            "Server selected GREASE ALPN value ({unknown}) in the \
             application_layer_protocol_negotiation extension."
        )),
        _ => None,
    }
}
