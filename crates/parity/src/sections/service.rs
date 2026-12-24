//! Определение сервиса (`service_detection`, `determine_service`).

use crate::ctx::{ClientAuth, Ctx};
use crate::report::{Report, Sev};
use crate::sections::ciphers::has_word;

const SMTP: [&str; 6] = [
    "SMTP",
    "ESMTP",
    "Exim",
    "IdeaSmtpServer",
    "Kerio Connect",
    "Postfix",
];
const POP: [&str; 4] = ["POP", "POP3", "Gpop", "OK Dovecot"];
const IMAP: [&str; 5] = [
    "IMAP",
    "IMAP4",
    "Cyrus IMAP4IMAP4rev1",
    "IMAP4rev1",
    "Gimap",
];
const NNTP: [&str; 8] = [
    "Jive News",
    "InterNetNews",
    "NNRP",
    "INN",
    "Kerio Connect",
    "NNTP Service",
    "Kerio MailServer",
    "NNTP server",
];

/// Сервис по первым строкам ответа.
fn guess(head: &str) -> &'static str {
    let head = head.lines().take(10).collect::<Vec<_>>().join("\n");
    let any = |words: &[&str]| words.iter().any(|w| has_word(&head, w));
    let lower = head.to_lowercase();
    if head.lines().any(|line| line.starts_with("HTTP/")) {
        if has_word(&head, "you are trying to access MongoDB over HTTP") {
            "MongoDB"
        } else {
            "HTTP"
        }
    } else if any(&SMTP) {
        "SMTP"
    } else if any(&POP) {
        "POP"
    } else if IMAP.iter().any(|w| has_word(&lower, &w.to_lowercase())) {
        "IMAP"
    } else if head.contains("FTP") {
        "FTP"
    } else if lower.contains("jabber") || lower.contains("xmpp") {
        "XMPP"
    } else if any(&NNTP) {
        "NNTP"
    } else {
        ""
    }
}

/// Определяет сервис и печатает строку о нём.
pub async fn run(ctx: &mut Ctx) -> Report {
    let mut r = Report::default();
    if let Some(protocol) = ctx.ep.starttls {
        let name = protocol.as_str();
        r.out(format!(
            " Service set:            STARTTLS via {}",
            name.to_uppercase()
        ));
        if name == "mysql" {
            r.out(" (experimental)");
        }
        r.fileout("service", Sev::Info, name);
        if let Some(host) = &ctx.opts.xmpp_host {
            r.out(format!(" (XMPP domain='{host}')"));
        }
        r.out("\n");
        name.clone_into(&mut ctx.service);
        return r;
    }
    let closed = ctx.facts.client_auth == ClientAuth::Required;
    let mut service = "";
    if !closed && let Some(http) = ctx.http().await {
        service = guess(&http.head());
        if service.is_empty() {
            // Почтовые серверы шлют приветствие до пустой строки.
            service = guess(&String::from_utf8_lossy(&http.raw));
        }
    }
    r.out(" Service detected:      ");
    match service {
        "HTTP" => {
            r.out(" HTTP");
            r.fileout("service", Sev::Info, "HTTP");
        }
        "IMAP" | "POP" | "SMTP" | "NNTP" | "MongoDB" => {
            let text = format!("{service}, thus skipping HTTP specific checks");
            r.out(format!(" {text}"));
            r.fileout("service", Sev::Info, text);
        }
        _ if ctx.identity.is_some() => {
            r.out(" not identified, but mTLS authentication is set ==> trying HTTP checks");
            r.fileout(
                "service",
                Sev::Debug,
                "Couldn't determine service -- ASSUME_HTTP set",
            );
            service = "HTTP";
        }
        _ if closed => {
            let text = "certificate-based authentication without providing client certificate and private key ";
            r.out(format!(" {text}=> skipping all HTTP checks"));
            r.fileout(
                "service",
                Sev::Info,
                format!("{text} => skipping all HTTP checks"),
            );
        }
        _ => {
            r.out(format!(
                " Couldn't determine what's running on port {}",
                ctx.ep.port
            ));
            if ctx.opts.assume_http {
                r.out(" -- ASSUME_HTTP set though");
                r.fileout(
                    "service",
                    Sev::Debug,
                    "Couldn't determine service -- ASSUME_HTTP set",
                );
                service = "HTTP";
            } else {
                r.out(", assuming no HTTP service => skipping all HTTP checks");
                r.fileout(
                    "service",
                    Sev::Debug,
                    "Couldn't determine service, skipping all HTTP checks",
                );
            }
        }
    }
    r.out("\n");
    service.clone_into(&mut ctx.service);
    r
}

#[cfg(test)]
mod tests {
    use super::guess;

    #[test]
    fn services_are_recognized_by_greeting() {
        assert_eq!(guess("HTTP/1.1 200 OK\nServer: x\n"), "HTTP");
        assert_eq!(guess("220 mail.example.org ESMTP Postfix\n"), "SMTP");
        assert_eq!(guess("+OK Dovecot ready.\n"), "POP");
        assert_eq!(guess("* OK [CAPABILITY imap4rev1] ready\n"), "IMAP");
        assert_eq!(guess("220 ProFTPD Server\n"), "FTP");
        assert_eq!(guess("hello\n"), "");
    }
}
