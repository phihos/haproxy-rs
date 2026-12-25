//! `mailers` sections.
//! C: cfgparse.c: cfg_parse_mailers()
//!
//! Proxies refer to them with `email-alert`, which is not parsed yet. Sending
//! is left to Lua in C too (`mailers_post_check()` warns about that).

use hap_core::addr::{AddrOpts, AddrRequest, ParsedAddr, Protocol, parse_address};
use hap_core::msg;
use hap_core::text::invalid_name_char;
use hap_core::units::{TimeError, TimeUnit, parse_time};

use crate::diag::{Diagnostics, ErrorCode};
use crate::global::ParserEnv;
use crate::parse::{Context, Section, Statement};

pub const SECTION: Section = Section {
    name: "mailers",
    parse,
    post: None,
};

/// `DEF_MAILALERTTIME`
const DEFAULT_TIMEOUT: u32 = 10_000;

#[derive(Debug, Clone)]
pub struct Mailer {
    pub name: Vec<u8>,
    pub address: ParsedAddr,
    pub file: Vec<u8>,
    pub line: u32,
}

#[derive(Debug, Clone)]
pub struct MailerSection {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    /// `timeout mail` in milliseconds.
    pub timeout: u32,
    /// In the order of declaration; C walks them from the last one.
    pub mailers: Vec<Mailer>,
    /// Some proxy sends its alerts here.
    pub used: bool,
}

#[derive(Debug, Default)]
pub struct Mailers {
    pub sections: Vec<MailerSection>,
}

impl Mailers {
    /// Sections no proxy refers to are dropped (`check_config_validity()`).
    pub(crate) fn remove_unused(&mut self, diag: &mut Diagnostics) {
        for section in self.sections.iter().rev().filter(|s| !s.used) {
            let message = [
                b"Removing incomplete section 'mailers ",
                section.name.as_slice(),
                b"'.",
            ];
            diag.warning(message.concat());
        }
        self.sections.retain(|s| s.used);
    }
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"mailers" => header(context, statement),
        b"mailer" => mailer(context, statement),
        b"timeout" => timeout(context, statement),
        keyword => {
            context.alert(&[b" : unknown keyword '", keyword, b"' in 'mailers' section"]);
            ErrorCode::ALERT_FATAL
        }
    }
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let fail = ErrorCode::ALERT | ErrorCode::ABORT;
    let name = statement.arg(1);
    if name.is_empty() {
        context.alert(&[b" : missing name for mailers section."]);
        return fail;
    }
    if let Some(bad) = invalid_name_char(name) {
        context.alert(&[
            b" : character '",
            name.get(bad..=bad).unwrap_or_default(),
            b"' is not permitted in 'mailers' name '",
            name,
            b"'.",
        ]);
        return fail;
    }
    let mut status = ErrorCode::empty();
    let same: Vec<(Vec<u8>, u32)> = context
        .sections
        .mailers
        .sections
        .iter()
        .rev()
        .filter(|s| s.name == name)
        .map(|s| (s.file.clone(), s.line))
        .collect();
    for (file, line) in same {
        // C writes this one with a capital.
        let at = context.line.to_string();
        let message = [
            b"Parsing [",
            context.file,
            b":",
            at.as_bytes(),
            b"]: mailers section '",
            name,
            b"' has the same name as another mailers section declared at ",
            &file,
            msg!(":{}.", line).as_slice(),
        ]
        .concat();
        context.diag.alert(message);
        status |= ErrorCode::ALERT_FATAL;
    }
    let section = MailerSection {
        name: name.to_vec(),
        file: context.file.to_vec(),
        line: context.line,
        timeout: DEFAULT_TIMEOUT,
        mailers: Vec::new(),
        used: false,
    };
    context.sections.mailers.sections.push(section);
    status
}

/// `mailer <name> <addr>[:<port>]`
fn mailer(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, name, address) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if address.is_empty() {
        context.alert(&[
            b" : '",
            keyword,
            b"' expects <name> and <addr>[:<port>] as arguments.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    if let Some(bad) = invalid_name_char(name) {
        context.alert(&[
            b" : character '",
            name.get(bad..=bad).unwrap_or_default(),
            b"' is not permitted in server name '",
            name,
            b"'.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    let parsed = {
        let request = AddrRequest {
            opts: AddrOpts::RESOLVE
                | AddrOpts::PORT_OK
                | AddrOpts::PORT_MAND
                | AddrOpts::STREAM
                | AddrOpts::XPRT
                | AddrOpts::CONNECT,
            want_protocol: true,
            experimental: context.global.experimental_allowed,
            ..AddrRequest::default()
        };
        let env = ParserEnv {
            env: context.env,
            system: context.system,
            gai: context.global.getaddrinfo,
        };
        parse_address(address, &request, &env)
    };
    let why = match parsed {
        Err(message) => message,
        Ok(parsed) if matches!(parsed.protocol, Some(Protocol::Tcp4 | Protocol::Tcp6)) => {
            context.global.experimental_used |= parsed.used_experimental;
            if let Some(section) = context.sections.mailers.sections.last_mut() {
                section.mailers.push(Mailer {
                    name: name.to_vec(),
                    address: parsed,
                    file: context.file.to_vec(),
                    line: context.line,
                });
            }
            return ErrorCode::empty();
        }
        Ok(_) => b"TCP not supported for this address family.".to_vec(),
    };
    context.alert(&[b" : '", keyword, b" ", name, b"' : ", &why]);
    ErrorCode::ALERT_FATAL
}

/// `timeout mail <time>`
fn timeout(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (keyword, what, value) = (statement.arg(0), statement.arg(1), statement.arg(2));
    if what.is_empty() {
        context.alert(&[
            b" : '",
            keyword,
            b"' expects 'mail' and <time> as arguments.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    if what != b"mail" {
        context.alert(&[
            b" : '",
            keyword,
            b"' expects 'mail' and <time> as arguments got '",
            what,
            b"'.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    if value.is_empty() {
        context.alert(&[
            b" : '",
            keyword,
            b" ",
            what,
            b"' expects <time> as argument.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    let parsed = parse_time(value, TimeUnit::Millis);
    if let Some(warning) = parsed.warning {
        context.diag.warning(warning);
    }
    match parsed.value {
        Ok(timeout) => {
            if let Some(section) = context.sections.mailers.sections.last_mut() {
                section.timeout = timeout;
            }
            return ErrorCode::empty();
        }
        Err(TimeError::Overflow) => context.alert(&[
            b": timer overflow in argument <",
            value,
            b"> to <",
            keyword,
            b" ",
            what,
            b">, maximum value is 2147483647 ms (~24.8 days).",
        ]),
        Err(TimeError::Underflow) => context.alert(&[
            b": timer underflow in argument <",
            value,
            b"> to <",
            keyword,
            b" ",
            what,
            b">, minimum non-null value is 1 ms.",
        ]),
        Err(TimeError::Invalid(at)) => context.alert(&[
            b": unexpected character '",
            value.get(at..=at).unwrap_or_default(),
            b"' in argument to <",
            keyword,
            b" ",
            what,
            b">.",
        ]),
    }
    ErrorCode::ALERT_FATAL
}
