//! `http-errors <name>`: error files which proxies and replies refer to by the
//! section's name.
//! C: http_htx.c: cfg_parse_http_errors()

use std::sync::Arc;

use hap_core::number::atol;
use hap_core::text::invalid_name_char;
use hap_http::error_file::ErrorsSection;
use hap_http::status::ERROR_CODES;

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::proxy::http_rules::reply::error_file;
use crate::proxy::http_rules::{Body, Reply};

/// The `http-errors` sections in order of declaration.
pub type HttpErrors = Vec<ErrorsSection<Arc<crate::proxy::HttpReply>>>;

pub const SECTION: Section = Section {
    name: "http-errors",
    parse,
    post: None,
};

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    match statement.arg(0) {
        b"http-errors" => open(context, statement),
        b"errorfile" => errorfile(context, statement),
        b"" => ErrorCode::empty(),
        other => {
            context.alert(&[
                b" : unknown keyword '",
                other,
                b"' in 'http-errors' section",
            ]);
            ErrorCode::ALERT_FATAL
        }
    }
}

fn open(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        context.alert(&[b" : missing name for http-errors section."]);
        return ErrorCode::ALERT | ErrorCode::ABORT;
    }
    let mut status = ErrorCode::empty();
    if let Some(at) = invalid_name_char(name) {
        context.alert(&[
            b" : character '",
            &name[at..=at],
            b"' is not permitted in 'http-errors' name '",
            name,
            b"'.",
        ]);
        status |= ErrorCode::ALERT_FATAL;
    }
    let same = |s: &&ErrorsSection<Arc<Reply>>| s.name == name;
    let declared: Vec<String> = context
        .sections
        .http_errors
        .iter()
        .filter(same)
        .map(|s| format!("{}:{}", String::from_utf8_lossy(&s.file), s.line))
        .collect();
    for place in declared {
        let tail = format!("' already exists (declared at {place}).");
        context.alert(&[b": http-errors section '", name, tail.as_bytes()]);
        status |= ErrorCode::ALERT_FATAL;
    }
    let mut section = ErrorsSection::new(name);
    section.file = context.file.to_vec();
    section.line = context.line;
    context.sections.http_errors.push(section);
    status
}

fn errorfile(context: &mut Context, statement: &Statement) -> ErrorCode {
    let (code, path) = (statement.arg(1), statement.arg(2));
    if code.is_empty() || path.is_empty() {
        context.alert(&[b" : errorfile: expects <status_code> and <file> as arguments."]);
        return ErrorCode::ALERT_FATAL;
    }
    let code = atol(code) as i32;
    let Some(index) = ERROR_CODES.iter().position(|&c| i32::from(c) == code) else {
        let message = format!(" : errorfile : status code '{code}' not handled.");
        context.alert(&[message.as_bytes()]);
        return ErrorCode::ALERT_FATAL;
    };
    match error_file(context, path) {
        Ok(message) => {
            let reply = Reply {
                status: ERROR_CODES[index],
                content_type: None,
                headers: Vec::new(),
                body: Body::ErrorFile(message),
            };
            if let Some(section) = context.sections.http_errors.last_mut() {
                section.replies[index] = Some(Arc::new(reply));
            }
            ErrorCode::empty()
        }
        Err(error) => {
            context.alert(&[b" : errorfile : ", &error]);
            ErrorCode::ALERT_FATAL
        }
    }
}
