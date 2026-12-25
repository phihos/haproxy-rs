//! The error messages of a proxy: `errorfile`, `errorloc*`, `errorfiles` and
//! `http-error`.
//! C: http_htx.c: proxy_parse_error*(), proxy_check_http_errors(),
//! proxy_finalize_http_errors()

use hap_core::msg;
use std::sync::Arc;

use hap_core::number::atol;
use hap_http::error_file::ErrorsSection;
use hap_http::status::ERROR_CODES;
use hap_sample::expr::ArgContext;
use hap_sample::place::val;

use super::Proxy;
use super::http_rules::reply::{self, error_file, limits};
use super::http_rules::{Body, Reply};
use super::keywords::{Line, Outcome, Table, alert};
use crate::diag::{Diagnostics, ErrorCode};

pub(super) const KEYWORDS: Table = &[
    ("errorloc", errorloc),
    ("errorloc302", errorloc),
    ("errorloc303", errorloc),
    ("errorfile", errorfile),
    ("errorfiles", errorfiles),
    ("http-error", http_error),
];

/// What `errorfiles` takes of its section for one status.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Import {
    #[default]
    No,
    /// All were asked for.
    Implicit,
    /// The status was named, and missing it is worth a warning.
    Explicit,
}

type Imports = [Import; ERROR_CODES.len()];

#[derive(Debug, Clone)]
pub enum Rule {
    /// The reply for one status; `None` goes back to the built-in one.
    Reply {
        index: usize,
        reply: Option<Arc<Reply>>,
    },
    /// Replies from an `http-errors` section.
    Section { name: Vec<u8>, imports: Imports },
}

#[derive(Debug, Clone)]
pub struct ErrorRule {
    pub rule: Rule,
    pub file: Vec<u8>,
    pub line: u32,
}

/// The error messages of a section.
#[derive(Debug, Default, Clone)]
pub struct Errors {
    /// The lines in order, those of the defaults first.
    pub rules: Vec<ErrorRule>,
    /// What they come to, one per status of [`ERROR_CODES`].
    pub replies: [Option<Arc<Reply>>; ERROR_CODES.len()],
}

impl Errors {
    /// `proxy_dup_default_conf_errors()`
    pub(super) fn inherit(&mut self, from: &Errors) {
        self.rules.extend_from_slice(&from.rules);
    }
}

fn add(line: &mut Line, rule: Rule) -> Outcome {
    line.proxy.errors.rules.push(ErrorRule {
        rule,
        file: line.context.file.to_vec(),
        line: line.context.line,
    });
    Ok(())
}

/// The reply of a loaded message, for `status`.
fn message_reply(line: &mut Line, index: usize, body: Body) -> Outcome {
    let reply = Reply {
        status: ERROR_CODES[index],
        content_type: None,
        headers: Vec::new(),
        body,
    };
    add(
        line,
        Rule::Reply {
            index,
            reply: Some(Arc::new(reply)),
        },
    )
}

/// `<keyword> : <error>`
fn failed(line: &Line, error: &[u8]) -> super::keywords::Failure {
    alert(&[line.arg(0), b" : ", error])
}

fn two_arguments(line: &Line, second: &str) -> Outcome {
    let keyword = line.arg(0);
    if line.arg(1).is_empty() || line.arg(2).is_empty() {
        let tail = msg!(" : expects <status_code> and <{}> as arguments.\n", second);
        return Err(alert(&[keyword, tail.as_slice()]));
    }
    if !line.arg(3).is_empty() {
        return Err(alert(&[keyword, b" : expects exactly two arguments.\n"]));
    }
    Ok(())
}

fn status_index(line: &Line, status: i32) -> Result<usize, super::keywords::Failure> {
    ERROR_CODES
        .iter()
        .position(|&c| i32::from(c) == status)
        .ok_or_else(|| {
            let message = msg!("status code '{}' not handled.", status);
            failed(line, message.as_slice())
        })
}

fn errorfile(line: &mut Line) -> Outcome {
    two_arguments(line, "file")?;
    let index = status_index(line, atol(line.arg(1)) as i32)?;
    let path = line.statement.arg(2);
    match error_file(line.context, path) {
        Ok(message) => message_reply(line, index, Body::ErrorFile(message)),
        Err(error) => Err(failed(line, &error)),
    }
}

/// `errorloc`, `errorloc302` and `errorloc303`
fn errorloc(line: &mut Line) -> Outcome {
    two_arguments(line, "url")?;
    let code = if line.arg(0) == b"errorloc303" {
        303
    } else {
        302
    };
    let status = atol(line.arg(1)) as i32;
    let index = status_index(line, status)?;
    let limits = limits(line.context);
    let url = line.statement.arg(2);
    let messages = &mut line.context.proxies.messages;
    match messages.redirect(code, status, url, limits) {
        Ok(message) => message_reply(line, index, Body::ErrorFile(message)),
        Err(error) => Err(failed(line, &error)),
    }
}

fn errorfiles(line: &mut Line) -> Outcome {
    let name = line.statement.arg(1);
    if name.is_empty() {
        return Err(alert(&[line.arg(0), b" : expects <name> as argument."]));
    }
    let mut imports: Imports = [Import::No; ERROR_CODES.len()];
    if line.arg(2).is_empty() {
        imports = [Import::Implicit; ERROR_CODES.len()];
    } else {
        for word in line.statement.args_from(2) {
            let index = status_index(line, atol(word) as i32)?;
            imports[index] = Import::Explicit;
        }
    }
    let name = name.to_vec();
    add(line, Rule::Section { name, imports })
}

fn http_error(line: &mut Line) -> Outcome {
    let words: Vec<&[u8]> = line.statement.args_from(0).collect();
    let mut at = 1;
    let parsed = reply::parse(
        line.context,
        line.proxy,
        val::REQUEST | val::RESPONSE,
        ArgContext::Herr,
        &words,
        &mut at,
        0,
    );
    let parsed = parsed.map_err(|error| failed(line, &error))?;
    let status = parsed.status;
    if status == 0 {
        return Err(failed(line, b"expects at least a <status> as arguments.\n"));
    }
    let Some(index) = ERROR_CODES.iter().position(|&c| c == status) else {
        let message = msg!(": status code '{}' not handled.", status);
        return Err(alert(&[line.arg(0), message.as_slice()]));
    };
    if let Some(extra) = words.get(at) {
        let message = [b"unknown keyword '", *extra, b"'."].concat();
        return Err(failed(line, &message));
    }
    match parsed.body {
        Body::ErrorFiles(name) => {
            let mut imports: Imports = [Import::No; ERROR_CODES.len()];
            imports[index] = Import::Explicit;
            add(line, Rule::Section { name, imports })
        }
        Body::ErrorMessage => add(line, Rule::Reply { index, reply: None }),
        _ => {
            let reply = Some(Arc::new(*parsed));
            add(line, Rule::Reply { index, reply })
        }
    }
}

/// Alerts about `errorfiles` sections that do not exist and warns about the
/// statuses they lack.
pub(super) fn check(
    diag: &mut Diagnostics,
    sections: &[ErrorsSection<Arc<Reply>>],
    proxy: &Proxy,
) -> ErrorCode {
    let mut status = ErrorCode::empty();
    let name = &proxy.name;
    for ErrorRule { rule, file, line } in &proxy.errors.rules {
        let Rule::Section {
            name: wanted,
            imports,
        } = rule
        else {
            continue;
        };
        let Some(section) = sections.iter().find(|s| s.name == wanted.as_slice()) else {
            diag.alert(msg!(
                "proxy '{}': unknown http-errors section '{}' (at {}:{}).",
                name,
                wanted,
                file,
                line
            ));
            status |= ErrorCode::ALERT_FATAL;
            continue;
        };
        for ((code, import), reply) in ERROR_CODES.iter().zip(imports).zip(&section.replies) {
            if *import == Import::Explicit && reply.is_none() {
                diag.warning(msg!(
                    "config: proxy '{}' : status '{}' not declared in http-errors section \
                     '{}' (at {}:{}).",
                    name,
                    code,
                    wanted,
                    file,
                    line
                ));
                status |= ErrorCode::WARN;
            }
        }
    }
    status
}

/// Applies the lines in order to get the reply of each status.
pub(super) fn finalize(sections: &[ErrorsSection<Arc<Reply>>], proxy: &mut Proxy) {
    let Errors { rules, replies } = &mut proxy.errors;
    for ErrorRule { rule, .. } in rules {
        match rule {
            Rule::Reply { index, reply } => replies[*index].clone_from(reply),
            Rule::Section { name, imports } => {
                let Some(section) = sections.iter().find(|s| s.name == *name) else {
                    continue;
                };
                for ((slot, import), from) in replies.iter_mut().zip(imports).zip(&section.replies)
                {
                    if *import != Import::No && from.is_some() {
                        slot.clone_from(from);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::proxy::tests::{accepted, messages};

    #[test]
    fn replies_come_from_lines_and_sections_in_order() {
        let proxies = accepted(
            "defaults\n mode http\n timeout client 1s\n errorloc 503 /first\n\
             frontend f\n bind :1\n errorloc303 500 /own\n errorfiles s\n\
             http-errors s\n",
        );
        let errors = &proxies.list[0].errors;
        let status = |code: u16| {
            errors.replies[hap_http::status::error_index(code)]
                .as_ref()
                .map(|r| r.status)
        };
        assert_eq!(
            (status(503), status(500), status(400)),
            (Some(503), Some(500), None)
        );
    }

    #[test]
    fn missing_sections_and_statuses() {
        let text = messages(
            "frontend f\n bind :1\n mode http\n timeout client 1s\n errorfiles x\n \
             errorfiles s 503\nhttp-errors s\n",
        );
        assert_eq!(
            text,
            [
                "proxy 'f': unknown http-errors section 'x' (at t.cfg:5).",
                "config: proxy 'f' : status '503' not declared in http-errors section 's' (at \
                 t.cfg:6).",
            ]
        );
    }
}
