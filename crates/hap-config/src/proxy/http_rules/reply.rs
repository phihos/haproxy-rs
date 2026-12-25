//! The reply of `return` and `deny`.
//! C: http_htx.c: http_parse_http_reply()

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use hap_core::fingerprint::best_match;
use hap_core::number::atol;
use hap_http::error_file::{Limits, ReadError};
use hap_http::message::Message;
use hap_http::status::ERROR_CODES;
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat, options};

use super::actions::{Args, Parsed};
use super::{Action, RuleSet};
use crate::parse::Context;
use crate::proxy::Proxy;
use crate::proxy::sample::with_env;

/// A response the proxy makes itself.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub content_type: Option<Vec<u8>>,
    pub headers: Vec<(Vec<u8>, LogFormat)>,
    pub body: Body,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Body {
    Empty,
    /// The default error message of the status.
    ErrorMessage,
    /// `errorfile`
    ErrorFile(Arc<Message>),
    /// `errorfiles`: the `http-errors` section of that name.
    ErrorFiles(Vec<u8>),
    /// `string` and `file`
    Raw(Vec<u8>),
    /// `lf-string` and `lf-file`
    Format(Box<LogFormat>),
}

const KEYWORDS: &[&str] = &[
    "status",
    "content-type",
    "errorfiles",
    "default-errorfiles",
    "errorfile",
    "file",
    "string",
    "lf-file",
    "lf-string",
    "hdr",
];

/// `return ...`
pub(super) fn respond(a: &mut Args) -> Parsed {
    let words = a.words;
    let (places, arguments) = (a.set.places(a.proxy.caps), a.set.arguments());
    let (context, proxy) = (&mut *a.context, &mut *a.proxy);
    parse(context, proxy, places, arguments, words, &mut a.at, 200).map(Action::Return)
}

/// `deny [deny_status <code> | status <code>] [...]`
pub(super) fn deny(a: &mut Args) -> Parsed {
    let status = if a.set == RuleSet::Request { 403 } else { 502 };
    refusal(a, status).map(Action::Deny)
}

/// `tarpit ...`, with the arguments of `deny`.
pub(super) fn tarpit(a: &mut Args) -> Parsed {
    refusal(a, 500).map(Action::Tarpit)
}

fn refusal(a: &mut Args, status: u16) -> Result<Box<Reply>, Vec<u8>> {
    let (places, arguments) = (a.set.places(a.proxy.caps), a.set.arguments());
    let synthetic = |a: &mut Args, words: &[&[u8]]| {
        let (context, proxy) = (&mut *a.context, &mut *a.proxy);
        parse(context, proxy, places, arguments, words, &mut 0, status)
    };
    if a.ends(0) {
        return synthetic(a, &[b"default-errorfiles"]);
    }
    let mut renamed = a.words.to_vec();
    if a.peek(0) == b"deny_status" {
        if a.ends(2) {
            let code = a.peek(1);
            a.at += 2;
            return synthetic(a, &[b"status", code, b"default-errorfiles"]);
        }
        renamed[a.at] = b"status";
    }
    let (context, proxy) = (&mut *a.context, &mut *a.proxy);
    parse(
        context, proxy, places, arguments, &renamed, &mut a.at, status,
    )
}

pub(crate) fn parse(
    context: &mut Context,
    proxy: &mut Proxy,
    places: u32,
    arguments: ArgContext,
    words: &[&[u8]],
    at: &mut usize,
    default_status: u16,
) -> Result<Box<Reply>, Vec<u8>> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let needs = |i: usize, what: &str| {
        if word(i).is_empty() {
            Err([b"'", word(i - 1), b"' expects ", what.as_bytes()].concat())
        } else {
            Ok(word(i))
        }
    };
    let mut reply = Reply {
        status: default_status,
        content_type: None,
        headers: Vec::new(),
        body: Body::Empty,
    };
    // The keyword that chose the payload, and the text of a log-format one.
    let mut chosen: &[u8] = b"";
    let mut source: Option<Vec<u8>> = None;
    let mut is_format = false;
    let mut i = *at;
    while !matches!(word(i), b"" | b"if" | b"unless") {
        let keyword = word(i);
        let known = KEYWORDS.iter().any(|k| k.as_bytes() == keyword);
        if !known {
            let others = KEYWORDS.iter().map(|k| k.as_bytes());
            let mut message = [b"unknown keyword '", keyword, b"' in '", word(0), b"'."].concat();
            if let Some(best) = best_match(keyword, others.filter(|&k| k != keyword)) {
                message.extend([b" Maybe you meant '", best, b"' ?"].concat());
            }
            message.push(b'\n');
            return Err(message);
        }
        let payload = matches!(
            keyword,
            b"errorfiles"
                | b"default-errorfiles"
                | b"errorfile"
                | b"file"
                | b"string"
                | b"lf-file"
                | b"lf-string"
        );
        if payload {
            if !matches!(reply.body, Body::Empty) || is_format {
                return Err([
                    b"unexpected '",
                    keyword,
                    b"' argument, '",
                    chosen,
                    b"' already defined",
                ]
                .concat());
            }
            chosen = keyword;
        }
        i += 1;
        match keyword {
            b"status" => {
                let code = atol(needs(i, "<status_code> as argument")?) as i32;
                if !(200..=599).contains(&code) {
                    return Err(format!("Unexpected status code '{code}'").into_bytes());
                }
                reply.status = code as u16;
                i += 1;
            }
            b"content-type" => {
                reply.content_type = Some(needs(i, "<ctype> as argument")?.to_vec());
                i += 1;
            }
            b"default-errorfiles" => reply.body = Body::ErrorMessage,
            b"errorfiles" => {
                reply.body = Body::ErrorFiles(needs(i, "<name> as argument")?.to_vec());
                i += 1;
            }
            b"errorfile" => {
                let path = needs(i, "<fmt> as argument")?;
                reply.body = Body::ErrorFile(error_file(context, path)?);
                i += 1;
            }
            b"file" | b"lf-file" => {
                let path = needs(i, "<file> as argument")?;
                let mut content = read(context, path)?;
                if keyword == b"file" {
                    reply.body = Body::Raw(content);
                } else {
                    content.truncate(crate::text::c_str(&content).len());
                    source = Some(content);
                    is_format = true;
                }
                i += 1;
            }
            b"string" => {
                reply.body = Body::Raw(needs(i, "<str> as argument")?.to_vec());
                i += 1;
            }
            b"lf-string" => {
                source = Some(needs(i, "<fmt> as argument")?.to_vec());
                is_format = true;
                i += 1;
            }
            _ => {
                let (name, value) = (word(i), word(i + 1));
                if name.is_empty() || value.is_empty() {
                    return Err([
                        b"'",
                        word(i - 1),
                        b"' expects <name> and <value> as arguments",
                    ]
                    .concat());
                }
                let ignored = [
                    &b"content-length"[..],
                    b"transfer-encoding",
                    b"content-type",
                ];
                if ignored.iter().any(|h| name.eq_ignore_ascii_case(h)) {
                    context.warning(&[
                        b" : header '",
                        name,
                        b"' always ignored by the http reply.",
                    ]);
                } else {
                    let site = (places, arguments);
                    let value = log_format(context, proxy, site, value, options::HTTP)?;
                    reply.headers.push((name.to_vec(), *value));
                }
                i += 2;
            }
        }
    }
    *at = i;
    finish(context, proxy, (places, arguments), reply, chosen, source)
}

fn log_format(
    context: &mut Context,
    proxy: &mut Proxy,
    (places, arguments): (u32, ArgContext),
    text: &[u8],
    forced: u32,
) -> Result<Box<LogFormat>, Vec<u8>> {
    with_env(context, proxy, arguments, |env| {
        logformat::compile(text, env, forced, places)
    })
    .map(Box::new)
    .map_err(String::into_bytes)
}

fn read(context: &mut Context, path: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    let failed = |what: &str| [b"error ", what.as_bytes(), b" file '", path, b"'"].concat();
    let limit = context.global.tune.bufsize as u64;
    let check = |size: u64| {
        if size <= limit {
            return Ok(());
        }
        let sizes = format!("' exceeds the buffer size ({size} > {limit})");
        Err([b"file '", path, sizes.as_bytes()].concat())
    };
    let file = OsStr::from_bytes(path).as_ref();
    match context.system.read_file(file) {
        Ok(content) => check(content.len() as u64).map(|()| content),
        // C opens a directory and looks at its size before the read fails.
        Err(error) if error.kind() == io::ErrorKind::IsADirectory => {
            check(context.system.file_size(file))?;
            Err(failed("reading"))
        }
        Err(_) => Err(failed("opening")),
    }
}

/// `http_load_errorfile()`
pub(crate) fn error_file(context: &mut Context, path: &[u8]) -> Result<Arc<Message>, Vec<u8>> {
    let limits = limits(context);
    let system = context.system;
    let diag = &mut *context.diag;
    // C opens a directory and looks at its size before the read fails.
    let mut directory_size = 0;
    let message = context.proxies.messages.file(
        path,
        limits,
        || {
            let file = OsStr::from_bytes(path).as_ref();
            system.read_file(file).map_err(|error| match error.kind() {
                io::ErrorKind::IsADirectory => {
                    directory_size = system.file_size(file);
                    ReadError::Read
                }
                _ => ReadError::Open,
            })
        },
        |warning| diag.warning(warning),
    );
    if directory_size > limits.buffer_size as u64 {
        let size = format!("' larger than {} bytes. Truncating.", limits.buffer_size);
        diag.warning([b"custom error message file '", path, size.as_bytes()].concat());
    }
    message
}

/// The settings error messages depend on.
pub(crate) fn limits(context: &Context) -> Limits {
    let tune = &context.global.tune;
    Limits {
        buffer_size: tune.bufsize as usize,
        max_rewrite: usize::try_from(tune.max_rewrite).unwrap_or_default(),
        max_headers: usize::from(tune.max_http_headers),
    }
}

/// What can only be told once all words are read.
fn finish(
    context: &mut Context,
    proxy: &mut Proxy,
    site: (u32, ArgContext),
    mut reply: Reply,
    chosen: &[u8],
    source: Option<Vec<u8>>,
) -> Result<Box<Reply>, Vec<u8>> {
    let status = reply.status;
    let no_body = || format!("No body expected for {status} responses").into_bytes();
    let dropped_type = |context: &mut Context, reply: &mut Reply, why: &str| {
        if let Some(content_type) = reply.content_type.take() {
            context.warning(&[
                b" : content-type '",
                &content_type,
                b"' ignored by the http reply ",
                why.as_bytes(),
            ]);
        }
    };
    if let Some(text) = source {
        if matches!(status, 204 | 304) {
            return Err(no_body());
        }
        if reply.content_type.is_none() {
            return Err(b"a content type must be defined with a log-format payload".to_vec());
        }
        reply.body = Body::Format(log_format(context, proxy, site, &text, 0)?);
        return Ok(Box::new(reply));
    }
    match &reply.body {
        Body::Empty => dropped_type(
            context,
            &mut reply,
            "because neither errorfile nor payload defined.",
        ),
        Body::ErrorMessage | Body::ErrorFiles(_) | Body::ErrorFile(_) => {
            // A file brings its own status.
            if !matches!(reply.body, Body::ErrorFile(_)) && !ERROR_CODES.contains(&status) {
                let message = format!("status code '{status}' not handled by default with '");
                return Err([message.as_bytes(), chosen, b"' argument."].concat());
            }
            dropped_type(context, &mut reply, "when used with an errorfile.");
            if !reply.headers.is_empty() {
                context.warning(&[
                    b" : hdr parameters ignored by the http reply when used with an errorfile.",
                ]);
                reply.headers.clear();
            }
        }
        Body::Raw(body) => {
            let length = body.len();
            if matches!(status, 204 | 304) && length != 0 {
                return Err(no_body());
            }
            if reply.content_type.is_none() && length != 0 {
                return Err(b"a content type must be defined when non-empty payload is \
                            configured"
                    .to_vec());
            }
            if length == 0 {
                dropped_type(context, &mut reply, "when used with an empty payload.");
            }
            let tune = &context.global.tune;
            let room = i64::from(tune.bufsize) - length as i64;
            if room < i64::from(tune.max_rewrite) {
                context.warning(&[b" : ", hap_http::error_file::PAYLOAD_WARNING.as_bytes()]);
            }
        }
        Body::Format(_) => {}
    }
    Ok(Box::new(reply))
}
