//! `expect`: what the bytes or the HTTP response a server sent are held
//! against, and what a check says when they fit or do not.
//! C: tcpcheck.c: tcpcheck_eval_expect(), tcpcheck_eval_expect_http(),
//! tcpcheck_expect_onerror_message(), tcpcheck_expect_onsuccess_message()

use std::borrow::Cow;

use hap_config::proxy::checks::{
    Expect, HeaderName, HeaderValue, Matcher, NameMethod, Protocol, Step, Text,
};
use hap_http::message::{Block, Message, NameMatch};
use hap_sample::{Data, SmpType, opt};

use super::context::CheckContext;
use super::custom;
use super::status::Status;

/// What a step leads to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Eval {
    /// More bytes are needed.
    pub wait: bool,
    /// The check ends here.
    pub stop: bool,
    /// A result to record.
    pub report: Option<(Status, Vec<u8>)>,
}

impl Eval {
    pub fn next() -> Eval {
        Eval::default()
    }

    pub fn wait() -> Eval {
        Eval {
            wait: true,
            ..Eval::default()
        }
    }

    pub fn stop() -> Eval {
        Eval {
            stop: true,
            ..Eval::default()
        }
    }

    pub fn fail(status: Status, message: Vec<u8>) -> Eval {
        Eval {
            wait: false,
            stop: true,
            report: Some((status, message)),
        }
    }
}

/// The step as messages number it (`tcpcheck_get_step_id`).
pub fn step_id(step: &Step, implicit_connect: bool) -> u32 {
    if step.index == 0 && implicit_connect {
        0
    } else {
        step.index + 1
    }
}

/// What the expect rule and its surroundings are for messages.
#[derive(Clone, Copy)]
pub struct About<'a> {
    pub step: &'a Step,
    pub expect: &'a Expect,
    pub protocol: Protocol,
    /// No rule follows which talks to the server.
    pub last_step: bool,
}

fn render(format: &hap_sample::logformat::LogFormat, ctx: &mut CheckContext<'_>) -> Vec<u8> {
    let size = ctx.bufsize();
    format.render(ctx, size)
}

/// `status-code`, which sets the check's code.
fn status_code(expect: &Expect, ctx: &mut CheckContext<'_>, code: &mut i32) {
    // As a string first, which casts to a number where bytes would not.
    if let Some(expr) = &expect.status_code
        && let Some(mut sample) = expr.fetch_as(opt::DIR_RES | opt::FINAL, SmpType::Str, ctx)
        && sample.data.convert(SmpType::Sint)
        && let Data::Sint(value) = sample.data
    {
        *code = value as i32;
    }
}

fn comment(message: &mut Vec<u8>, step: &Step) {
    if let Some(comment) = &step.comment {
        message.extend_from_slice(b" comment: ");
        message.extend_from_slice(comment);
    }
}

/// The message of a failed expect rule. `matched`: what was not wanted is
/// there. `info` is what a protocol has to say, `empty` that nothing came.
pub fn failure_message(
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    matched: bool,
    info: &[u8],
    empty: bool,
    code: &mut i32,
) -> Vec<u8> {
    let About {
        step,
        expect,
        protocol,
        ..
    } = about;
    let number = step.index + 1;
    let mut message = info.to_vec();
    if !info.is_empty() {
    } else if let Some(format) = &expect.on_error {
        message = render(format, ctx);
    } else if empty {
        message = format!("TCPCHK got an empty response at step {number}").into_bytes();
    } else if matches!(protocol, Protocol::Tcp | Protocol::Http) {
        message = if matched {
            "TCPCHK matched unwanted content"
        } else {
            "TCPCHK did not match content"
        }
        .into();
        let what: Cow<'_, [u8]> = match &expect.matcher {
            Matcher::Status(_) => Cow::Borrowed(b"(status codes)"),
            Matcher::String(text) | Matcher::Body(text) => {
                Cow::Owned([b" '", &text[..], b"'"].concat())
            }
            Matcher::Binary(_) => Cow::Borrowed(b" (binary)"),
            Matcher::StringRegex(_) | Matcher::StatusRegex(_) | Matcher::BodyRegex(_) => {
                Cow::Borrowed(b" (regex)")
            }
            Matcher::BinaryRegex(_) => Cow::Borrowed(b" (binary regex)"),
            Matcher::StringFormat(_) | Matcher::BodyFormat(_) => {
                Cow::Borrowed(b" (log-format string)")
            }
            Matcher::BinaryFormat(_) => Cow::Borrowed(b" (log-format binary)"),
            Matcher::Custom(_) => Cow::Borrowed(b" (custom function)"),
            Matcher::Header(_) => Cow::Borrowed(b" (header pattern)"),
        };
        message.extend_from_slice(&what);
        message.extend_from_slice(format!(" at step {number}").as_bytes());
    }
    comment(&mut message, step);
    status_code(expect, ctx, code);
    message
}

/// The message of a check whose last step is an expect rule that fit.
pub fn success_message(about: About<'_>, ctx: &mut CheckContext<'_>, code: &mut i32) -> Vec<u8> {
    let About {
        expect, protocol, ..
    } = about;
    let message = match &expect.on_success {
        Some(format) => render(format, ctx),
        None if protocol == Protocol::Tcp => b"(tcp-check)".to_vec(),
        None => Vec::new(),
    };
    status_code(expect, ctx, code);
    message
}

/// Where `needle` is in `text`; nothing is found in nothing.
fn contains(text: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(text, needle).is_some()
}

/// `dump_binary()`
fn hexadecimal(data: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    data.iter()
        .flat_map(|&c| [DIGITS[usize::from(c >> 4)], DIGITS[usize::from(c & 15)]])
        .collect()
}

/// The bytes hexadecimal digits stand for (`parse_binary`).
pub fn parse_hexadecimal(text: &[u8]) -> Option<Vec<u8>> {
    let digit = |c: u8| char::from(c).to_digit(16);
    let pairs = text.chunks(2);
    pairs
        .map(|pair| match *pair {
            [high, low] => Some((digit(high)? * 16 + digit(low)?) as u8),
            _ => None,
        })
        .collect()
}

/// An expect rule of a check which speaks no HTTP. `last`: no more will come.
pub fn raw(about: About<'_>, ctx: &mut CheckContext<'_>, last: bool, code: &mut i32) -> Eval {
    let About { expect, .. } = about;
    let size = ctx.bufsize();
    let last = last || ctx.received.len() >= size;
    let have = ctx.received.len();
    if !last {
        let wanted = match &expect.matcher {
            Matcher::String(text) | Matcher::Binary(text) => text.len(),
            _ => 0,
        };
        if have < wanted || usize::try_from(expect.min_recv).is_ok_and(|min| have < min) {
            return Eval::wait();
        }
    }
    let status = expect.error_status.map_or(Status::L7Response, Status::from);
    let mut failed = |ctx: &mut CheckContext<'_>, status, matched, info: &[u8]| {
        let empty = ctx.received.is_empty();
        Eval::fail(
            status,
            failure_message(about, ctx, matched, info, empty, code),
        )
    };
    let matched = match &expect.matcher {
        Matcher::String(text) | Matcher::Binary(text) => contains(&ctx.received, text),
        Matcher::StringRegex(regex) => {
            regex.is_match(&ctx.received[..have.min(size.saturating_sub(1))])
        }
        Matcher::BinaryRegex(regex) => {
            let digits = hexadecimal(&ctx.received);
            regex.is_match(&digits[..digits.len().min(size.saturating_sub(1))])
        }
        Matcher::StringFormat(format) | Matcher::BinaryFormat(format) => {
            let mut wanted = render(format, ctx);
            if wanted.is_empty() {
                let why = b"log-format string evaluated to an empty string";
                return failed(ctx, Status::L7Response, false, why);
            }
            if matches!(expect.matcher, Matcher::BinaryFormat(_)) {
                let Some(bytes) = parse_hexadecimal(&wanted) else {
                    let why = b"Failed to parse hexastring resulting of eval of a \
                                log-format string";
                    return failed(ctx, Status::L7Response, false, why);
                };
                wanted = bytes;
            }
            if ctx.received.len() < wanted.len() {
                if !last {
                    return Eval::wait();
                }
                return failed(ctx, status, expect.inverted, b"");
            }
            contains(&ctx.received, &wanted)
        }
        Matcher::Custom(kind) => {
            if have != 0 || expect.allow_empty {
                return custom::expect(*kind, about, ctx, last, code);
            }
            // Nothing is nothing its function could take.
            expect.inverted
        }
        // HTTP matchers are only compiled for HTTP checks.
        _ => return Eval::stop(),
    };
    // Without `min-recv` a mismatch is not yet the end of it.
    if !matched && !last && expect.min_recv == -1 {
        return Eval::wait();
    }
    if matched != expect.inverted {
        return Eval::next();
    }
    failed(ctx, status, matched, b"")
}

/// The text of a `Text`, rendered if it is a format.
fn text<'a>(text: &'a Text, ctx: &mut CheckContext<'_>) -> Cow<'a, [u8]> {
    match text {
        Text::Plain(text) => Cow::Borrowed(text),
        Text::Format(format) => Cow::Owned(render(format, ctx)),
    }
}

/// Whether a header of the response fits `hdr` or `fhdr`. The error is what
/// is wrong with the rule itself.
fn header(
    rule: &hap_config::proxy::checks::HeaderMatch,
    ctx: &mut CheckContext<'_>,
    message: &Message,
) -> Result<bool, &'static [u8]> {
    let empty: &[u8] = b"log-format string evaluated to an empty string";
    let name_text = match &rule.name {
        HeaderName::Compare(_, name) => {
            let value = text(name, ctx);
            if value.is_empty() && matches!(name, Text::Format(_)) {
                return Err(empty);
            }
            value
        }
        HeaderName::Regex(_) => Cow::Borrowed(&[][..]),
    };
    let value_text = match &rule.value {
        Some(HeaderValue::Compare(_, value)) => {
            let rendered = text(value, ctx);
            if rendered.is_empty() && matches!(value, Text::Format(_)) {
                return Err(empty);
            }
            rendered
        }
        _ => Cow::Borrowed(&[][..]),
    };
    let matches_name = |name: &[u8]| match &rule.name {
        HeaderName::Regex(regex) => regex.is_match(name),
        HeaderName::Compare(..) => false,
    };
    let name = match &rule.name {
        HeaderName::Compare(NameMethod::Exact, _) => NameMatch::Exact(&name_text),
        HeaderName::Compare(NameMethod::Prefix, _) => NameMatch::Prefix(&name_text),
        HeaderName::Compare(NameMethod::Suffix, _) => NameMatch::Suffix(&name_text),
        HeaderName::Compare(NameMethod::Substring, _) => NameMatch::Substring(&name_text),
        HeaderName::Regex(_) => NameMatch::Matching(&matches_name),
    };
    // Without a value to compare the whole field is one.
    let full = rule.full || rule.value.is_none();
    let mut position = None;
    loop {
        let matching = match &rule.name {
            HeaderName::Regex(_) => NameMatch::Matching(&matches_name),
            _ => name,
        };
        position = message.find_header_matching(matching, position.as_ref(), full);
        let Some(found) = &position else {
            return Ok(false);
        };
        let value = message.header_value(found);
        let fits = match &rule.value {
            None => true,
            Some(HeaderValue::Regex(regex)) => regex.is_match(value),
            Some(HeaderValue::Compare(method, _)) => match method {
                NameMethod::Exact => value == &value_text[..],
                NameMethod::Prefix => value.starts_with(&value_text),
                NameMethod::Suffix => value.ends_with(&value_text),
                NameMethod::Substring => value_text.is_empty() || contains(value, &value_text),
            },
        };
        if fits {
            return Ok(true);
        }
    }
}

/// An expect rule of an HTTP check. `response` is in `ctx.response`, which the
/// fetches of the rule read.
pub fn http(about: About<'_>, ctx: &mut CheckContext<'_>, last: bool, code: &mut i32) -> Eval {
    let Some(message) = ctx.response.take() else {
        return Eval::stop();
    };
    // The matchers borrow it while formats read it through the context.
    let copy = message.clone();
    ctx.response = Some(message);
    http_with(about, ctx, &copy, last, code)
}

fn http_with(
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    message: &Message,
    last: bool,
    code: &mut i32,
) -> Eval {
    let About { expect, .. } = about;
    let failed = |ctx: &mut CheckContext<'_>, status, info: &[u8], code: &mut i32| {
        let empty = message.is_empty();
        Eval::fail(
            status,
            failure_message(about, ctx, false, info, empty, code),
        )
    };
    let Some(line) = message.status_line() else {
        if last {
            return failed(ctx, Status::L7Response, b"", code);
        }
        return Eval::wait();
    };
    *code = i32::from(line.status);
    let configured = expect.error_status.map(Status::from);
    // The reason of the response says what is wrong, unless the rule does.
    let reason = || match expect.on_error {
        Some(_) => Vec::new(),
        None => line.reason.to_vec(),
    };
    let (matched, status, info) = match &expect.matcher {
        Matcher::Status(codes) => {
            let status = u32::from(line.status);
            let matched = codes
                .iter()
                .any(|&(low, high)| low <= status && status <= high);
            (matched, configured.unwrap_or(Status::L7Status), reason())
        }
        Matcher::StatusRegex(regex) => (
            regex.is_match(&line.code),
            configured.unwrap_or(Status::L7Status),
            reason(),
        ),
        Matcher::Header(rule) => match header(rule, ctx, message) {
            Ok(matched) => (matched, configured.unwrap_or(Status::L7Status), reason()),
            Err(why) => return failed(ctx, Status::L7Response, why, code),
        },
        Matcher::Body(_) | Matcher::BodyRegex(_) | Matcher::BodyFormat(_) => {
            let body: Vec<u8> = message
                .blocks()
                .filter_map(|block| match block {
                    Block::Data(data) => Some(data.as_slice()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .concat();
            let why = |text: &str| match expect.on_error {
                Some(_) => Vec::new(),
                None => text.into(),
            };
            if body.is_empty() {
                if !last {
                    return Eval::wait();
                }
                let status = configured.unwrap_or(Status::L7Response);
                let info = why("HTTP content check could not find a response body");
                return failed(ctx, status, &info, code);
            }
            let wanted = match &expect.matcher {
                Matcher::BodyFormat(format) => {
                    let wanted = render(format, ctx);
                    if wanted.is_empty() {
                        let why = b"log-format string evaluated to an empty string";
                        return failed(ctx, Status::L7Response, why, code);
                    }
                    Some(Cow::Owned(wanted))
                }
                Matcher::Body(text) => Some(Cow::Borrowed(&text[..])),
                _ => None,
            };
            if !last
                && (wanted.as_ref().is_some_and(|w| body.len() < w.len())
                    || usize::try_from(expect.min_recv).is_ok_and(|min| body.len() < min))
            {
                return Eval::wait();
            }
            let matched = match (&expect.matcher, wanted) {
                (Matcher::BodyRegex(regex), _) => regex.is_match(&body),
                (_, Some(wanted)) => contains(&body, &wanted),
                _ => false,
            };
            if !matched && !last && expect.min_recv == -1 {
                return Eval::wait();
            }
            let info = why(if expect.inverted {
                "HTTP check matched unwanted content"
            } else {
                "HTTP content check did not match"
            });
            (matched, configured.unwrap_or(Status::L7Response), info)
        }
        // Only compiled for checks which speak no HTTP.
        _ => return Eval::stop(),
    };
    if matched != expect.inverted {
        Eval::next()
    } else {
        failed(ctx, status, &info, code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_both_ways() {
        assert_eq!(hexadecimal(b"\x00\xaf"), b"00AF");
        assert_eq!(parse_hexadecimal(b"00aF"), Some(vec![0, 175]));
        assert_eq!(parse_hexadecimal(b"0"), None);
        assert_eq!(parse_hexadecimal(b"zz"), None);
    }
}
