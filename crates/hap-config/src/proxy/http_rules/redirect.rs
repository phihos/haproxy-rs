//! `redirect`, as a keyword of its own and as an action.
//! C: http_rules.c: http_parse_redirect_rule()

use hap_core::number::atol;
use hap_sample::acl::Condition;
use hap_sample::expr::ArgContext;
use hap_sample::logformat::{self, LogFormat, options};

use super::actions::{Args, Parsed};
use super::{Action, RuleSet};
use crate::parse::Context;
use crate::proxy::Proxy;
use crate::proxy::sample::with_env;
use crate::proxy::switching::condition;

/// Where to send the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    Location,
    /// The path is appended.
    Prefix,
    /// Host and path are appended.
    Scheme,
}

/// A text of a redirect: log-format in rules, plain for the `redirect` line.
#[derive(Debug, Clone)]
pub enum RedirectText {
    Plain(Vec<u8>),
    Format(Box<LogFormat>),
}

#[derive(Debug, Clone)]
pub struct Redirect {
    pub kind: RedirectKind,
    /// `None` for the prefix `/` in a rule, which adds nothing.
    pub destination: Option<RedirectText>,
    /// The value of `Set-Cookie`.
    pub cookie: Option<RedirectText>,
    pub status: u16,
    pub drop_query: bool,
    pub keep_query: bool,
    pub append_slash: bool,
    pub ignore_empty: bool,
}

/// Parses the words of a redirect. `formats` says that the texts are
/// log-format strings, as they are in rules.
pub(super) fn parse(
    context: &mut Context,
    proxy: &mut Proxy,
    set: RuleSet,
    formats: bool,
    words: &[&[u8]],
) -> Result<(Redirect, Option<Condition>), Vec<u8>> {
    let word = |i: usize| words.get(i).copied().unwrap_or_default();
    let (mut kind, mut destination) = (None, &b""[..]);
    // The text and how it is used: 0 clears, 1 sets, 2 sets a log-format.
    let mut cookie: Option<(&[u8], u8)> = None;
    let mut redirect = Redirect {
        kind: RedirectKind::Location,
        destination: None,
        cookie: None,
        status: 302,
        drop_query: false,
        keep_query: false,
        append_slash: false,
        ignore_empty: false,
    };
    let mut built = None;
    let mut i = 0;
    while !word(i).is_empty() {
        let keyword = word(i);
        let value = word(i + 1);
        let takes = matches!(
            keyword,
            b"location"
                | b"prefix"
                | b"scheme"
                | b"set-cookie"
                | b"set-cookie-fmt"
                | b"clear-cookie"
                | b"code"
        );
        if takes {
            if value.is_empty() {
                return Err([b"missing argument for '", keyword, b"'"].concat());
            }
            i += 1;
        }
        match keyword {
            b"location" => (kind, destination) = (Some(RedirectKind::Location), value),
            b"prefix" => (kind, destination) = (Some(RedirectKind::Prefix), value),
            b"scheme" => (kind, destination) = (Some(RedirectKind::Scheme), value),
            b"set-cookie" => cookie = Some((value, 1)),
            b"set-cookie-fmt" => cookie = Some((value, 2)),
            b"clear-cookie" => cookie = Some((value, 0)),
            b"code" => {
                let code = atol(value) as i32;
                if !matches!(code, 301..=303 | 307 | 308) {
                    return Err([
                        b"'",
                        keyword,
                        b"': unsupported HTTP code '",
                        value,
                        b"' (must be one of 301, 302, 303, 307 or 308)",
                    ]
                    .concat());
                }
                redirect.status = code as u16;
            }
            b"drop-query" => redirect.drop_query = true,
            b"keep-query" => redirect.keep_query = true,
            b"append-slash" => redirect.append_slash = true,
            b"ignore-empty" => redirect.ignore_empty = true,
            b"if" | b"unless" => {
                let rest = words.get(i..).unwrap_or_default();
                let parsed = condition(context, proxy, rest)
                    .map_err(|error| [b"error in condition: ", error.as_bytes()].concat())?;
                built = Some(parsed);
                break;
            }
            _ => {
                return Err([
                    b"expects 'code', 'prefix', 'location', 'scheme', 'set-cookie', \
                      'set-cookie-fmt', 'clear-cookie', 'drop-query', 'keep-query', \
                      'ignore-empty' or 'append-slash' (was '",
                    keyword,
                    b"')",
                ]
                .concat());
            }
        }
        i += 1;
    }
    let Some(kind) = kind else {
        return Err(b"redirection type expected ('prefix', 'location', or 'scheme')".to_vec());
    };
    if set.is_response() && kind != RedirectKind::Location {
        return Err(b"response only supports redirect type 'location'".to_vec());
    }
    redirect.kind = kind;

    let places = set.places(proxy.caps);
    let mut compile = |text: &[u8]| {
        with_env(context, proxy, ArgContext::Rdr, |env| {
            logformat::compile(text, env, options::HTTP, places)
        })
        .map(|format| RedirectText::Format(Box::new(format)))
        .map_err(String::into_bytes)
    };
    if !formats {
        redirect.destination = Some(RedirectText::Plain(destination.to_vec()));
    } else if !(kind == RedirectKind::Prefix && destination == b"/") {
        redirect.destination = Some(compile(destination)?);
    }
    if let Some((name, how)) = cookie {
        redirect.cookie = Some(match how {
            0 => RedirectText::Plain([name, b"; path=/; Max-Age=0;"].concat()),
            1 => RedirectText::Plain([name, b"; path=/;"].concat()),
            _ => compile(&[name, b"; path=/;"].concat())?,
        });
    }
    Ok((redirect, built))
}

/// `http-request redirect` and `http-response redirect`, which read their
/// condition themselves.
pub(super) fn action(a: &mut Args) -> Parsed {
    let words = a.words.get(a.at..).unwrap_or_default();
    let (redirect, condition) = parse(a.context, a.proxy, a.set, true, words)?;
    a.at = a.words.len();
    a.condition = condition;
    Ok(Action::Redirect(Box::new(redirect)))
}
