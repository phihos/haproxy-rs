//! The actions which change the start line and the headers.
//! C: http_act.c

use hap_core::msg;
use std::sync::Arc;

use hap_http::chars::is_token;
use hap_sample::regex::Regex;

use super::actions::{Args, Parsed};
use super::{Action, LinePart, NameMatch};

/// `set-header`, `add-header` and `early-hint`
pub(super) fn set_header(a: &mut Args) -> Parsed {
    let (name, value) = (a.peek(0), a.peek(1));
    if name.is_empty() || value.is_empty() {
        return Err(b"expects exactly 2 arguments".to_vec());
    }
    let value = a.http_format(value)?;
    // Only said: some such names work all the same.
    let bad = name
        .iter()
        .enumerate()
        .find(|&(i, &c)| !is_token(c) && !(i == 0 && c == b':'));
    a.warning = bad.map(|(_, &c)| {
        [
            b"header name '",
            name,
            b"' contains forbidden character '",
            &[c],
            b"'",
        ]
        .concat()
    });
    a.at += 2;
    let name = name.to_vec();
    Ok(match a.action().first() {
        Some(b's') => Action::SetHeader { name, value },
        Some(b'a') => Action::AddHeader { name, value },
        _ => Action::EarlyHint { name, value },
    })
}

/// `set-headers-bin` and `add-headers-bin`
pub(super) fn set_headers_bin(a: &mut Args) -> Parsed {
    if a.peek(0).is_empty() {
        return Err(
            b"expects exactly one argument or three arguments <headers> prefix <pfx>".to_vec(),
        );
    }
    let places = a.set.places(a.proxy.caps);
    let headers = a.expression_at(places, None)?;
    let mut prefix = None;
    if a.peek(0) == b"prefix" {
        a.at += 1;
        if a.peek(0).is_empty() {
            return Err(
                b"expects 1 argument: <headers>; or 3 arguments: <headers> prefix <pfx>".to_vec(),
            );
        }
        prefix = Some(a.peek(0).to_vec());
        a.at += 1;
    }
    Ok(Action::SetHeadersBin {
        headers,
        prefix,
        replace: a.action().first() == Some(&b's'),
    })
}

/// How the `-m` argument says to compare names, if it is a method for them.
/// A regex is not one of these.
/// Compiles the regex of a rule.
fn regex(a: &mut Args, source: &[u8]) -> Result<Arc<Regex>, Vec<u8>> {
    let regex = Regex::new(source, false)?;
    if regex.unrunnable() {
        let context = &mut *a.context;
        context
            .unserved
            .add_regex(source, context.file, context.line);
    }
    Ok(Arc::new(regex))
}

fn matching(word: &[u8]) -> Result<NameMatch, Vec<u8>> {
    Ok(match word {
        b"str" => NameMatch::Exact,
        b"beg" => NameMatch::Prefix,
        b"end" => NameMatch::Suffix,
        b"sub" => NameMatch::Substring,
        _ => return Err([b"-m with unsupported matching method '", word, b"'"].concat()),
    })
}

/// `del-header <name> [-m <method>]`
pub(super) fn del_header(a: &mut Args) -> Parsed {
    let name = a.peek(0);
    if name.is_empty() {
        return Err(b"expects at least 1 argument".to_vec());
    }
    let mut how = NameMatch::Exact;
    if a.peek(1) == b"-m" {
        a.at += 2;
        how = match a.peek(0) {
            b"" => return Err(b"-m flag expects exactly 1 argument".to_vec()),
            // The name is the expression.
            b"reg" => NameMatch::Regex(regex(a, name)?),
            word => matching(word)?,
        };
    }
    a.at += 1;
    Ok(Action::DelHeader {
        name: name.to_vec(),
        matching: how,
    })
}

/// `del-headers-bin <names> [-m <method>]`
pub(super) fn del_headers_bin(a: &mut Args) -> Parsed {
    if a.peek(0).is_empty() {
        return Err(b"expects at least 1 argument".to_vec());
    }
    let places = a.set.places(a.proxy.caps);
    let names = a.expression_at(places, None)?;
    let mut how = NameMatch::Exact;
    if a.peek(0) == b"-m" {
        a.at += 1;
        how = match a.peek(0) {
            b"" => return Err(b"-m flag expects exactly 1 argument".to_vec()),
            b"reg" => {
                return Err(
                    b"-m reg is unsupported with del-headers-bin due to performance reasons"
                        .to_vec(),
                );
            }
            word => matching(word)?,
        };
        a.at += 1;
    }
    Ok(Action::DelHeadersBin {
        names,
        matching: how,
    })
}

/// `replace-header` and `replace-value`: `<name> <regex> <format>`
pub(super) fn replace_header(a: &mut Args) -> Parsed {
    let (name, source, text) = (a.peek(0), a.peek(1), a.peek(2));
    if name.is_empty() || source.is_empty() || text.is_empty() {
        return Err(b"expects exactly 3 arguments".to_vec());
    }
    let regex = regex(a, source)?;
    let value = a.http_format(text)?;
    a.at += 3;
    Ok(Action::ReplaceHeader {
        name: name.to_vec(),
        regex,
        value,
        each_value: a.action() == b"replace-value",
    })
}

fn line_part(action: &[u8]) -> LinePart {
    match action {
        b"set-path" | b"replace-path" => LinePart::Path,
        b"set-pathq" | b"replace-pathq" => LinePart::PathAndQuery,
        b"set-query" => LinePart::Query,
        _ => LinePart::Uri,
    }
}

/// `replace-path`, `replace-pathq` and `replace-uri`: `<regex> <format>`
pub(super) fn replace_line(a: &mut Args) -> Parsed {
    let (source, text) = (a.peek(0), a.peek(1));
    if source.is_empty() || text.is_empty() || !a.ends(2) {
        return Err(b"expects exactly 2 arguments <match-regex> and <replace-format>".to_vec());
    }
    let regex = regex(a, source).map_err(|error| msg!("failed to parse the regex : {}", error))?;
    let value = a.http_format(text)?;
    a.at += 2;
    Ok(Action::ReplaceLine {
        part: line_part(a.action()),
        regex,
        value,
    })
}

/// `set-method`, `set-path`, `set-pathq`, `set-query` and `set-uri`
pub(super) fn set_line(a: &mut Args) -> Parsed {
    let text = a.peek(0);
    if text.is_empty() || !a.ends(1) {
        return Err(b"expects exactly 1 argument <format>".to_vec());
    }
    let value = a.http_format(text)?;
    a.at += 1;
    Ok(match a.action() {
        b"set-method" => Action::SetMethod(value),
        action => Action::SetLine {
            part: line_part(action),
            value,
        },
    })
}
