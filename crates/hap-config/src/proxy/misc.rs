//! What is captured of messages for the logs: `capture` and `declare capture`.
//! C: cfgparse-listen.c: proxy_parse_capture(), proxy.c: proxy_parse_declare()

use hap_core::number::{atol, strtol};

use super::keywords::{Line, Outcome, Table, alert};
use super::{Caps, Mode, Proxy};
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::Global;

pub(super) const KEYWORDS: Table = &[("capture", capture), ("declare", declare)];

/// One slot of `req.hdr` or `res.hdr` captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureHeader {
    /// Empty for a slot that rules fill (`declare capture`).
    pub name: Vec<u8>,
    pub length: u32,
    /// Its number among the slots of its direction.
    pub index: u32,
}

/// What a frontend captures.
#[derive(Debug, Default, Clone)]
pub struct Captures {
    pub request: Vec<CaptureHeader>,
    pub response: Vec<CaptureHeader>,
    /// `capture cookie`: the name and the length.
    pub cookie: Option<(Vec<u8>, u32)>,
}

/// Takes the next slot of a direction.
fn add(line: &mut Line, response: bool, name: &[u8], length: u32) {
    let proxy = &mut *line.proxy;
    let (slots, count) = if response {
        (&mut proxy.captures.response, &mut proxy.response_captures)
    } else {
        (&mut proxy.captures.request, &mut proxy.request_captures)
    };
    slots.push(CaptureHeader {
        name: name.to_vec(),
        length,
        index: *count,
    });
    *count += 1;
}

fn capture(line: &mut Line) -> Outcome {
    line.warn_without(Caps::FE, "");
    let (keyword, what) = (line.statement.arg(0), line.statement.arg(1));
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            keyword,
            b" ",
            what,
            b"' not allowed in 'defaults' section.",
        ]));
    }
    let extra = line.arg(6);
    if !extra.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b" ",
            what,
            b"' cannot handle unexpected argument '",
            extra,
            b"'.",
        ]));
    }
    let bad_length = |keywords: &[&[u8]], value: &[u8]| {
        alert(&[
            b"'",
            &keywords.join(&b' '),
            b"': invalid length '",
            value,
            b"'.",
        ])
    };
    if what == b"cookie" {
        let value = line.statement.arg(4);
        if value.is_empty() {
            return Err(alert(&[
                b"'",
                keyword,
                b"' expects 'cookie' <cookie_name> 'len' <len>.",
            ]));
        }
        let length = atol(value);
        if !(0..=i64::from(i32::MAX)).contains(&length) {
            return Err(bad_length(&[keyword, what], value));
        }
        line.proxy.captures.cookie = Some((line.statement.arg(2).to_vec(), length as u32));
        line.context.not_served(b"capture cookie");
        return Ok(());
    }
    if !matches!(what, b"request" | b"response") || line.arg(2) != b"header" {
        return Err(alert(&[
            b"'",
            keyword,
            b"' expects 'cookie' or 'request header' or 'response header'.",
        ]));
    }
    let (name, value) = (line.statement.arg(3), line.statement.arg(5));
    if name.is_empty() || line.arg(4) != b"len" || value.is_empty() {
        return Err(alert(&[
            b"'",
            keyword,
            b" ",
            what,
            b"' expects 'header' <header_name> 'len' <len>.",
        ]));
    }
    let length = atol(value);
    if !(0..i64::from(i32::MAX)).contains(&length) {
        return Err(bad_length(&[keyword, what, b"header"], value));
    }
    add(line, what == b"response", name, length as u32);
    line.context.not_served(b"capture");
    Ok(())
}

fn declare(line: &mut Line) -> Outcome {
    let (keyword, what) = (line.statement.arg(0), line.statement.arg(1));
    let refuse = |tail: &[u8]| Err(alert(&[b"'", keyword, tail]));
    if line.proxy.caps.contains(Caps::DEF) {
        return refuse(b"' not available in default section");
    }
    if !line.proxy.caps.contains(Caps::FE) {
        return refuse(b"' only available in frontend or listen section");
    }
    if what.is_empty() {
        return refuse(
            b"' needs a second keyword that specify the type of declaration ('capture')",
        );
    }
    if what != b"capture" {
        return Err(alert(&[
            b"unknown declaration type '",
            what,
            b"' (supports 'capture')",
        ]));
    }
    let direction = line.statement.arg(2);
    let both = [keyword, b" ", what].concat();
    let failed = |tail: &[u8]| Err(alert(&[b"'", &both, tail]));
    if !matches!(direction, b"request" | b"response") {
        return failed(b"' requires a direction ('request' or 'response')");
    }
    if line.arg(3) != b"len" {
        return failed(b"' requires a capture length ('len')");
    }
    let value = line.statement.arg(4);
    if value.is_empty() {
        return failed(b"': 'len' requires a numeric value that represents the capture length");
    }
    let (length, used) = strtol(value, 10);
    if used != value.len() {
        return Err(alert(&[
            b"'",
            &both,
            b"': cannot parse the length '",
            value,
            b"'.",
        ]));
    }
    if length <= 0 {
        return Err(alert(&[b"length must be > 0"]));
    }
    add(line, direction == b"response", b"", length as u32);
    line.context.not_served(b"declare capture");
    Ok(())
}

/// Cuts a cookie capture to what `tune.http.cookielen` allows.
/// C: proxy.c: proxy_finalize()
pub(super) fn truncate_cookie(
    global: &Global,
    diag: &mut Diagnostics,
    proxy: &mut Proxy,
) -> ErrorCode {
    let limit = global.tune.cookie_len.map_or(64, |n| n.get().max(0) as u32);
    let kind = proxy.type_name();
    let name = String::from_utf8_lossy(&proxy.name);
    let Some((_, length)) = &mut proxy.captures.cookie else {
        return ErrorCode::empty();
    };
    if *length < limit {
        return ErrorCode::empty();
    }
    *length = limit.saturating_sub(1);
    diag.warning(format!(
        "truncating capture length to {length} bytes for {kind} '{name}'."
    ));
    ErrorCode::WARN
}

/// `capture cookie` needs HTTP.
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &Proxy) {
    if proxy.captures.cookie.is_some() && proxy.mode != Mode::Http {
        diag.warning(format!(
            "'capture' statement ignored for {} '{}' as it requires HTTP mode.",
            proxy.type_name(),
            String::from_utf8_lossy(&proxy.name)
        ));
    }
}

#[cfg(test)]
mod tests {
    use crate::proxy::tests::{accepted, messages};

    #[test]
    fn slots_count_for_the_rules() {
        let proxies = accepted(
            "frontend f\n mode http\n bind :1\n timeout client 1s\n capture request header Host \
             len 10\n declare capture request len 5\n http-request capture path id 1\n",
        );
        assert_eq!(proxies.list[0].request_captures, 2);
        assert_eq!(proxies.list[0].captures.request[1].index, 1);
    }

    #[test]
    fn long_cookies_are_cut() {
        let text = messages("frontend f\n bind :1\n timeout client 1s\n capture cookie s len 64\n");
        assert_eq!(
            text,
            [
                "truncating capture length to 63 bytes for frontend 'f'.",
                "'capture' statement ignored for frontend 'f' as it requires HTTP mode.",
            ]
        );
    }
}
