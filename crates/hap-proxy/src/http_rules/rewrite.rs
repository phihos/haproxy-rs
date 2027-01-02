//! The rewrites of header values and of the request line.
//! C: http_ana.c: http_replace_hdrs, http_req_replace_stline; http_act.c:
//! http_action_replace_uri, the `-bin` actions; regex.c: exp_replace,
//! exp_replace_count_backrefs

use hap_config::proxy::http_rules::{LinePart, NameMatch};
use hap_core::number::decode_varint;
use hap_http::message::{Message, NameMatch as HeaderMatch};
use hap_http::uri;
use hap_sample::logformat::LogFormat;
use hap_sample::regex::{self, Captures, Regex};

use super::{Error, remove_headers};

/// C works on NUL-terminated text.
fn until_nul(text: &[u8]) -> &[u8] {
    text.split(|&c| c == 0).next().unwrap_or_default()
}

/// The `\0`-`\9` of a replacement.
fn count_backrefs(text: &[u8]) -> usize {
    until_nul(text)
        .windows(2)
        .filter(|w| w[0] == b'\\' && w[1].is_ascii_digit())
        .count()
}

/// Back-references must come from the configuration only, never from the
/// sample values put into the format.
pub(super) fn check_backrefs(format: &LogFormat, rendered: &[u8]) -> Result<(), Error> {
    // C counts over the format as written, `%[...]` arguments included.
    if count_backrefs(rendered) == count_backrefs(&format.source) {
        Ok(())
    } else {
        Err(Error::Rewrite)
    }
}

/// `exp_replace()` with `EXP_REPL_F_BACKREF_ONLY`: only `\N` is special.
/// `None` if the result does not stay below `size`.
fn expand(replacement: &[u8], text: &[u8], found: &Captures, size: usize) -> Option<Vec<u8>> {
    // About what a rewrite gives: one allocation for most.
    let mut out = Vec::with_capacity((replacement.len() + text.len()).min(size));
    let mut rest = until_nul(replacement);
    while let Some((&c, tail)) = rest.split_first() {
        rest = tail;
        match tail.split_first() {
            Some((&digit, tail)) if c == b'\\' && digit.is_ascii_digit() => {
                rest = tail;
                if let Some(part) = regex::group(found, usize::from(digit - b'0'), text) {
                    if out.len() + part.len() >= size {
                        return None;
                    }
                    out.extend_from_slice(part);
                }
            }
            _ => {
                if out.len() >= size {
                    return None;
                }
                out.push(c);
            }
        }
    }
    (out.len() < size).then_some(out)
}

/// `http_header_has_forbidden_char()`: a result must not bring back CR, LF or
/// NUL.
fn forbidden(value: &[u8], rejects_ctl: bool) -> bool {
    value.iter().any(|&c| {
        matches!(c, 0 | b'\r' | b'\n') || (rejects_ctl && c != b'\t' && (c < 0x20 || c == 0x7f))
    })
}

/// `replace-header` (`full`) and `replace-value`.
pub(crate) fn headers(
    message: &mut Message,
    name: &[u8],
    regex: &Regex,
    replacement: &[u8],
    full: bool,
    size: usize,
    rejects_ctl: bool,
) -> Result<(), Error> {
    let mut after = None;
    while let Some(mut pos) = message.find_header(name, after.as_ref(), full) {
        let value = message.header_value(&pos);
        if let Some(found) = regex.captures(value) {
            let new = expand(replacement, value, &found, size)
                .filter(|new| !forbidden(new, rejects_ctl))
                .ok_or(Error::Rewrite)?;
            message
                .replace_header_value(&mut pos, &new, true)
                .map_err(|_| Error::Rewrite)?;
        }
        after = Some(pos);
    }
    Ok(())
}

/// The part of the request target that `replace-path`, `replace-pathq` and
/// `replace-uri` match.
fn part_of(target: &[u8], part: LinePart) -> Option<&[u8]> {
    match part {
        LinePart::Uri => Some(target),
        LinePart::PathAndQuery => uri::path(target),
        _ => uri::path(target).and_then(|path| path.split(|&c| c == b'?').next()),
    }
}

/// `replace-path`, `replace-pathq` and `replace-uri`.
pub(super) fn line(
    message: &mut Message,
    part: LinePart,
    regex: &Regex,
    replacement: &[u8],
    size: usize,
    rejects_ctl: bool,
) -> Result<(), Error> {
    let Some(line) = message.request_line() else {
        return Ok(());
    };
    let Some(text) = part_of(&line.uri, part).filter(|text| !text.is_empty()) else {
        return Ok(());
    };
    let Some(found) = regex.captures(text) else {
        return Ok(());
    };
    let new = expand(replacement, text, &found, size)
        .filter(|new| !forbidden(new, rejects_ctl))
        .ok_or(Error::Rewrite)?;
    set_part(message, part, &new)
}

/// `http_req_replace_stline()`. A new query starts with its `?`.
pub(crate) fn set_part(message: &mut Message, part: LinePart, new: &[u8]) -> Result<(), Error> {
    match part {
        LinePart::Path => message.replace_request_path(new, false),
        LinePart::PathAndQuery => message.replace_request_path(new, true),
        LinePart::Query => message.replace_request_query(new),
        LinePart::Uri => message.replace_request_uri(new),
    }
    .map_err(|_| Error::Rewrite)
}

/// Headers that frame the message or manage the connection
/// (`is_immutable_header`).
fn immutable(name: &[u8]) -> bool {
    const NAMES: [&[u8]; 10] = [
        b"expect",
        b"trailer",
        b"upgrade",
        b"connection",
        b"keep-alive",
        b"content-length",
        b"proxy-connection",
        b"transfer-encoding",
        b"proxy-authenticate",
        b"proxy-authorization",
    ];
    NAMES.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// The next string of a binary list: a varint length and that many bytes.
fn string<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let (len, used) = decode_varint(data).ok_or(Error::Rewrite)?;
    let rest = &data[used..];
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= rest.len())
        .ok_or(Error::Rewrite)?;
    let (string, rest) = rest.split_at(len);
    *data = rest;
    Ok(string)
}

/// `add-headers-bin` and `set-headers-bin` (`replace`): pairs of names and
/// values, ended by two empty strings.
pub(super) fn add_binary(
    message: &mut Message,
    mut data: &[u8],
    prefix: Option<&[u8]>,
    replace: bool,
) -> Result<(), Error> {
    while !data.is_empty() {
        let name = string(&mut data)?;
        if name.is_empty() {
            return match string(&mut data)? {
                [] => Ok(()),
                _ => Err(Error::Rewrite),
            };
        }
        let value = string(&mut data)?;
        if prefix.is_some_and(|p| !name.starts_with(p)) || immutable(name) {
            continue;
        }
        if replace {
            remove_headers(message, HeaderMatch::Exact(name));
        }
        message
            .add_header(name, value, true)
            .map_err(|_| Error::Rewrite)?;
    }
    // The list has no end.
    Err(Error::Internal)
}

/// `del-headers-bin`: names, ended by an empty one.
pub(super) fn remove_binary(
    message: &mut Message,
    mut data: &[u8],
    matching: &NameMatch,
) -> Result<(), Error> {
    while !data.is_empty() {
        let name = string(&mut data)?;
        if name.is_empty() {
            return Ok(());
        }
        if immutable(name) {
            continue;
        }
        let matching = match matching {
            NameMatch::Exact => HeaderMatch::Exact(name),
            NameMatch::Prefix => HeaderMatch::Prefix(name),
            NameMatch::Suffix => HeaderMatch::Suffix(name),
            NameMatch::Substring => HeaderMatch::Substring(name),
            NameMatch::Regex(_) => return Err(Error::Rewrite),
        };
        remove_headers(message, matching);
    }
    Err(Error::Internal)
}

#[cfg(test)]
mod tests {
    use hap_http::message::{Block, Field, LineFlags, RequestLine};
    use hap_http::method::Method;

    use super::*;

    fn request(uri: &str, headers: &[(&str, &str)]) -> Message {
        let mut message = Message::new(1024);
        let line = RequestLine {
            flags: LineFlags(LineFlags::VER_11),
            method: Method::Get,
            name: b"GET".into(),
            uri: uri.into(),
            version: b"HTTP/1.1".into(),
        };
        message.push(Block::Request(line)).expect("room");
        for &(name, value) in headers {
            let field = Field {
                name: name.into(),
                value: value.into(),
            };
            message.push(Block::Header(field)).expect("room");
        }
        message.push(Block::EndOfHeaders).expect("room");
        message
    }

    fn values(message: &Message) -> Vec<String> {
        let mut out = Vec::new();
        for block in message.blocks() {
            if let Block::Header(field) = block {
                out.push(String::from_utf8_lossy(&field.value).into_owned());
            }
        }
        out
    }

    fn regex(source: &str) -> Regex {
        Regex::new(source.as_bytes(), false).expect("regex")
    }

    #[test]
    fn a_match_which_starts_behind_its_end_is_empty() {
        let found = regex("(?(DEFINE)(?<k>ab\\K))(?=(?&k))")
            .captures(b"xabyab")
            .expect("match");
        let new = expand(b"<\\0>", b"xabyab", &found, 64);
        assert_eq!(new, Some(b"<>".to_vec()));
    }

    #[test]
    fn whole_values_or_list_elements() {
        let headers = [("x", "no-cache, no-store"), ("x", "no-cache")];
        for (full, expected) in [
            (true, ["stale", "stale"]),
            (false, ["stale, no-store", "stale"]),
        ] {
            let mut message = request("/", &headers);
            let re = regex("no-cache");
            assert_eq!(
                self::headers(&mut message, b"x", &re, b"stale", full, 1024, false),
                Ok(())
            );
            assert_eq!(values(&message), expected);
        }
    }

    #[test]
    fn only_back_references_are_expanded_and_results_are_checked() {
        let found = regex("(a)(b)?").captures(b"a").expect("match");
        assert_eq!(
            expand(b"\\1\\2\\x41\\", b"a", &found, 64),
            Some(b"a\\x41\\".to_vec())
        );
        assert_eq!(expand(b"\\0\\0", b"a", &found, 2), None);
        let mut message = request("/", &[("x", "a")]);
        let re = regex("a");
        assert_eq!(
            headers(&mut message, b"x", &re, b"b\r\nc", true, 64, false),
            Err(Error::Rewrite)
        );
        assert_eq!(count_backrefs(b"\\\\1 \\x \\2\0\\3"), 2);
    }

    #[test]
    fn back_references_are_counted_over_the_format_as_written() {
        let format = LogFormat {
            source: b"\\2%[req.hdr(x),regsub(q,\\1)]".to_vec(),
            ..LogFormat::default()
        };
        assert_eq!(check_backrefs(&format, b"\\2x\\1"), Ok(()));
        assert_eq!(check_backrefs(&format, b"\\2x"), Err(Error::Rewrite));
    }

    #[test]
    fn parts_of_the_target() {
        for (part, expected) in [
            (LinePart::Path, "http://h/x/p?q"),
            (LinePart::PathAndQuery, "http://h/x/p?q"),
            (LinePart::Uri, "/xhttp://h/p?q"),
        ] {
            let mut message = request("http://h/p?q", &[]);
            let re = regex("^(.*)$");
            assert_eq!(line(&mut message, part, &re, b"/x\\1", 1024, false), Ok(()));
            let uri = &message.request_line().expect("line").uri;
            assert_eq!(String::from_utf8_lossy(uri), expected);
        }
    }

    #[test]
    fn binary_lists() {
        let mut message = request("/", &[("x-a", "old")]);
        let data = b"\x03x-a\x011\x0econtent-length\x019\x00\x00";
        assert_eq!(add_binary(&mut message, data, None, true), Ok(()));
        assert_eq!(values(&message), ["1"]);
        assert_eq!(
            add_binary(&mut message, b"\x01a\x01b", None, false),
            Err(Error::Internal)
        );
        assert_eq!(
            add_binary(&mut message, b"\x05a", None, false),
            Err(Error::Rewrite)
        );
        let names = b"\x02x-\x00";
        assert_eq!(
            remove_binary(&mut message, names, &NameMatch::Prefix),
            Ok(())
        );
        assert_eq!(values(&message), ["b"]);
    }
}
