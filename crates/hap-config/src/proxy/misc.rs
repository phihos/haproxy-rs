//! What a section says about itself and its place among the others: captured
//! fields, monitoring, `guid`, publishing and server state files.
//! C: cfgparse-listen.c: proxy_parse_capture(), proxy_parse_monitor(),
//! proxy_parse_be_opts(), proxy.c: proxy_parse_declare(), proxy_parse_guid()

use hap_core::number::{atol, strtol};
use hap_core::text::invalid_name_char;
use hap_sample::acl::Condition;

use super::http_rules::misplaced_http_request;
use super::keywords::{Line, Outcome, Table, alert};
use super::switching::condition;
use super::{Caps, Mode, Proxy};
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::Global;

pub(super) const KEYWORDS: Table = &[
    ("be-unpublished", be_unpublished),
    ("capture", capture),
    ("declare", declare),
    ("guid", guid),
    ("load-server-state-from-file", load_server_state),
    ("monitor", monitor),
    ("monitor-uri", monitor_uri),
    ("server-state-file-name", server_state_file_name),
];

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

/// `monitor-uri` and `monitor fail`.
#[derive(Debug, Default, Clone)]
pub struct Monitor {
    pub uri: Option<Vec<u8>>,
    /// Monitor requests fail when one of these holds. Never inherited.
    pub fail: Vec<Condition>,
}

/// `load-server-state-from-file`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum StateSource {
    #[default]
    None,
    /// The file of the global `server-state-file`.
    Global,
    /// A file of the backend's own.
    Local,
}

#[derive(Debug, Default, Clone)]
pub struct ServerState {
    pub source: StateSource,
    /// `server-state-file-name`; [`finish_server_state`] fills it in
    /// for a local file without one.
    pub file_name: Option<Vec<u8>>,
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

fn monitor_uri(line: &mut Line) -> Outcome {
    line.warn_without(Caps::FE, "");
    line.at_most(1)?;
    let (keyword, uri) = (line.statement.arg(0), line.statement.arg(1));
    if uri.is_empty() {
        return Err(alert(&[b"'", keyword, b"' expects an URI."]));
    }
    line.proxy.monitor.uri = Some(uri.to_vec());
    line.context.not_served(keyword);
    Ok(())
}

fn monitor(line: &mut Line) -> Outcome {
    line.warn_without(Caps::FE, "");
    let (keyword, what) = (line.statement.arg(0), line.statement.arg(1));
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' not allowed in 'defaults' section.",
        ]));
    }
    if what != b"fail" {
        return Err(alert(&[b"'", keyword, b"' only supports 'fail'."]));
    }
    if !matches!(line.arg(2), b"if" | b"unless") {
        return Err(alert(&[
            b"'",
            keyword,
            b" ",
            what,
            b"' requires either 'if' or 'unless' followed by a condition.",
        ]));
    }
    // C: warnif_misplaced_monitor()
    if line.proxy.http_request.is_empty() {
        misplaced_http_request(line.context, line.proxy, &[keyword, what]);
    } else {
        line.context.warning(&[
            b" : a '",
            keyword,
            b" ",
            what,
            b"' rule placed after an 'http-request' rule will still be processed before.",
        ]);
    }
    let words: Vec<&[u8]> = line.statement.args_from(2).collect();
    let parsed = condition(line.context, line.proxy, &words).map_err(|why| {
        alert(&[
            b"error detected while parsing a '",
            keyword,
            b" ",
            what,
            b"' condition : ",
            why.as_bytes(),
            b".",
        ])
    })?;
    line.proxy.monitor.fail.push(parsed);
    line.context.not_served(b"monitor fail");
    Ok(())
}

/// What `guid_name()` calls a proxy.
fn guid_owner(proxy: &Proxy) -> Vec<u8> {
    [proxy.type_name().as_bytes(), b" ", &proxy.name].concat()
}

/// `guid_is_valid_fmt()` and `guid_insert()`
fn guid(line: &mut Line) -> Outcome {
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    if line.proxy.caps.contains(Caps::DEF) {
        return Err(alert(&[
            b"'",
            keyword,
            b"' not allowed in 'defaults' section.",
        ]));
    }
    if value.is_empty() {
        return Err(alert(&[b"'", keyword, b"' : expects an argument"]));
    }
    let failed = |why: &[&[u8]]| {
        let why = why.concat();
        Err(alert(&[b"'", keyword, b"': ", &why]))
    };
    if value.len() > 127 {
        return failed(&[b"invalid length"]);
    }
    if let Some(at) = invalid_name_char(value) {
        return failed(&[b"invalid character '", &value[at..=at], b"'"]);
    }
    let owner = guid_owner(line.proxy);
    let guids = &mut line.context.proxies.guids;
    // A proxy that has one already gets the new one in its place, and C does
    // not look whether another has it.
    if let Some((guid, _)) = guids.iter_mut().find(|(_, o)| *o == owner) {
        *guid = value.to_vec();
        return Ok(());
    }
    if let Some((_, other)) = guids.iter().find(|(g, _)| g == value) {
        return failed(&[b"duplicate entry with ", other]);
    }
    guids.push((value.to_vec(), owner));
    Ok(())
}

fn be_unpublished(line: &mut Line) -> Outcome {
    let keyword = line.statement.arg(0);
    let refuse = |tail: &[u8]| Err(alert(&[b"'", keyword, tail]));
    if line.proxy.caps.contains(Caps::DEF) {
        return refuse(b"' not allowed in 'defaults' section.");
    }
    if !line.proxy.caps.contains(Caps::BE) {
        return refuse(b"' only available in backend or listen section.");
    }
    line.proxy.unpublished = true;
    line.context.not_served(keyword);
    Ok(())
}

fn load_server_state(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    let (keyword, value) = (line.statement.arg(0), line.statement.arg(1));
    line.proxy.server_state.source = match value {
        b"global" => StateSource::Global,
        b"local" => StateSource::Local,
        b"none" => StateSource::None,
        _ => {
            return Err(alert(&[
                b"'",
                keyword,
                b"' expects 'global', 'local' or 'none'. Got '",
                value,
                b"'",
            ]));
        }
    };
    // Without a global `server-state-file`, which we do not know yet, there is
    // nothing to load for `global`.
    if line.proxy.server_state.source == StateSource::Local {
        line.context.not_served(keyword);
    }
    Ok(())
}

fn server_state_file_name(line: &mut Line) -> Outcome {
    line.warn_without(Caps::BE, "");
    line.at_most(1)?;
    let name = match line.statement.arg(1) {
        b"" | b"use-backend-name" => line.proxy.name.clone(),
        name => name.to_vec(),
    };
    line.proxy.server_state.file_name = Some(name);
    Ok(())
}

/// Warns about a state file that is asked for but not set, and names the local
/// one. C: proxy.c: proxy_finalize(), cfgparse.c: check_config_validity()
pub(super) fn finish_server_state(diag: &mut Diagnostics, proxy: &mut Proxy) -> ErrorCode {
    match proxy.server_state.source {
        StateSource::None => {}
        // There is no global `server-state-file` yet.
        StateSource::Global => {
            diag.warning(format!(
                "backend '{}' configured to load server state file from global section \
                 'server-state-file' directive. Unfortunately, 'server-state-file' is not set!",
                String::from_utf8_lossy(&proxy.name)
            ));
            return ErrorCode::WARN;
        }
        StateSource::Local => {
            let name = &proxy.name;
            proxy
                .server_state
                .file_name
                .get_or_insert_with(|| name.clone());
        }
    }
    ErrorCode::empty()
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

/// `capture cookie` and `monitor-uri` need HTTP.
pub(super) fn ignored_without_http(diag: &mut Diagnostics, proxy: &Proxy) {
    if proxy.mode == Mode::Http {
        return;
    }
    let statements = [
        ("capture", proxy.captures.cookie.is_some()),
        ("monitor-uri", proxy.monitor.uri.is_some()),
    ];
    for (statement, _) in statements.iter().filter(|(_, there)| *there) {
        diag.warning(format!(
            "'{statement}' statement ignored for {} '{}' as it requires HTTP mode.",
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
