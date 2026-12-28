//! The response of a redirect.
//! C: http_ana.c: http_apply_redirect_rule, http_redirect_protect_self_path

use hap_config::proxy::http_rules::{Redirect, RedirectKind, RedirectText};
use hap_http::message::{Block, LineFlags, Message, StatusLine};
use hap_http::{status, uri};
use hap_sample::Direction;

use super::{Target, as_log};

/// The text of a redirect, at most `room` bytes of it.
fn text(value: &RedirectText, target: &mut dyn Target, room: usize) -> Result<Vec<u8>, ()> {
    match value {
        RedirectText::Plain(text) => (text.len() < room).then(|| text.clone()).ok_or(()),
        RedirectText::Format(format) => Ok(format.render(as_log(target), room)),
    }
}

/// `/.` before a path that a browser would read as naming a host.
fn protect(location: &mut Vec<u8>, path: &[u8]) {
    if matches!(path, [b'/', b'/' | b'\\', ..]) {
        location.extend_from_slice(b"/.");
    }
}

/// The `Location` for the request in hand. `None` if the rule is to be skipped.
fn location(rule: &Redirect, target: &mut dyn Target, size: usize) -> Result<Option<Vec<u8>>, ()> {
    let mut location = match &rule.destination {
        None => Vec::new(),
        // `redirect prefix /` keeps the URL as it is.
        Some(RedirectText::Plain(prefix))
            if rule.kind == RedirectKind::Prefix && prefix == b"/" =>
        {
            Vec::new()
        }
        Some(value) => text(value, target, size)?,
    };
    if rule.kind == RedirectKind::Location && rule.ignore_empty && location.is_empty() {
        return Ok(None);
    }
    let request = target.message_mut(Direction::Request);
    let host = request
        .find_header(b"host", None, false)
        .map(|pos| request.header_value(&pos).to_vec())
        .unwrap_or_default();
    // The request is gone once it has been forwarded.
    let path = request
        .request_line()
        .map(|line| uri::path(&line.uri).map(<[u8]>::to_vec));
    let append = |location: &mut Vec<u8>, data: &[u8]| -> Result<(), ()> {
        if location.len() + data.len() >= size {
            return Err(());
        }
        location.extend_from_slice(data);
        Ok(())
    };
    if rule.kind == RedirectKind::Location {
        if rule.keep_query
            && let Some(Some(path)) = &path
            && let Some(at) = path.iter().position(|&c| c == b'?')
            && at + 1 < path.len()
        {
            match location.iter().position(|&c| c == b'?') {
                None => append(&mut location, b"?")?,
                Some(mark) if mark + 1 != location.len() => append(&mut location, b"&")?,
                Some(_) => {}
            }
            append(&mut location, &path[at + 1..])?;
        }
        return Ok(Some(location));
    }
    let mut path = path.flatten().unwrap_or_else(|| b"/".to_vec());
    if rule.drop_query
        && let Some(at) = path.iter().position(|&c| c == b'?')
    {
        path.truncate(at);
    }
    if rule.kind == RedirectKind::Scheme {
        append(&mut location, b"://")?;
        append(&mut location, &host)?;
    } else if location.is_empty() {
        protect(&mut location, &path);
    }
    append(&mut location, &path)?;
    if rule.append_slash && location.last().is_some_and(|&c| c != b'/') {
        append(&mut location, b"/")?;
    }
    Ok(Some(location))
}

/// A redirect without a body, with `headers` after the status line.
fn response(status: u16, headers: &[(&[u8], &[u8])], capacity: usize) -> Result<Message, ()> {
    let mut message = Message::new(capacity);
    let flags = LineFlags::IS_RESP
        | LineFlags::VER_11
        | LineFlags::XFER_LEN
        | LineFlags::CLEN
        | LineFlags::BODYLESS;
    message
        .push(Block::Response(StatusLine {
            flags: LineFlags(flags),
            status,
            version: b"HTTP/1.1".into(),
            code: status.to_string().into_bytes().into(),
            reason: status::reason(status).as_bytes().into(),
        }))
        .map_err(|_| ())?;
    for (name, value) in headers {
        message.add_header(name, value, false).map_err(|_| ())?;
    }
    message.push(Block::EndOfHeaders).map_err(|_| ())?;
    message.set_eom();
    Ok(message)
}

/// The response of `rule`, or `None` if it is to be skipped. Fails if it does
/// not fit in a buffer.
pub fn redirect(rule: &Redirect, target: &mut dyn Target) -> Result<Option<Message>, ()> {
    let size = target.shared().global.tune.bufsize as usize;
    let Some(location) = location(rule, target, size)? else {
        return Ok(None);
    };
    let cookie = match &rule.cookie {
        Some(value) => Some(text(value, target, size)?),
        None => None,
    };
    let mut headers: Vec<(&[u8], &[u8])> =
        vec![(b"content-length", b"0"), (b"location", &location)];
    if matches!(rule.status, 302 | 303 | 307) {
        headers.push((b"cache-control", b"no-cache"));
    }
    if let Some(cookie) = &cookie {
        headers.push((b"set-cookie", cookie));
    }
    response(rule.status, &headers, target.shared().message_capacity()).map(Some)
}

/// The `302` of a server with `redir <prefix>`, which keeps path and query of
/// `request`. `None` if it has no path or the response does not fit
/// (`http_perform_server_redirect`).
pub fn server_redirect(
    prefix: &[u8],
    request: &Message,
    size: usize,
    capacity: usize,
) -> Option<Message> {
    let path = uri::path(&request.request_line()?.uri)?;
    // The prefix `/` keeps the URL as it is.
    let mut location = if prefix == b"/" {
        Vec::new()
    } else {
        prefix.to_vec()
    };
    if location.is_empty() {
        protect(&mut location, path);
    }
    location.extend_from_slice(path);
    if location.len() >= size {
        return None;
    }
    let headers: [(&[u8], &[u8]); 3] = [
        (b"cache-control", b"no-cache"),
        (b"content-length", b"0"),
        (b"location", &location),
    ];
    response(302, &headers, capacity).ok()
}
