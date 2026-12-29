//! A parsed head becomes a start line and header blocks, with the rules that
//! depend on method, status and version.
//! C: h1_htx.c: h1_process_req_vsn, h1_process_res_vsn, h1m_htx_sl_flags,
//! h1_postparse_req_hdrs, h1_postparse_res_hdrs

use super::head::{Head, RawField};
use super::options::{Hardening, Violations};
use super::scan::Context;
use super::state::{MsgFlags, State};
use crate::chars::is_token;
use crate::header::remove_value;
use crate::message::{Block, Field, Kept, LineFlags, Message, RequestLine, StatusLine, Text};
use crate::method::Method;
use hap_core::number::str2ui_unchecked;

/// The head cannot be turned into a message; the status is for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Refused(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Converted {
    Added,
    /// The output has no room left; try again once it is consumed.
    NoRoom,
}

fn is_http_version(v: &[u8]) -> bool {
    matches!(v, [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
        if major.is_ascii_digit() && minor.is_ascii_digit())
}

/// Checks the version of the start line. An HTTP/0.9 request accepted as 1.0 gets
/// its version here. `None` if the version is refused.
pub(super) fn version<'a>(ctx: &mut Context, head: &Head, buf: &'a [u8]) -> Option<&'a [u8]> {
    let line = &head.line;
    let request = !ctx.flags.has(MsgFlags::RESP);
    let v = &buf[if request {
        line.third.clone()
    } else {
        line.first.clone()
    }];
    if !ctx.options.accept.allows(Violations::VERSION_STRING) {
        let valid =
            is_http_version(v) && (!request || (v[5] == b'1' && matches!(v[7], b'0' | b'1')));
        if !valid {
            return None;
        }
    } else if request && v.is_empty() {
        // HTTP/0.9 had only GET, with a URI
        let method = Method::from_bytes(&buf[line.first.clone()]);
        return (method == Method::Get && !line.second.is_empty()).then_some(b"HTTP/1.0");
    } else if !is_http_version(v) {
        ctx.flags.set(MsgFlags::NOT_HTTP);
        return Some(v);
    }
    if v.len() == 8 && (v[5] > b'1' || (v[5] == b'1' && v[7] >= b'1')) {
        ctx.flags.set(MsgFlags::VER_11);
    }
    Some(v)
}

fn line_flags(flags: MsgFlags, body_len: u64) -> LineFlags {
    let mut out = LineFlags::default();
    for (from, to) in [
        (MsgFlags::RESP, LineFlags::IS_RESP),
        (MsgFlags::VER_11, LineFlags::VER_11),
        (MsgFlags::NOT_HTTP, LineFlags::NOT_HTTP),
        (MsgFlags::XFER_ENC, LineFlags::XFER_ENC),
        (MsgFlags::CONN_UPG, LineFlags::CONN_UPG),
        (MsgFlags::UPG_HDR, LineFlags::UPG_HDR),
    ] {
        if flags.has(from) {
            out.set(to);
        }
    }
    if flags.has(MsgFlags::XFER_LEN) {
        out.set(LineFlags::XFER_LEN);
        if flags.has(MsgFlags::CHNK) {
            out.set(LineFlags::CHNK);
        } else if flags.has(MsgFlags::CLEN) {
            out.set(LineFlags::CLEN);
            if body_len == 0 {
                out.set(LineFlags::BODYLESS);
            }
        } else {
            out.set(LineFlags::BODYLESS);
        }
    }
    out
}

/// What the message will take, counted before anything is removed from it.
pub(super) fn headers_size(head: &Head, buf: &[u8]) -> usize {
    let fields: usize = head
        .fields
        .iter()
        .map(|f| 8 + f.name(buf).len() + f.value.len())
        .sum();
    fields + 8 + 1
}

fn start_line_size(parts: [&[u8]; 3]) -> usize {
    8 + 20 + parts.iter().map(|p| p.len()).sum::<usize>()
}

/// Notes that no body follows.
fn no_body(ctx: &mut Context, done: &mut bool) {
    ctx.curr_len = 0;
    ctx.body_len = 0;
    *done = true;
}

/// Whether the message ends with its headers, going by its framing.
fn is_empty_body(ctx: &Context) -> bool {
    let mask = MsgFlags::XFER_LEN | MsgFlags::CLEN | MsgFlags::CHNK;
    (ctx.flags.has(MsgFlags::CLEN) && ctx.body_len == 0) || ctx.flags.0 & mask == MsgFlags::XFER_LEN
}

/// Copies the head, once: the texts of the message are parts of the copy. The
/// parts of the start line are within it.
pub(super) fn keep(head: &Head, buf: &[u8]) -> Kept {
    let line = &head.line;
    let end = head.end.max(line.second.end).max(line.third.end);
    let names = head.fields.iter().map(RawField::name_at);
    Kept::new(&buf[..end.min(buf.len())], names)
}

/// Puts the fields of a parsed head into the message.
fn add_headers(out: &mut Message, fields: &[RawField], kept: &Kept) -> Result<(), Refused> {
    // Room for the headers, what ends them and the few which rules and the body
    // add: the table is not moved again and again as they come.
    // Where the first four hold them there is nothing to move.
    if fields.len() > 2 {
        out.expect_blocks(fields.len() + 4);
    }
    for f in fields {
        let (name, mut value) = f.texts(kept);
        if f.without_upgrade {
            let len = remove_value(&mut value, b"upgrade");
            value.truncate(len);
        }
        let field = Field { name, value };
        out.push(Block::Header(field)).map_err(|_| Refused(400))?;
    }
    out.push(Block::EndOfHeaders).map_err(|_| Refused(400))
}

fn is_name(field: &RawField, buf: &[u8], name: &str) -> bool {
    field.name(buf).eq_ignore_ascii_case(name.as_bytes())
}

pub(super) fn request(
    ctx: &mut Context,
    head: &mut Head,
    done: &mut bool,
    buf: &[u8],
    version: &[u8],
    out: &mut Message,
    room: usize,
) -> Result<Converted, Refused> {
    let name = &buf[head.line.first.clone()];
    let uri = &buf[head.line.second.clone()];
    let method = Method::from_bytes(name);
    if start_line_size([name, uri, version]) + headers_size(head, buf) > room {
        if out.is_empty() {
            return Err(Refused(431));
        }
        return Ok(Converted::NoRoom);
    }

    // requests always have a known length
    ctx.flags.set(MsgFlags::XFER_LEN);
    let mut extra = 0;
    if method == Method::Connect {
        ctx.flags.clear(MsgFlags::CLEN | MsgFlags::CHNK);
        no_body(ctx, done);
    } else {
        if method == Method::Head {
            extra = LineFlags::BODYLESS_RESP;
        }
        *done |= is_empty_body(ctx);
    }

    let advanced = matches!(method, Method::Connect | Method::Trace)
        || (method == Method::Other && name != b"PATCH" && name != b"QUERY");
    if advanced && ctx.harden(Hardening::REJ_ADV_METH) {
        return Err(Refused(405));
    }
    let no_payload_expected = matches!(
        method,
        Method::Get
            | Method::Head
            | Method::Delete
            | Method::Options
            | Method::Connect
            | Method::Trace
    );
    if (ctx.flags.has(MsgFlags::CHNK)
        || (no_payload_expected && ctx.flags.has(MsgFlags::CLEN) && ctx.body_len != 0))
        && ctx.harden(Hardening::REJ_UNEXP_REQ_PLD)
    {
        return Err(Refused(400));
    }

    // Upgrade needs "Connection: upgrade" and the reverse
    let upgrade = ctx.flags.0 & (MsgFlags::CONN_UPG | MsgFlags::UPG_HDR);
    if upgrade == MsgFlags::UPG_HDR {
        head.fields.retain(|f| !is_name(f, buf, "upgrade"));
        ctx.flags.clear(MsgFlags::CONN_UPG | MsgFlags::UPG_HDR);
    } else if upgrade == MsgFlags::CONN_UPG {
        head.fields.retain_mut(|f| {
            if !is_name(f, buf, "connection") {
                return true;
            }
            f.without_upgrade = true;
            let mut value = Text::from(&buf[f.value.clone()]);
            remove_value(&mut value, b"upgrade") > 0
        });
        ctx.flags.clear(MsgFlags::CONN_UPG | MsgFlags::UPG_HDR);
    }

    let mut flags = line_flags(ctx.flags, ctx.body_len);
    flags.set(extra);
    let absolute = !uri.is_empty() && !matches!(uri[0], b'/' | b'*');
    if method == Method::Connect {
        flags.set(LineFlags::HAS_AUTHORITY);
    } else if absolute {
        flags.set(LineFlags::HAS_AUTHORITY | LineFlags::HAS_SCHM);
        if uri.len() > 4 && uri[0] | 0x20 == b'h' {
            flags.set(if uri[4] == b':' {
                LineFlags::SCHM_HTTP
            } else {
                LineFlags::SCHM_HTTPS
            });
        }
    }
    let kept = keep(head, buf);
    out.push(Block::Request(RequestLine {
        flags,
        method,
        name: kept.text(head.line.first.clone()),
        uri: kept.text(head.line.second.clone()),
        version: version.into(),
    }))
    .map_err(|_| Refused(400))?;
    add_headers(out, &head.fields, &kept)?;
    if method != Method::Connect && absolute {
        // as C, a message without room keeps its form
        let _ = out.normalize_scheme_based();
    }
    if *done {
        out.set_eom();
    }
    Ok(Converted::Added)
}

pub(super) fn response(
    ctx: &mut Context,
    head: &mut Head,
    done: &mut bool,
    buf: &[u8],
    version: &[u8],
    out: &mut Message,
    room: usize,
) -> Result<Converted, Refused> {
    let code_text = &buf[head.line.second.clone()];
    let reason = &buf[head.line.third.clone()];
    let status = head.line.status;
    if !(100..=599).contains(&status) && ctx.harden(Hardening::REJ_OOR_STATUS) {
        return Err(Refused(400));
    }
    if start_line_size([version, code_text, reason]) + headers_size(head, buf) > room {
        if out.is_empty() {
            return Err(Refused(400));
        }
        return Ok(Converted::NoRoom);
    }

    if status != 101 {
        ctx.flags
            .clear(MsgFlags::CONN_UPG | MsgFlags::UPG_WEBSOCKET);
    }

    let mut extra = 0;
    let informational = (100..200).contains(&status);
    if (ctx.flags.has(MsgFlags::METH_CONNECT) && (200..300).contains(&status)) || status == 101 {
        drop_framing(ctx, head, buf);
        ctx.flags.clear(MsgFlags::CLEN | MsgFlags::CHNK);
        ctx.flags.set(MsgFlags::XFER_LEN);
        no_body(ctx, done);
    } else if ctx.flags.has(MsgFlags::METH_HEAD) || informational || matches!(status, 204 | 304) {
        if informational || status == 204 {
            if (ctx.flags.has(MsgFlags::XFER_ENC)
                || (ctx.flags.has(MsgFlags::CLEN) && ctx.body_len != 0))
                && ctx.harden(Hardening::REJ_FORB_PAYLOAD)
            {
                return Err(Refused(400));
            }
            drop_framing(ctx, head, buf);
            ctx.flags.clear(MsgFlags::CLEN | MsgFlags::CHNK);
        }
        ctx.flags.set(MsgFlags::XFER_LEN);
        if status >= 200 {
            extra = LineFlags::BODYLESS_RESP;
        }
        no_body(ctx, done);
    } else {
        if ctx.flags.has(MsgFlags::CLEN | MsgFlags::CHNK) {
            ctx.flags.set(MsgFlags::XFER_LEN);
        }
        *done |= is_empty_body(ctx);
    }

    let mut flags = line_flags(ctx.flags, ctx.body_len);
    flags.set(extra);
    let kept = keep(head, buf);
    out.push(Block::Response(StatusLine {
        flags,
        status,
        version: version.into(),
        code: code_text.into(),
        reason: kept.text(head.line.third.clone()),
    }))
    .map_err(|_| Refused(400))?;
    add_headers(out, &head.fields, &kept)?;
    // interim responses do not end the message
    // Below 100 there is no interim response either: nothing follows.
    if *done && (status >= 200 || status == 101 || status < 100) {
        out.set_eom();
    }
    Ok(Converted::Added)
}

/// The version of a FastCGI response: the request's, as far as C keeps it.
pub(super) fn fcgi_version(ctx: &Context) -> &'static [u8] {
    if ctx.flags.has(MsgFlags::VER_11) {
        b"HTTP/1.1"
    } else {
        b"HTTP/1.0"
    }
}

/// The status a `Status` or `Location` header gives, its text and reason.
/// C: http_parse_status_val
fn status_value(value: &[u8]) -> (u16, &[u8], &[u8]) {
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let value = &value[value.iter().take_while(|c| blank(c)).count()..];
    let len = value.iter().take_while(|&&c| is_token(c)).count();
    let (status, rest) = value.split_at(len);
    let reason = &rest[rest.iter().take_while(|c| blank(c)).count()..];
    // C counts every byte as a digit and keeps the low 16 bits.
    (str2ui_unchecked(status) as u16, status, reason)
}

/// C: h1_postparse_res_hdrs without a start line
pub(super) fn fcgi_response(
    ctx: &mut Context,
    head: &mut Head,
    done: &mut bool,
    buf: &[u8],
    version: &[u8],
    out: &mut Message,
    room: usize,
) -> Result<Converted, Refused> {
    let (mut status, mut code_text, mut reason) = (0, Vec::new(), Vec::new());
    for field in &head.fields {
        if is_name(field, buf, "status") {
            let (code, text, why) = status_value(&buf[field.value.clone()]);
            (status, code_text, reason) = (code, text.to_vec(), why.to_vec());
        } else if is_name(field, buf, "location") && status == 0 {
            (status, code_text, reason) = (302, b"302".to_vec(), b"Found".to_vec());
        }
    }
    if status == 0 {
        (status, code_text, reason) = (200, b"200".to_vec(), b"OK".to_vec());
    }
    // An interim response cannot be handled.
    if status < 200 {
        return Err(Refused(400));
    }
    head.line.status = status;
    if start_line_size([version, &code_text, &reason]) + headers_size(head, buf) > room {
        if out.is_empty() {
            return Err(Refused(400));
        }
        return Ok(Converted::NoRoom);
    }
    ctx.flags
        .clear(MsgFlags::CONN_UPG | MsgFlags::UPG_WEBSOCKET);
    let mut extra = 0;
    let connect = ctx.flags.has(MsgFlags::METH_CONNECT) && status < 300;
    if connect || ctx.flags.has(MsgFlags::METH_HEAD) || matches!(status, 204 | 304) {
        if connect || status == 204 {
            drop_framing(ctx, head, buf);
            ctx.flags.clear(MsgFlags::CLEN | MsgFlags::CHNK);
        }
        ctx.flags.set(MsgFlags::XFER_LEN);
        if !connect {
            extra = LineFlags::BODYLESS_RESP;
        }
        no_body(ctx, done);
    } else {
        if ctx.flags.has(MsgFlags::CLEN | MsgFlags::CHNK) {
            ctx.flags.set(MsgFlags::XFER_LEN);
        }
        *done |= is_empty_body(ctx);
    }
    let mut flags = line_flags(ctx.flags, ctx.body_len);
    flags.set(extra);
    // With HTTP/1.1 the end is always known to whoever takes the response.
    if ctx.flags.has(MsgFlags::VER_11) && !ctx.flags.has(MsgFlags::XFER_LEN) {
        flags.set(LineFlags::XFER_LEN);
    }
    out.push(Block::Response(StatusLine {
        flags,
        status,
        version: version.into(),
        code: code_text.into(),
        reason: reason.into(),
    }))
    .map_err(|_| Refused(400))?;
    let kept = keep(head, buf);
    add_headers(out, &head.fields, &kept)?;
    if *done {
        out.set_eom();
    }
    Ok(Converted::Added)
}

/// Removes the headers which frame a body, where there is none.
fn drop_framing(ctx: &Context, head: &mut Head, buf: &[u8]) {
    if ctx.flags.has(MsgFlags::XFER_ENC) {
        head.fields
            .retain(|f| !is_name(f, buf, "transfer-encoding"));
    }
    if ctx.flags.has(MsgFlags::CLEN) {
        head.fields.retain(|f| !is_name(f, buf, "content-length"));
    }
}

/// The state after the headers, before the conversion rules apply.
pub(super) fn body_state(flags: MsgFlags) -> State {
    if flags.has(MsgFlags::CHNK) {
        State::ChunkSize
    } else {
        State::Data
    }
}
