//! A whole response written out by hand, as error files hold them.
//! C: http_htx.c: http_str_to_htx

use super::head::Head;
use super::options::Options;
use super::scan::{Context, Cursor, Scanned, scan};
use super::state::{MsgFlags, State};
use crate::message::Kept;
use crate::message::{BUFFER_HEADER_SIZE, Block, Field, LineFlags, Message, StatusLine};

/// Converts `raw`, status line to the last body byte, into a message of at most
/// `buffer_size` bytes (`tune.bufsize`) with at most `max_headers` fields
/// (`tune.http.maxhdr`). Empty input gives an empty message. The error is the
/// text C reports.
pub fn parse_raw_response(
    raw: &[u8],
    buffer_size: usize,
    max_headers: usize,
) -> Result<Message, String> {
    let mut msg = Message::new(buffer_size.saturating_sub(BUFFER_HEADER_SIZE));
    if raw.is_empty() {
        return Ok(msg);
    }
    let mut ctx = Context {
        options: Options {
            max_headers,
            buffer_size,
            ..Options::default()
        },
        flags: MsgFlags(MsgFlags::RESP | MsgFlags::NO_PHDR),
        captured: None,
        curr_len: 0,
        body_len: 0,
        found: Default::default(),
        fixed: Default::default(),
    };
    let mut head = Head::default();
    // the scan unfolds header lines in place
    let mut buf = raw.to_vec();
    let mut cursor = Cursor::new(State::RpBefore, 0);
    let len = match scan(&mut buf, &mut cursor, &mut ctx, Some(&mut head)) {
        Ok(Scanned::Complete(len)) => len,
        Ok(_) => return Err("unable to parse headers (error offset: -2)".into()),
        Err(invalid) => {
            return Err(format!(
                "unable to parse headers (error offset: {})",
                invalid.position
            ));
        }
    };

    let version = &buf[head.line.first.clone()];
    if version.len() != 8 {
        return Err(format!("invalid http version ({})", printable(version)));
    }
    if version[5] > b'1' || (version[5] == b'1' && version[7] >= b'1') {
        ctx.flags.set(MsgFlags::VER_11);
    }
    let status = head.line.status;
    if status < 200 && (status == 100 || status >= 102) {
        return Err(format!(
            "invalid http status code for an error message ({status})"
        ));
    }

    if matches!(status, 204 | 304) {
        ctx.flags.clear(MsgFlags::CLEN | MsgFlags::CHNK);
        ctx.flags.set(MsgFlags::XFER_LEN);
        ctx.body_len = 0;
    } else if ctx.flags.has(MsgFlags::CLEN | MsgFlags::CHNK) {
        ctx.flags.set(MsgFlags::XFER_LEN);
    }
    let mut flags = LineFlags(LineFlags::IS_RESP);
    if ctx.flags.has(MsgFlags::VER_11) {
        flags.set(LineFlags::VER_11);
    }
    if ctx.flags.has(MsgFlags::XFER_ENC) {
        flags.set(LineFlags::XFER_ENC);
    }
    if ctx.flags.has(MsgFlags::XFER_LEN) {
        flags.set(LineFlags::XFER_LEN);
        if ctx.flags.has(MsgFlags::CHNK) {
            return Err("chunk-encoded payload not supported".into());
        }
        if ctx.flags.has(MsgFlags::CLEN) {
            flags.set(LineFlags::CLEN);
            if ctx.body_len == 0 {
                flags.set(LineFlags::BODYLESS);
            }
        } else {
            flags.set(LineFlags::BODYLESS);
        }
    }
    let body = &raw[len..];
    if flags.has(LineFlags::BODYLESS) && !body.is_empty() {
        return Err("message payload not expected".into());
    }
    if flags.has(LineFlags::CLEN) && ctx.body_len != body.len() as u64 {
        return Err(format!(
            "payload size does not match the announced content-length ({} != {})",
            body.len(),
            ctx.body_len
        ));
    }

    let no_room = |_| String::from("unable to add headers into the HTX message");
    msg.push(Block::Response(StatusLine {
        flags,
        status,
        version: version.into(),
        code: buf[head.line.second.clone()].into(),
        reason: buf[head.line.third.clone()].into(),
    }))
    .map_err(no_room)?;
    let kept = Kept::new(&buf, head.long.clone());
    for field in &head.fields {
        let (name, value) = field.texts(&kept);
        msg.push(Block::Header(Field { name, value }))
        .map_err(no_room)?;
    }
    msg.push(Block::EndOfHeaders).map_err(no_room)?;

    let mut body = body;
    while !body.is_empty() {
        let taken = msg.push_data(body, false);
        if taken == 0 {
            return Err("unable to add payload into the HTX message".into());
        }
        body = &body[taken..];
    }
    msg.set_eom();
    Ok(msg)
}

/// C prints the version with `%.*s`; it only holds version characters.
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
