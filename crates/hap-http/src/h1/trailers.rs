//! The trailer section after the last chunk.
//! C: h1_htx.c: h1_parse_msg_tlrs; http_htx.c: http_trailers_to_htx

use super::convert::headers_size;
use super::head::{Head, RawField};
use super::options::Hardening;
use super::scan::{Context, Cursor, Scanned, scan};
use super::state::{MsgFlags, State};
use crate::chars::{is_token, trim_lws};
use crate::message::Text;
use crate::message::{Block, Field, Message};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Trailers {
    NeedMore,
    NoRoom,
    /// The whole section, of this length, is in the output.
    Added(usize),
    /// Refused, at the given position if one is known.
    Invalid(Option<usize>),
}

/// A trailer section read so far. C reads it again from its start each time,
/// this keeps the work done; the input is not consumed until the section ends.
#[derive(Debug, Clone)]
pub(super) struct Progress {
    ctx: Context,
    cursor: Cursor,
    head: Head,
}

pub(super) fn parse(
    ctx: &mut Context,
    progress: &mut Option<Box<Progress>>,
    input: &mut [u8],
    out: &mut Message,
    (room, held): (usize, bool),
) -> Trailers {
    let mut tlr = progress.take().unwrap_or_else(|| {
        Box::new(Progress {
            // the trailers have flags of their own: they are checked as a
            // request is
            ctx: Context {
                options: ctx.options,
                flags: MsgFlags(MsgFlags::NO_PHDR | MsgFlags::HDRS_ONLY),
                captured: None,
                curr_len: 0,
                body_len: 0,
                found: ctx.found,
                fixed: ctx.fixed,
            },
            cursor: Cursor::new(State::Trailers, 0),
            head: Head::default(),
        })
    });
    let Progress {
        ctx: own,
        cursor,
        head,
    } = &mut *tlr;
    let scanned = scan(input, cursor, own, Some(head));
    ctx.found = own.found;
    ctx.fixed = own.fixed;
    let len = match scanned {
        Err(invalid) => return Trailers::Invalid(Some(invalid.position)),
        Ok(Scanned::Complete(len)) => len,
        Ok(_) => {
            *progress = Some(tlr);
            return Trailers::NeedMore;
        }
    };
    // C's `max` is never more than the free room of the message, which the
    // caller's limit may be.
    if headers_size(&tlr.head, input) > room.min(out.free()) {
        if out.is_empty() && !held {
            Trailers::Invalid(tlr.ctx.captured)
        } else {
            // read it all again once there is room
            Trailers::NoRoom
        }
    } else if add(ctx, input, &tlr.head.fields, out).is_some() {
        Trailers::Added(len)
    } else {
        Trailers::Invalid(tlr.ctx.captured)
    }
}

fn add(ctx: &mut Context, buf: &[u8], fields: &[RawField], out: &mut Message) -> Option<()> {
    // fields that change framing or routing
    const FORBIDDEN: [&[u8]; 8] = [
        b"host",
        b"content-length",
        b"connection",
        b"proxy-connection",
        b"keep-alive",
        b"upgrade",
        b"te",
        b"transfer-encoding",
    ];
    for field in fields {
        let (name, value) = (field.name(buf), &buf[field.value.clone()]);
        for &c in name.iter() {
            if !is_token(c) || (c == b'_' && ctx.harden(Hardening::REJ_USCORE_TLR_NAM)) {
                return None;
            }
        }
        if FORBIDDEN.iter().any(|f| name.eq_ignore_ascii_case(f)) {
            return None;
        }
        for &c in value {
            let control = (c < 0x20 && c != b'\t') || c == 0x7f;
            // C does not even note a control character when the check is off
            let refused = control
                && ctx.options.hardening.has(Hardening::REJ_CTL_IN_HDR)
                && ctx.harden(Hardening::REJ_CTL_IN_HDR);
            if matches!(c, 0 | b'\r' | b'\n') || refused {
                return None;
            }
        }
        if ctx.harden(Hardening::DEL_ALL_TLR) {
            continue;
        }
        if ctx.found.has(Hardening::REJ_USCORE_TLR_NAM)
            && name.contains(&b'_')
            && ctx.harden(Hardening::DEL_USCORE_TLR_NAM)
        {
            continue;
        }
        if ctx.options.hardening.has(Hardening::DEL_UNREG_TLR)
            && matches!(name, [b'x' | b'X', b'-', ..])
            && ctx.harden(Hardening::DEL_UNREG_TLR)
        {
            continue;
        }
        out.push(Block::Trailer(Field {
            name: Text::lowercased(name),
            value: trim_lws(value).into(),
        }))
        .ok()?;
    }
    out.push(Block::EndOfTrailers).ok()
}
