//! A decoded field section becomes the head or the trailers of a message.
//! C: h3.c: h3_req_headers_to_htx, h3_resp_headers_to_htx, h3_trailers_to_htx

use super::Point;
use crate::chars::{is_ctl, is_lws, is_token, trim_lws};
use crate::cookie;
use crate::h1::{Hardening, Violations};
use crate::header::{LengthCheck, parse_content_length};
use crate::header_list::{Checks, Header, TrailerError, trailers_to_message};
use crate::message::Text;
use crate::message::{Block, Field, LineFlags, Message, RequestLine, StatusLine};
use crate::method::Method;
use crate::uri;

/// What C's traces say of a message it does not take; `None` where it says
/// nothing.
pub(super) type Why = Option<Point>;

/// Why the head or the trailers are not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The message is malformed: the stream is reset and a glitch counted.
    Malformed(Why),
    /// The request is not served (H3_REQUEST_REJECTED); `glitch` if it is
    /// counted.
    Rejected { glitch: bool, why: Why },
    /// It cannot be held: the connection is closed with H3_INTERNAL_ERROR.
    Internal,
}

/// The `content-length` of a stream's message and the DATA received.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Length {
    pub declared: Option<u64>,
    pub data: u64,
    /// The message has no content whatever it declares (response to HEAD,
    /// 204, 304). Only counts for responses.
    pub bodyless: bool,
    /// The last response head was an interim one.
    pub interim: bool,
}

impl Length {
    /// Whether the DATA frames fit the declared length; `end` if no more
    /// follow. C: h3_check_body_size
    pub fn fits(&self, end: bool, client: bool) -> bool {
        self.declared.is_none_or(|declared| {
            self.data <= declared && !(end && self.data < declared && !(client && self.bodyless))
        })
    }
}

/// What a conversion needs to know of its stream and connection.
pub(super) struct Context<'a, 'c> {
    pub length: &'a mut Length,
    pub checks: &'a mut Checks<'c>,
    /// We opened the stream.
    pub client: bool,
    /// The stream ends with this frame.
    pub fin: bool,
    pub max_rewrite: usize,
}

/// Fields about the connection, which HTTP/3 has no use for.
fn is_connection_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"upgrade" | b"transfer-encoding"
    )
}

/// Checks a regular field. C: _h3_handle_hdr
fn check_field(name: &[u8], value: &[u8], checks: &mut Checks<'_>) -> Result<(), Refusal> {
    if name.first() == Some(&b':') {
        return malformed(Point::PseudoLate);
    }
    for &c in name {
        if c.is_ascii_uppercase()
            || !is_token(c)
            || (c == b'_' && checks.harden(Hardening::REJ_USCORE_HDR_NAM))
        {
            // An underscore is a token in lower case: only hardening takes it.
            return malformed(if c == b'_' {
                Point::Underscore
            } else {
                Point::FieldName
            });
        }
    }
    if checks.value_is_forbidden(value) {
        return malformed(Point::ValueControl);
    }
    Ok(())
}

#[cold]
fn malformed<T>(why: Point) -> Result<T, Refusal> {
    Err(Refusal::Malformed(Some(why)))
}

impl Context<'_, '_> {
    /// Takes a `content-length` value; `None` for a repetition, which is
    /// dropped.
    fn content_length<'v>(&mut self, value: &'v [u8]) -> Result<Option<&'v [u8]>, Refusal> {
        let previous = self.length.declared;
        let checks = &mut *self.checks;
        let (length, digits) = parse_content_length(value, previous, |check| {
            checks.harden(match check {
                LengthCheck::LeadingZero => Hardening::REJ_CL_LEAD_ZERO,
                LengthCheck::Duplicate => Hardening::REJ_CL_DUP,
            })
        })
        .map_err(|_| Refusal::Malformed(Some(Point::ContentLengthInvalid)))?;
        self.length.declared = Some(length);
        if previous.is_some() {
            return Ok(None);
        }
        if !self.length.fits(self.fin, self.client) {
            return malformed(Point::ContentLength);
        }
        Ok(Some(&value[digits]))
    }

    /// Adds the end of the head and checks that enough room is left.
    fn end_headers(&self, out: &mut Message) -> Result<(), Refusal> {
        if out.blocks().count() > self.checks.options.max_headers {
            return Err(Refusal::Internal);
        }
        push(out, Block::EndOfHeaders)?;
        if self.fin {
            out.set_eom();
        }
        if out.free() < self.max_rewrite {
            return Err(Refusal::Internal);
        }
        Ok(())
    }
}

fn push(out: &mut Message, block: Block) -> Result<(), Refusal> {
    out.push(block).map_err(|_| Refusal::Internal)
}

fn add_header(out: &mut Message, name: &[u8], value: &[u8]) -> Result<(), Refusal> {
    let field = Field {
        name: Text::lowercased(name),
        value: value.into(),
    };
    push(out, Block::Header(field))
}

/// The leading fields whose names start with a colon, with their values
/// checked.
fn pseudo_headers<'l>(
    list: &'l [Header<'_>],
    checks: &mut Checks<'_>,
    mut take: impl FnMut(&[u8], &'l [u8], &mut Checks<'_>) -> Result<(), Refusal>,
) -> Result<&'l [Header<'l>], Refusal> {
    let mut at = 0;
    while let Some(header) = list.get(at) {
        let name = header.name.bytes();
        if name.first() != Some(&b':') {
            break;
        }
        if checks.value_is_forbidden(&header.value) {
            return malformed(Point::PseudoControl);
        }
        take(name, &header.value, checks)?;
        at += 1;
    }
    Ok(&list[at..])
}

/// `:authority` and `Host` are not empty and say the same.
/// C: h3_set_authority
fn set_authority<'v>(authority: &mut Option<&'v [u8]>, value: &'v [u8]) -> Result<(), Refusal> {
    if authority.is_some_and(|a| a != value) {
        return malformed(Point::AuthorityDiffers);
    }
    if value.is_empty() {
        return malformed(Point::AuthorityEmpty);
    }
    *authority = Some(value);
    Ok(())
}

fn once<'v>(slot: &mut Option<&'v [u8]>, value: &'v [u8], twice: Point) -> Result<(), Refusal> {
    match slot.replace(value) {
        Some(_) => malformed(twice),
        None => Ok(()),
    }
}

/// C: http_method_has_forbidden_char
fn method_is_forbidden(name: &[u8], checks: &mut Checks<'_>) -> bool {
    name.is_empty()
        || name.iter().any(|&c| {
            !is_token(c) || (c.is_ascii_lowercase() && checks.harden(Hardening::REJ_LCASE_METHOD))
        })
}

/// Appends the request made of `list` to `out`, which is empty. After a
/// refusal it holds rubbish. `relaxed` is
/// `option accept-unsafe-violations-in-http-request`.
pub(super) fn request(
    list: &[Header<'_>],
    out: &mut Message,
    ctx: &mut Context<'_, '_>,
    relaxed: bool,
) -> Result<(), Refusal> {
    let relaxed_path = relaxed && ctx.checks.options.accept.allows(Violations::URL_FRAGMENT);
    let (mut method, mut path, mut scheme, mut authority) = (None, None, None, None);
    let mut flags = 0;

    let fields = pseudo_headers(list, ctx.checks, |name, value, checks| {
        match name {
            b":method" => {
                if method.is_some() {
                    return malformed(Point::MethodDuplicated);
                }
                if method_is_forbidden(value, checks) {
                    return malformed(Point::MethodInvalid);
                }
                method = Some(value);
            }
            b":path" => {
                if path.is_some() {
                    return malformed(Point::PathDuplicated);
                }
                if !relaxed_path && value.iter().any(|&c| c <= 0x20 || c == b'#') {
                    return malformed(Point::PathForbidden);
                }
                path = Some(value);
            }
            b":scheme" => {
                once(&mut scheme, value, Point::SchemeDuplicated)?;
                flags |= LineFlags::HAS_SCHM;
                if value.eq_ignore_ascii_case(b"http") {
                    flags |= LineFlags::SCHM_HTTP;
                } else if value.eq_ignore_ascii_case(b"https") {
                    flags |= LineFlags::SCHM_HTTPS;
                } else if !uri::is_valid_scheme(value) {
                    return malformed(Point::SchemeInvalid);
                }
            }
            b":authority" => {
                if authority.is_some() {
                    return malformed(Point::AuthorityDuplicated);
                }
                set_authority(&mut authority, value)?;
            }
            _ => return malformed(Point::PseudoUnknown),
        }
        Ok(())
    })?;

    // any method which starts so is taken for CONNECT, which is not supported
    if method.is_some_and(|m: &[u8]| m.starts_with(b"CONNECT")) {
        return Err(Refusal::Rejected {
            glitch: false,
            why: None,
        });
    }
    let (Some(method_name), Some(scheme), Some(path)) = (method, scheme, path) else {
        return malformed(Point::PseudoMissing);
    };
    flags |= LineFlags::VER_11 | LineFlags::XFER_LEN;
    if !(path.first() == Some(&b'/') || path == b"*") {
        return malformed(Point::PathInvalid);
    }
    if authority.is_some_and(uri::authority_has_forbidden_char) {
        return malformed(Point::AuthorityInvalid);
    }

    let target = match authority {
        Some(authority) => {
            let path = if path == b"*" { b"" } else { path };
            let mut target = [scheme, b"://", authority, path].concat();
            // C builds it in a buffer of this size
            target.truncate(ctx.checks.options.buffer_size);
            flags |= LineFlags::HAS_AUTHORITY;
            if flags & (LineFlags::SCHM_HTTP | LineFlags::SCHM_HTTPS) != 0 {
                flags |= LineFlags::NORMALIZED_URI;
            }
            target
        }
        None => path.to_vec(),
    };
    if target.iter().any(|&c| is_lws(c) || is_ctl(c)) {
        return malformed(Point::UriInvalid);
    }

    let kind = Method::from_bytes(method_name);
    if ctx.fin {
        flags |= LineFlags::BODYLESS;
    }
    // Room for the line, the headers and what ends them: the table of the
    // blocks is not moved again and again as they come.
    out.expect_blocks(fields.len() + 4);
    push(
        out,
        Block::Request(RequestLine {
            flags: LineFlags(flags),
            method: kind,
            name: method_name.into(),
            uri: target.into(),
            version: b"HTTP/3.0".into(),
        }),
    )?;

    let advanced = matches!(kind, Method::Connect | Method::Trace)
        || (kind == Method::Other && method_name != b"PATCH" && method_name != b"QUERY");
    if advanced && ctx.checks.harden(Hardening::REJ_ADV_METH) {
        return Err(Refusal::Rejected {
            glitch: true,
            why: Some(Point::AdvancedMethod),
        });
    }
    let no_payload = matches!(
        kind,
        Method::Get
            | Method::Head
            | Method::Delete
            | Method::Options
            | Method::Connect
            | Method::Trace
    );
    if !ctx.fin && no_payload && ctx.checks.harden(Hardening::REJ_UNEXP_REQ_PLD) {
        return Err(Refusal::Rejected {
            glitch: true,
            why: Some(Point::UnexpectedPayload),
        });
    }
    if let Some(authority) = authority {
        add_header(out, b"host", authority)?;
    }

    let mut hosts = 0;
    let mut cookies = Vec::new();
    for header in fields {
        let (name, mut value) = (header.name.bytes(), &*header.value);
        check_field(name, value, ctx.checks)?;
        if ctx.checks.found.has(Hardening::REJ_USCORE_HDR_NAM)
            && name.contains(&b'_')
            && ctx.checks.harden(Hardening::DEL_USCORE_HDR_NAM)
        {
            continue;
        }
        if ctx.checks.options.hardening.has(Hardening::DEL_UNREG_HDR)
            && matches!(name, [b'x' | b'X', b'-', ..])
            && ctx.checks.harden(Hardening::DEL_UNREG_HDR)
        {
            continue;
        }
        if name == b"host" {
            let had = authority.is_some();
            hosts += 1;
            if uri::authority_has_forbidden_char(value) {
                return malformed(Point::AuthorityInvalid);
            }
            set_authority(&mut authority, value)?;
            if had {
                if hosts > 1 && ctx.checks.harden(Hardening::REJ_DUP_HOST_HDR) {
                    return Err(Refusal::Malformed(None));
                }
                continue;
            }
        } else if name == b"cookie" {
            cookies.push(value);
            continue;
        } else if name == b"content-length" {
            let first = ctx.content_length(value)?;
            let Some(digits) = first else { continue };
            value = digits;
            out.add_line_flags(LineFlags::CLEN);
        } else if is_connection_field(name) {
            return malformed(Point::ConnectionHeader);
        } else if name == b"te" && value != b"trailers" {
            return malformed(Point::TeHeader);
        }
        add_header(out, name, trim_lws(value))?;
    }

    if authority.is_none() {
        return malformed(Point::AuthorityMissing);
    }
    cookie::merge(&cookies, out).map_err(|_| Refusal::Internal)?;
    ctx.end_headers(out)
}

/// Appends the response made of `list` to `out`, which is empty. After a
/// refusal it holds rubbish. Returns the status.
pub(super) fn response(
    list: &[Header<'_>],
    out: &mut Message,
    ctx: &mut Context<'_, '_>,
) -> Result<u16, Refusal> {
    let mut code = None;
    let fields = pseudo_headers(list, ctx.checks, |name, value, _| match name {
        b":status" => once(&mut code, value, Point::StatusDuplicated),
        _ => malformed(Point::PseudoUnknown),
    })?;

    let code: &[u8] = code.unwrap_or_default();
    if code.len() != 3 {
        return malformed(Point::StatusInvalid);
    }
    if !code.iter().all(u8::is_ascii_digit) {
        return malformed(Point::StatusDigits);
    }
    let status = code.iter().fold(0, |n, &d| n * 10 + u16::from(d - b'0'));
    let interim = (100..200).contains(&status);
    // a final response must follow an interim one
    if code.first() == Some(&b'1') && ctx.fin {
        return malformed(Point::InterimEnds);
    }
    let mut flags = LineFlags::VER_11 | LineFlags::XFER_LEN;
    if ctx.fin || interim {
        flags |= LineFlags::BODYLESS;
    }
    out.expect_blocks(fields.len() + 4);
    push(
        out,
        Block::Response(StatusLine {
            flags: LineFlags(flags),
            status,
            version: b"HTTP/3.0".into(),
            code: code.into(),
            reason: Vec::new().into(),
        }),
    )?;
    if status == 204 || status == 304 {
        ctx.length.bodyless = true;
    }

    for header in fields {
        let (name, mut value) = (header.name.bytes(), &*header.value);
        check_field(name, value, ctx.checks)?;
        if is_connection_field(name) {
            return malformed(Point::ConnectionHeader);
        } else if name == b"content-length" {
            let first = ctx.content_length(value)?;
            let Some(digits) = first else { continue };
            value = digits;
            out.add_line_flags(LineFlags::CLEN);
        }
        add_header(out, name, trim_lws(value))?;
    }
    ctx.end_headers(out)?;

    if !(100..=599).contains(&status) && ctx.checks.harden(Hardening::REJ_OOR_STATUS) {
        return malformed(Point::StatusOutOfRange);
    }
    if (status < 200 || status == 204)
        && ctx.length.declared.is_some_and(|l| l != 0)
        && ctx.checks.harden(Hardening::REJ_FORB_PAYLOAD)
    {
        return malformed(Point::ResponsePayload);
    }
    Ok(status)
}

/// Appends the trailers made of `list` to `out`, which holds nothing but
/// perhaps the head, and is unchanged on error.
pub(super) fn trailers(
    list: &[Header<'_>],
    out: &mut Message,
    checks: &mut Checks<'_>,
) -> Result<(), Refusal> {
    trailers_to_message(list, out, false, checks).map_err(|e| match e {
        TrailerError::Pseudo => Refusal::Malformed(Some(Point::TrailersPseudo)),
        TrailerError::Name => Refusal::Malformed(Some(Point::TrailersName)),
        TrailerError::Forbidden => Refusal::Malformed(Some(Point::TrailersForbidden)),
        TrailerError::Value => Refusal::Malformed(Some(Point::TrailersValue)),
        TrailerError::TooMany | TrailerError::TooLarge => Refusal::Internal,
    })
}
