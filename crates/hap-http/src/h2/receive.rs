//! A decoded header list becomes a request or a response.
//! C: h2.c: h2_make_htx_request, h2_make_htx_response, h2_prepare_htx_reqline,
//! h2_prepare_htx_stsline

use crate::chars::{is_ctl, is_lws, is_token, trim_lws};
use crate::cookie;
use crate::h1::{Hardening, Violations};
use crate::header::{LengthCheck, parse_content_length};
use crate::header_list::{Checks, Header, Name, Pseudo};
use crate::message::Text;
use crate::message::{Block, Field, LineFlags, Message, RequestLine, StatusLine};
use crate::method::Method;
use crate::uri;

/// What is known about a message before and after its headers, with the values
/// of `H2_MSGF_*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MsgFlags(pub u32);

impl MsgFlags {
    /// A body follows: the HEADERS frame did not end the stream.
    pub const BODY: u32 = 0x0001;
    pub const BODY_CL: u32 = 0x0002;
    /// A CONNECT tunnel.
    pub const BODY_TUNNEL: u32 = 0x0004;
    /// An interim response.
    pub const RSP_1XX: u32 = 0x0010;
    pub const BODYLESS_RSP: u32 = 0x0020;
    /// Extended CONNECT (RFC 8441) is in use.
    pub const EXT_CONNECT: u32 = 0x0040;
    /// Extended CONNECT is permitted.
    pub const EXT_CONN_OK: u32 = 0x0080;

    /// Whether any bit of `mask` is set.
    pub fn has(self, mask: u32) -> bool {
        self.0 & mask != 0
    }

    pub fn set(&mut self, mask: u32) {
        self.0 |= mask;
    }

    pub fn clear(&mut self, mask: u32) {
        self.0 &= !mask;
    }
}

/// The message was added. With `parsing_error` it must still be refused, which
/// C marks on the message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Received {
    pub parsing_error: bool,
}

/// The list is not a valid message, or does not fit. It is a stream error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// A header as it is checked: a pseudo-header or a regular field.
enum Checked<'a> {
    Pseudo(Pseudo, &'a [u8]),
    Field(&'a [u8], &'a [u8]),
}

/// Checks name and value of one header. Upper case is refused, and so are names
/// that are no token and unknown pseudo-headers.
fn check<'a>(
    header: &'a Header<'_>,
    strict_path: bool,
    checks: &mut Checks<'_>,
) -> Result<Checked<'a>, Refused> {
    let (pseudo, name) = match &header.name {
        Name::Pseudo(p) => (Some(*p), None),
        Name::Literal(n) => {
            let colon = n.first() == Some(&b':');
            for &c in &n[usize::from(colon)..] {
                if c.is_ascii_uppercase()
                    || !is_token(c)
                    || (c == b'_' && checks.harden(Hardening::REJ_USCORE_HDR_NAM))
                {
                    return Err(Refused);
                }
            }
            match Pseudo::from_name(n) {
                Some(p) => (Some(p), None),
                None => (None, Some((colon, &n[..]))),
            }
        }
    };
    let value: &[u8] = &header.value;
    let forbidden = if pseudo == Some(Pseudo::Path) && strict_path {
        // no control, space or '#' at all
        value.iter().any(|&c| c <= 0x20 || c == b'#')
    } else {
        checks.value_is_forbidden(value)
    };
    if forbidden {
        return Err(Refused);
    }
    match (pseudo, name) {
        (Some(p), _) => Ok(Checked::Pseudo(p, value)),
        (None, Some((false, name))) => Ok(Checked::Field(name, value)),
        _ => Err(Refused),
    }
}

/// The pseudo-headers seen.
#[derive(Default)]
struct Pseudos<'a>([Option<&'a [u8]>; 8]);

impl<'a> Pseudos<'a> {
    fn get(&self, p: Pseudo) -> Option<&'a [u8]> {
        self.0[p as usize]
    }

    /// Refuses a repetition.
    fn put(&mut self, p: Pseudo, value: &'a [u8]) -> Result<(), Refused> {
        match self.0[p as usize].replace(value) {
            Some(_) => Err(Refused),
            None => Ok(()),
        }
    }
}

/// Whether the hardening settings remove this field.
fn deleted(name: &[u8], checks: &mut Checks<'_>) -> bool {
    if checks.found.has(Hardening::REJ_USCORE_HDR_NAM)
        && name.contains(&b'_')
        && checks.harden(Hardening::DEL_USCORE_HDR_NAM)
    {
        return true;
    }
    checks.options.hardening.has(Hardening::DEL_UNREG_HDR)
        && matches!(name, [b'x' | b'X', b'-', ..])
        && checks.harden(Hardening::DEL_UNREG_HDR)
}

/// Fields about the connection, which HTTP/2 has no use for.
fn is_connection_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"upgrade" | b"transfer-encoding"
    )
}

/// Reads a `content-length` value. `None` for a repetition, which is dropped.
fn content_length<'a>(
    value: &'a [u8],
    msg: &mut MsgFlags,
    body_len: &mut u64,
    checks: &mut Checks<'_>,
) -> Result<Option<&'a [u8]>, Refused> {
    let seen = msg.has(MsgFlags::BODY_CL);
    let previous = seen.then_some(*body_len);
    let (len, digits) = parse_content_length(value, previous, |check| {
        checks.harden(match check {
            LengthCheck::LeadingZero => Hardening::REJ_CL_LEAD_ZERO,
            LengthCheck::Duplicate => Hardening::REJ_CL_DUP,
        })
    })
    .map_err(|_| Refused)?;
    *body_len = len;
    msg.set(MsgFlags::BODY_CL);
    Ok((!seen).then(|| &value[digits]))
}

fn add_header(out: &mut Message, name: &[u8], value: &[u8]) -> Result<(), Refused> {
    out.push(Block::Header(Field {
        name: Text::lowercased(name),
        value: value.into(),
    }))
    .map_err(|_| Refused)
}

fn end_headers(out: &mut Message, checks: &Checks<'_>) -> Result<(), Refused> {
    if out.blocks().count() > checks.options.max_headers {
        return Err(Refused);
    }
    out.push(Block::EndOfHeaders).map_err(|_| Refused)
}

/// The scheme's flags, and whether it is one that can be.
fn scheme_flags(scheme: &[u8], received: &mut Received) -> u32 {
    if scheme.eq_ignore_ascii_case(b"http") {
        LineFlags::HAS_SCHM | LineFlags::SCHM_HTTP
    } else if scheme.eq_ignore_ascii_case(b"https") {
        LineFlags::HAS_SCHM | LineFlags::SCHM_HTTPS
    } else {
        received.parsing_error |= !uri::is_valid_scheme(scheme);
        LineFlags::HAS_SCHM
    }
}

/// Adds the request line made of the pseudo-headers.
fn request_line(
    phdr: &Pseudos<'_>,
    out: &mut Message,
    msg: &mut MsgFlags,
    checks: &mut Checks<'_>,
    received: &mut Received,
) -> Result<(), Refused> {
    let mut method_name = phdr.get(Pseudo::Method).ok_or(Refused)?;
    let connect = method_name == b"CONNECT";
    let protocol = phdr.get(Pseudo::Protocol).is_some();
    let scheme = phdr.get(Pseudo::Scheme);
    let path = phdr.get(Pseudo::Path);
    let authority = phdr.get(Pseudo::Authority);
    let mut flags = 0;
    if connect && protocol && msg.has(MsgFlags::EXT_CONN_OK) {
        // extended CONNECT is a GET with an upgrade here
        let (Some(scheme), Some(_), Some(_)) = (scheme, path, authority) else {
            return Err(Refused);
        };
        flags |= scheme_flags(scheme, received);
        method_name = b"GET";
        msg.set(MsgFlags::EXT_CONNECT | MsgFlags::BODY_TUNNEL);
        msg.clear(MsgFlags::BODY);
    } else if connect {
        if protocol || scheme.is_some() || path.is_some() || authority.is_none() {
            return Err(Refused);
        }
        msg.set(MsgFlags::BODY_TUNNEL);
    } else {
        let (Some(scheme), Some(_), false) = (scheme, path, protocol) else {
            return Err(Refused);
        };
        flags |= scheme_flags(scheme, received);
    }

    if path.is_some_and(|p| p.first() != Some(&b'/') && p != b"*") {
        return Err(Refused);
    }
    if authority.is_some_and(uri::authority_has_forbidden_char) {
        return Err(Refused);
    }

    let target = if flags & LineFlags::HAS_SCHM == 0 {
        flags |= LineFlags::HAS_AUTHORITY;
        authority.unwrap_or_default().to_vec()
    } else if let Some(authority) = authority {
        let path = path.filter(|&p| p != b"*").unwrap_or_default();
        flags |= LineFlags::HAS_AUTHORITY;
        // HTTP/2 clients use the absolute form, so it says nothing about what
        // was meant; for other schemes it does
        if flags & (LineFlags::SCHM_HTTP | LineFlags::SCHM_HTTPS) != 0 {
            flags |= LineFlags::NORMALIZED_URI;
        }
        [scheme.unwrap_or_default(), b"://", authority, path].concat()
    } else {
        path.unwrap_or_default().to_vec()
    };

    if method_name.is_empty() {
        received.parsing_error = true;
    } else {
        for &c in method_name {
            if !is_token(c)
                || (c.is_ascii_lowercase() && checks.harden(Hardening::REJ_LCASE_METHOD))
            {
                received.parsing_error = true;
                break;
            }
        }
    }
    if target.is_empty() {
        return Err(Refused);
    }
    received.parsing_error |= target.iter().any(|&c| is_lws(c) || is_ctl(c));

    flags |= LineFlags::VER_11 | LineFlags::XFER_LEN;
    let method = Method::from_bytes(method_name);
    if method == Method::Head {
        msg.set(MsgFlags::BODYLESS_RSP);
        flags |= LineFlags::BODYLESS_RESP;
    }

    let advanced = (method == Method::Connect && !msg.has(MsgFlags::EXT_CONNECT))
        || method == Method::Trace
        || (method == Method::Other && method_name != b"PATCH" && method_name != b"QUERY");
    if advanced && checks.harden(Hardening::REJ_ADV_METH) {
        return Err(Refused);
    }
    let no_payload = matches!(
        method,
        Method::Get
            | Method::Head
            | Method::Delete
            | Method::Options
            | Method::Connect
            | Method::Trace
    );
    if msg.has(MsgFlags::BODY) && no_payload && checks.harden(Hardening::REJ_UNEXP_REQ_PLD) {
        return Err(Refused);
    }

    out.push(Block::Request(RequestLine {
        flags: LineFlags(flags),
        method,
        name: method_name.into(),
        uri: target.into(),
        version: b"HTTP/2.0".into(),
    }))
    .map_err(|_| Refused)
}

/// Appends a request to `out`, which is unchanged on error. `msg` starts with
/// what the frame and the connection tell ([`MsgFlags::BODY`] without
/// END_STREAM, [`MsgFlags::EXT_CONN_OK`]) and ends with what the headers do.
/// `body_len` is set with [`MsgFlags::BODY_CL`]. `relaxed` is
/// `option accept-unsafe-violations-in-http-request`.
pub fn request(
    list: &[Header<'_>],
    out: &mut Message,
    msg: &mut MsgFlags,
    body_len: &mut u64,
    relaxed: bool,
    checks: &mut Checks<'_>,
) -> Result<Received, Refused> {
    let before = out.clone();
    let result = add_request(list, out, msg, body_len, relaxed, checks);
    if result.is_err() {
        *out = before;
    }
    result
}

fn add_request(
    list: &[Header<'_>],
    out: &mut Message,
    msg: &mut MsgFlags,
    body_len: &mut u64,
    relaxed: bool,
    checks: &mut Checks<'_>,
) -> Result<Received, Refused> {
    out.expect_blocks(list.len() + 4);
    let relaxed_path = relaxed && checks.options.accept.allows(Violations::URL_FRAGMENT);
    let mut received = Received::default();
    let mut phdr = Pseudos::default();
    let mut started = false;
    let mut has_host = false;
    let mut hosts = 0;
    let mut line_flags = 0;
    let mut cookies = Vec::new();

    for header in list {
        let (name, value) = match check(header, !relaxed_path, checks)? {
            Checked::Pseudo(p, value) => {
                if started {
                    return Err(Refused);
                }
                phdr.put(p, value)?;
                continue;
            }
            Checked::Field(name, value) => (name, value),
        };
        if deleted(name, checks) {
            continue;
        }
        if !started {
            request_line(&phdr, out, msg, checks, &mut received)?;
            started = true;
            // `:authority` takes the place of `Host`
            if let Some(authority) = phdr.get(Pseudo::Authority) {
                add_header(out, b"host", authority)?;
                has_host = true;
            }
        }
        if name == b"host" {
            hosts += 1;
            if has_host {
                if hosts > 1 && checks.harden(Hardening::REJ_DUP_HOST_HDR) {
                    return Err(Refused);
                }
                continue;
            }
            has_host = true;
            if uri::authority_has_forbidden_char(value) {
                return Err(Refused);
            }
        }
        let mut value = value;
        if name == b"content-length" {
            let first = content_length(value, msg, body_len, checks)?;
            line_flags |= LineFlags::CLEN;
            let Some(digits) = first else { continue };
            value = digits;
        }
        if is_connection_field(name) || (name == b"te" && value != b"trailers") {
            return Err(Refused);
        }
        if name == b"cookie" {
            cookies.push(value);
            continue;
        }
        add_header(out, name, trim_lws(value))?;
    }

    if phdr.get(Pseudo::Status).is_some() {
        return Err(Refused);
    }
    if !started {
        request_line(&phdr, out, msg, checks, &mut received)?;
    }
    if msg.has(MsgFlags::BODY_TUNNEL) {
        msg.clear(MsgFlags::BODY | MsgFlags::BODY_CL);
    }
    if !msg.has(MsgFlags::BODY)
        || (msg.has(MsgFlags::BODY_CL) && *body_len == 0)
        || msg.has(MsgFlags::BODY_TUNNEL)
    {
        line_flags |= LineFlags::BODYLESS;
    }
    if msg.has(MsgFlags::EXT_CONNECT) {
        let protocol = phdr.get(Pseudo::Protocol).unwrap_or_default();
        let is = |name: &[u8]| protocol.eq_ignore_ascii_case(name);
        if is(b"h2c") || is(b"h2") {
            return Err(Refused);
        }
        if !is(b"websocket") && !is(b"webtransport") && checks.harden(Hardening::REJ_UNEXP_REQ_UPG)
        {
            return Err(Refused);
        }
        add_header(out, b"upgrade", protocol)?;
        add_header(out, b"connection", b"upgrade")?;
        line_flags |= LineFlags::CONN_UPG;
    }
    out.add_line_flags(line_flags);
    if !has_host && let Some(authority) = phdr.get(Pseudo::Authority) {
        add_header(out, b"host", authority)?;
    }
    cookie::merge(&cookies, out).map_err(|_| Refused)?;
    end_headers(out, checks)?;
    if msg.has(MsgFlags::BODY_TUNNEL) {
        out.set_eom();
    }
    if phdr.get(Pseudo::Scheme).is_some() {
        // as C, a message without room keeps its form
        let _ = out.normalize_scheme_based();
    }
    Ok(received)
}

/// Adds the status line made of the pseudo-headers and returns the status.
fn status_line(phdr: &Pseudos<'_>, out: &mut Message, msg: &mut MsgFlags) -> Result<u16, Refused> {
    let mut code = phdr.get(Pseudo::Status).ok_or(Refused)?;
    let &[h, t, u] = code else {
        return Err(Refused);
    };
    let mut flags = LineFlags::IS_RESP;
    // after an extended CONNECT, 200 means the tunnel is there
    let status = if msg.has(MsgFlags::EXT_CONNECT) && code == b"200" {
        code = b"101";
        101
    } else {
        if ![h, t, u].iter().all(u8::is_ascii_digit) {
            return Err(Refused);
        }
        [h, t, u]
            .iter()
            .fold(0, |n, &d| n * 10 + u16::from(d - b'0'))
    };
    if status == 101 {
        if !msg.has(MsgFlags::EXT_CONNECT) {
            return Err(Refused);
        }
    } else if status < 200 {
        msg.set(MsgFlags::RSP_1XX);
        msg.clear(MsgFlags::BODY);
    } else if status == 204 || status == 304 {
        msg.clear(MsgFlags::BODY);
        msg.set(MsgFlags::BODYLESS_RSP);
        flags |= LineFlags::BODYLESS_RESP;
    }
    flags |= LineFlags::VER_11 | LineFlags::XFER_LEN;
    out.push(Block::Response(StatusLine {
        flags: LineFlags(flags),
        status,
        version: b"HTTP/2.0".into(),
        code: code.into(),
        reason: Vec::new().into(),
    }))
    .map_err(|_| Refused)?;
    Ok(status)
}

/// Appends a response to `out`, which is unchanged on error. See [`request`];
/// `msg` may also start with [`MsgFlags::BODY_TUNNEL`] and
/// [`MsgFlags::EXT_CONNECT`] from the request. `upgrade` is the protocol of an
/// extended CONNECT sent, added to a 101.
pub fn response(
    list: &[Header<'_>],
    out: &mut Message,
    msg: &mut MsgFlags,
    body_len: &mut u64,
    upgrade: Option<&[u8]>,
    checks: &mut Checks<'_>,
) -> Result<Received, Refused> {
    let before = out.clone();
    let result = add_response(list, out, msg, body_len, upgrade, checks);
    if result.is_err() {
        *out = before;
    }
    result
}

fn add_response(
    list: &[Header<'_>],
    out: &mut Message,
    msg: &mut MsgFlags,
    body_len: &mut u64,
    upgrade: Option<&[u8]>,
    checks: &mut Checks<'_>,
) -> Result<Received, Refused> {
    out.expect_blocks(list.len() + 4);
    let mut phdr = Pseudos::default();
    let mut status = None;
    let mut line_flags = 0;

    for header in list {
        let (name, mut value) = match check(header, false, checks)? {
            Checked::Pseudo(p, value) => {
                if status.is_some() {
                    return Err(Refused);
                }
                phdr.put(p, value)?;
                continue;
            }
            Checked::Field(name, value) => (name, value),
        };
        if deleted(name, checks) {
            continue;
        }
        if status.is_none() {
            status = Some(status_line(&phdr, out, msg)?);
        }
        if name == b"content-length" {
            let first = content_length(value, msg, body_len, checks)?;
            line_flags |= LineFlags::CLEN;
            let Some(digits) = first else { continue };
            value = digits;
        }
        if is_connection_field(name) {
            return Err(Refused);
        }
        add_header(out, name, trim_lws(value))?;
    }

    use Pseudo as P;
    if [P::Authority, P::Method, P::Path, P::Scheme, P::Protocol]
        .into_iter()
        .any(|p| phdr.get(p).is_some())
    {
        return Err(Refused);
    }
    let status = match status {
        Some(status) => status,
        None => status_line(&phdr, out, msg)?,
    };
    if !(100..=599).contains(&status) && checks.harden(Hardening::REJ_OOR_STATUS) {
        return Err(Refused);
    }
    if (status < 200 || status == 204)
        && msg.has(MsgFlags::BODY_CL)
        && *body_len != 0
        && checks.harden(Hardening::REJ_FORB_PAYLOAD)
    {
        return Err(Refused);
    }
    if status == 101
        && let Some(protocol) = upgrade
    {
        add_header(out, b"connection", b"upgrade")?;
        add_header(out, b"upgrade", protocol)?;
        line_flags |= LineFlags::CONN_UPG;
    }
    if msg.has(MsgFlags::BODY_TUNNEL) && ((200..300).contains(&status) || status == 101) {
        msg.clear(MsgFlags::BODY | MsgFlags::BODY_CL);
    } else {
        msg.clear(MsgFlags::BODY_TUNNEL);
    }
    if !msg.has(MsgFlags::BODY)
        || (msg.has(MsgFlags::BODY_CL) && *body_len == 0)
        || msg.has(MsgFlags::BODY_TUNNEL)
    {
        line_flags |= LineFlags::BODYLESS;
    }
    out.add_line_flags(line_flags);
    end_headers(out, checks)?;
    if msg.has(MsgFlags::BODY_TUNNEL) {
        out.set_eom();
    }
    Ok(Received::default())
}
