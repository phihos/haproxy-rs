//! The replies the preset rules of the protocols understand themselves.
//! C: tcpcheck.c: tcpcheck_mysql_expect_*(), tcpcheck_ldap_expect_bindrsp(),
//! tcpcheck_spop_expect_hello()

use hap_config::proxy::checks::Custom;
use hap_sample::Data;

use super::context::CheckContext;
use super::expect::{About, Eval, failure_message};
use super::status::Status;

/// Fails with `info` as what the protocol has to say.
fn fail(
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    status: Status,
    info: &[u8],
    code: &mut i32,
) -> Eval {
    let empty = ctx.received.is_empty();
    let message = failure_message(about, ctx, false, info, empty, code);
    Eval::fail(status, message)
}

pub fn expect(
    kind: Custom,
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    last: bool,
    code: &mut i32,
) -> Eval {
    let ok = about.expect.ok_status.map_or(Status::L7Ok, Status::from);
    match kind {
        Custom::MysqlHandshake => mysql_packet(about, ctx, 0, ok, last, code),
        Custom::MysqlOk => match packet_length(&ctx.received, 0) {
            Some(length) => mysql_packet(about, ctx, length + 4, ok, last, code),
            None => mysql_packet(about, ctx, 0, ok, last, code),
        },
        Custom::MysqlAuth => mysql_auth(about, ctx, last, code),
        Custom::MysqlAuthDone => mysql_auth_done(about, ctx, ok, last, code),
        Custom::LdapBind => match ldap_bind(&ctx.received) {
            Ldap::Success => {
                *code = 0;
                Eval {
                    report: Some((ok, b"Success".to_vec())),
                    ..Eval::next()
                }
            }
            Ldap::Refused(result) => {
                *code = i32::from(result);
                let why = b"See RFC: http://tools.ietf.org/html/rfc4511#section-4.1.9";
                fail(about, ctx, Status::L7Status, why, code)
            }
            Ldap::Foreign => fail(about, ctx, Status::L7Response, b"Not LDAPv3 protocol", code),
            Ldap::Short if !last => Eval::wait(),
            Ldap::Short => fail(about, ctx, Status::L7Response, b"", code),
        },
        Custom::SpopHello => {
            let max = ctx.bufsize().saturating_sub(4) as u64;
            match spop_hello(&ctx.received, max) {
                Spop::Hello => Eval {
                    report: Some((ok, b"SPOA server is ok".to_vec())),
                    ..Eval::next()
                },
                Spop::Short if !last => Eval::wait(),
                Spop::Short => spop_fail(about, ctx, SPOP_INVALID, None, code),
                Spop::Error(error, said) => spop_fail(about, ctx, error, said, code),
            }
        }
        // `expect custom` has no function: C goes on.
        Custom::Unset => Eval::next(),
        // Agent checks are refused at the start.
        Custom::AgentReply => Eval::stop(),
    }
}

/// The length of the MySQL packet at `offset`, which its first 3 bytes say.
fn packet_length(data: &[u8], offset: usize) -> Option<usize> {
    match data.get(offset..offset + 3)? {
        &[a, b, c] => Some(u32::from_le_bytes([a, b, c, 0]) as usize),
        _ => None,
    }
}

/// The server's version, which starts the first packet.
fn version(data: &[u8]) -> &[u8] {
    let text = data.get(5..).unwrap_or_default();
    text.split(|&c| c == 0).next().unwrap_or_default()
}

/// The error number and text of an `ERR_Packet` at `offset`.
fn error_packet(data: &[u8], offset: usize) -> (i32, &[u8]) {
    let byte = |at: usize| data.get(offset + at).copied().unwrap_or(0);
    let number = i32::from(u16::from_le_bytes([byte(5), byte(6)]));
    (number, data.get(offset + 7..).unwrap_or_default())
}

fn mysql_packet(
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    offset: usize,
    ok: Status,
    last: bool,
    code: &mut i32,
) -> Eval {
    let data = &ctx.received;
    let whole = packet_length(data, offset)
        .filter(|_| data.len() >= offset + 5)
        .filter(|length| data.len() >= offset + length + 4);
    let Some(length) = whole else {
        if !last {
            return Eval::wait();
        }
        return fail(about, ctx, Status::L7Response, b"", code);
    };
    if data[offset + 4] == 0xff {
        if length < 4 {
            return fail(about, ctx, Status::L7Response, b"", code);
        }
        let (number, text) = error_packet(data, offset);
        let text = text.to_vec();
        *code = number;
        return fail(about, ctx, Status::L7Status, &text, code);
    }
    if !about.last_step {
        return Eval::next();
    }
    Eval {
        report: Some((ok, version(&ctx.received).to_vec())),
        ..Eval::next()
    }
}

/// What follows the packets at `offset`.
#[derive(Debug, PartialEq, Eq)]
enum Walk {
    /// A packet to handle, with its place, length and first byte.
    Found(usize, usize, u8),
    More,
    Invalid,
    /// The full authentication, which takes the password.
    Full,
}

/// Skips the `AuthMoreData` packets which announce a fast authentication
/// (`tcpcheck_mysql_walk_packets`).
fn walk(data: &[u8], mut offset: usize, last: bool) -> Walk {
    let incomplete = if last { Walk::Invalid } else { Walk::More };
    loop {
        if data.len() < offset + 5 {
            return incomplete;
        }
        let Some(length) = packet_length(data, offset) else {
            return incomplete;
        };
        if data.len() < offset + length + 4 {
            return incomplete;
        }
        let kind = data[offset + 4];
        if kind != 1 || length < 2 {
            return Walk::Found(offset, length, kind);
        }
        match data[offset + 5] {
            3 => {}
            2 | 4 => return Walk::Full,
            _ => return Walk::Invalid,
        }
        offset += length + 4;
    }
}

const INVALID_RESPONSE: &[u8] = b"Invalid or truncated response to the authentication request";
const FULL_REQUIRED: &[u8] = b"Full authentication requested by the server, a password is required";
const INVALID_ERROR: &[u8] = b"Invalid MySQL error packet";
const UNEXPECTED_PACKET: &[u8] =
    b"Unexpected MySQL packet in response to the authentication request";

/// The command which ends the session.
const QUIT: [u8; 5] = [1, 0, 0, 0, 1];

/// The answer to an `AuthSwitchRequest` for `plugin`, with `COM_QUIT` behind
/// it: the password is empty.
fn switch_reply(plugin: &[u8], sequence: u8) -> Option<Vec<u8>> {
    let length = match plugin {
        b"mysql_native_password" => 0u8,
        b"caching_sha2_password" | b"sha256_password" => 1,
        _ => return None,
    };
    let mut reply = vec![length, 0, 0, sequence.wrapping_add(1)];
    reply.extend(std::iter::repeat_n(0, length.into()));
    reply.extend(QUIT);
    Some(reply)
}

fn mysql_auth(about: About<'_>, ctx: &mut CheckContext<'_>, last: bool, code: &mut i32) -> Eval {
    let data = ctx.received.clone();
    let refuse = |ctx: &mut CheckContext<'_>, why: &[u8], code: &mut i32| {
        fail(about, ctx, Status::L7Response, why, code)
    };
    if data.len() < 5 {
        return Eval::wait();
    }
    // Past the handshake which starts the buffer.
    let handshake = 4 + packet_length(&data, 0).unwrap_or(0);
    let (at, length, kind) = match walk(&data, handshake, last) {
        Walk::Found(at, length, kind) => (at, length, kind),
        Walk::More => return Eval::wait(),
        Walk::Invalid => return refuse(ctx, INVALID_RESPONSE, code),
        Walk::Full => return refuse(ctx, FULL_REQUIRED, code),
    };
    if !ctx.set_named("check.version", &Data::Str(version(&data).to_vec())) {
        return refuse(ctx, b"Failed to store the MySQL server version", code);
    }
    match kind {
        0 => {
            if !ctx.set_named("check.authok", &Data::Bool(1))
                || !ctx.set_named("check.authreply", &Data::Bin(QUIT.to_vec()))
            {
                let why = b"Failed to store the MySQL authentication completion";
                return refuse(ctx, why, code);
            }
        }
        0xff => {
            if length < 4 {
                return refuse(ctx, INVALID_ERROR, code);
            }
            let (number, text) = error_packet(&data, at);
            *code = number;
            let text = &text[..text.len().min(length - 3)];
            return fail(about, ctx, Status::L7Status, text, code);
        }
        0xfe => {
            let payload = data.get(at + 5..at + 4 + length).unwrap_or_default();
            let end = payload.iter().position(|&c| c == 0);
            let Some(end) = end.filter(|_| length >= 2) else {
                let why = b"Invalid MySQL authentication method switch request";
                return refuse(ctx, why, code);
            };
            let Some(reply) = switch_reply(&payload[..end], data[at + 3]) else {
                let why = b"Unsupported authentication plugin requested by the server";
                return refuse(ctx, why, code);
            };
            if !ctx.set_named("check.authreply", &Data::Bin(reply)) {
                let why = b"Failed to store the MySQL authentication reply";
                return refuse(ctx, why, code);
            }
        }
        _ => return refuse(ctx, UNEXPECTED_PACKET, code),
    }
    Eval::next()
}

fn mysql_auth_done(
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    ok: Status,
    last: bool,
    code: &mut i32,
) -> Eval {
    let refuse = |ctx: &mut CheckContext<'_>, why: &[u8], code: &mut i32| {
        fail(about, ctx, Status::L7Response, why, code)
    };
    if ctx.received.is_empty() {
        if !last {
            return Eval::wait();
        }
        // The server closed because of the `COM_QUIT` sent already.
        if !matches!(ctx.get_named("check.authok"), Some(Data::Bool(1))) {
            let why = b"Connection closed before the end of the MySQL authentication";
            return refuse(ctx, why, code);
        }
    } else {
        let data = ctx.received.clone();
        match walk(&data, 0, last) {
            Walk::Found(_, _, 0) => {}
            Walk::Found(at, length, 0xff) => {
                if length < 4 {
                    return refuse(ctx, INVALID_ERROR, code);
                }
                let (number, text) = error_packet(&data, at);
                *code = number;
                let text = &text[..text.len().min(length - 3)];
                return fail(about, ctx, Status::L7Status, text, code);
            }
            Walk::Found(_, _, 0xfe) => {
                let why = b"Unexpected MySQL authentication method switch request";
                return refuse(ctx, why, code);
            }
            Walk::Found(..) => return refuse(ctx, UNEXPECTED_PACKET, code),
            Walk::More => return Eval::wait(),
            Walk::Invalid => return refuse(ctx, INVALID_RESPONSE, code),
            Walk::Full => return refuse(ctx, FULL_REQUIRED, code),
        }
    }
    let version = match ctx.get_named("check.version") {
        Some(Data::Str(version)) => version,
        _ => b"MySQL server is ok".to_vec(),
    };
    Eval {
        report: Some((ok, version)),
        ..Eval::stop()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Ldap {
    Success,
    Refused(u8),
    Foreign,
    Short,
}

/// The `bindResponse` of an LDAP server, whose first byte an earlier rule has
/// seen.
fn ldap_bind(data: &[u8]) -> Ldap {
    let parse = || -> Result<u8, Ldap> {
        let byte = |at: usize| data.get(at).copied().ok_or(Ldap::Short);
        let mut at = 1;
        let first = byte(at)?;
        let (length, width) = if first & 0x80 != 0 {
            let width = usize::from(first & 0x7f);
            let bytes = data.get(at + 1..at + 1 + width).ok_or(Ldap::Short)?;
            let length = match *bytes {
                [a, b, c, d] => u32::from_be_bytes([a, b, c, d]),
                [a, b] => u16::from_be_bytes([a, b]).into(),
                _ => return Err(Ldap::Foreign),
            };
            (length as usize, width)
        } else {
            (usize::from(first), 0)
        };
        at += 1 + width;
        if data.len().saturating_sub(at) < length || length < 5 {
            return Err(Ldap::Short);
        }
        // messageID 1, then bindResponse
        if data.get(at..at + 4) != Some(&[2, 1, 1, 0x61]) {
            return Err(Ldap::Foreign);
        }
        at += 4;
        let size = byte(at)?;
        let width = if size & 0x80 != 0 {
            usize::from(size & 0x7f)
        } else {
            0
        };
        if data.len().saturating_sub(at) < 1 + width + 3 {
            return Err(Ldap::Short);
        }
        at += 1 + width;
        if data.get(at..at + 2) != Some(&[0x0a, 1]) {
            return Err(Ldap::Foreign);
        }
        byte(at + 2)
    };
    match parse() {
        Ok(0) => Ldap::Success,
        Ok(result) => Ldap::Refused(result),
        Err(other) => other,
    }
}

const SPOP_INVALID: i32 = 4;

/// `spop_err_reasons`, by number.
fn spop_reason(error: i32) -> &'static str {
    match error {
        0 => "normal",
        1 => "I/O error",
        2 => "a timeout occurred",
        3 => "frame is too big",
        4 => "invalid frame received",
        5 => "version value not found",
        6 => "max-frame-size value not found",
        7 => "capabilities value not found",
        8 => "unsupported version",
        9 => "max-frame-size too big or too small",
        10 => "fragmentation not supported",
        11 => "invalid interlaced frames",
        12 => "frame-id not found",
        13 => "resource allocation error",
        99 => "an unknown error occurred",
        _ => "",
    }
}

fn spop_fail(
    about: About<'_>,
    ctx: &mut CheckContext<'_>,
    error: i32,
    said: Option<Vec<u8>>,
    code: &mut i32,
) -> Eval {
    *code = error;
    let info = said.unwrap_or_else(|| spop_reason(error).into());
    fail(about, ctx, Status::L7Response, &info, code)
}

#[derive(Debug, PartialEq, Eq)]
enum Spop {
    Hello,
    Short,
    /// The number of the error and what the agent said of it.
    Error(i32, Option<Vec<u8>>),
}

/// The fields of an SPOP frame.
struct Frame<'a>(&'a [u8]);

impl<'a> Frame<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    /// `decode_varint()`
    fn number(&mut self) -> Option<u64> {
        let mut value = u64::from(self.byte()?);
        if value < 240 {
            return Some(value);
        }
        let mut shift = 4;
        loop {
            let next = u64::from(self.byte()?);
            if shift >= 60 && next > 0xf {
                return None;
            }
            value = value.checked_add(next << shift)?;
            shift += 7;
            if next < 128 {
                return Some(value);
            }
        }
    }

    fn buffer(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.number()?).ok()?;
        let (value, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(value)
    }

    /// The type of a value, without its flags.
    fn kind(&mut self) -> Option<u8> {
        self.byte().map(|t| t & 0x0f)
    }

    fn integer(&mut self) -> Option<u64> {
        matches!(self.kind()?, 2..=5)
            .then(|| self.number())
            .flatten()
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        (self.kind()? == 8).then(|| self.buffer()).flatten()
    }

    fn skip(&mut self) -> Option<()> {
        match self.kind()? {
            2..=5 => self.number().map(drop),
            6 => self.0.split_at_checked(4).map(|(_, rest)| self.0 = rest),
            7 => self.0.split_at_checked(16).map(|(_, rest)| self.0 = rest),
            8 | 9 => self.buffer().map(drop),
            _ => Some(()),
        }
    }
}

/// `spoe_str_to_vsn()`: `major.minor` as one number.
fn version_number(text: &[u8]) -> Option<u64> {
    let text = text.trim_ascii();
    let dot = text.iter().position(|&c| c == b'.')?;
    let number = |digits: &[u8]| {
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse::<u64>().ok()
    };
    let major = number(&text[..dot])?;
    let minor = number(&text[dot + 1..])?;
    (major != 0 && minor <= 999).then(|| major.saturating_mul(1000).saturating_add(minor))
}

/// The `AGENT-HELLO` or `AGENT-DISCONNECT` which answers the `HELLO`.
fn spop_hello(data: &[u8], max_frame: u64) -> Spop {
    let invalid = Spop::Error(SPOP_INVALID, None);
    if data.len() < 11 {
        return Spop::Short;
    }
    let word = |at: usize| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    let (length, kind, flags) = (word(0), data[4], word(5));
    if !matches!(kind, 101 | 102) || flags != 1 || data[9] != 0 || data[10] != 0 {
        return invalid;
    }
    if length as usize > data.len() - 4 {
        return Spop::Short;
    }
    if length == 0 {
        return invalid;
    }
    let mut frame = Frame(&data[11..]);
    // C: the first byte after the ids is taken as the frame's type.
    if frame.0.first() == Some(&102) {
        return spop_disconnect(frame).unwrap_or(invalid);
    }
    let (mut vsn, mut size, mut capabilities) = (None, 0, false);
    while !frame.0.is_empty() {
        let Some(key) = frame.buffer().filter(|k| !k.is_empty()) else {
            return invalid;
        };
        match key {
            b"version" => {
                let Some(value) = frame.string() else {
                    return invalid;
                };
                let Some(number) = version_number(value) else {
                    return Spop::Error(SPOP_INVALID, None);
                };
                if number != 2000 {
                    return Spop::Error(8, None);
                }
                vsn = Some(number);
            }
            b"max-frame-size" => {
                let Some(value) = frame.integer() else {
                    return invalid;
                };
                if !(256..=max_frame).contains(&value) {
                    return Spop::Error(9, None);
                }
                size = value;
            }
            b"capabilities" => {
                if frame.string().is_none() {
                    return invalid;
                }
                capabilities = true;
            }
            _ => {
                if frame.skip().is_none() {
                    return invalid;
                }
            }
        }
    }
    if vsn.is_none() {
        Spop::Error(5, None)
    } else if size == 0 {
        Spop::Error(6, None)
    } else if !capabilities {
        Spop::Error(7, None)
    } else {
        Spop::Hello
    }
}

/// What a `DISCONNECT` says went wrong; `None` if it cannot be read.
fn spop_disconnect(mut frame: Frame<'_>) -> Option<Spop> {
    let (mut error, mut said) = (0, None);
    while !frame.0.is_empty() {
        let key = frame.buffer().filter(|k| !k.is_empty())?;
        match key {
            b"status-code" => {
                let number = frame.integer()?;
                error = if number >= 100 { 99 } else { number as i32 };
            }
            b"message" => {
                let text = frame.string().filter(|t| t.len() <= 255)?;
                said = Some(text.to_vec());
            }
            _ => frame.skip()?,
        }
    }
    Some(Spop::Error(error, said))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bind_response() {
        let ok = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00";
        assert_eq!(ldap_bind(ok), Ldap::Success);
        assert_eq!(ldap_bind(&ok[..5]), Ldap::Short);
        let mut refused = *ok;
        refused[9] = 49;
        assert_eq!(ldap_bind(&refused), Ldap::Refused(49));
        refused[5] = 0x60;
        assert_eq!(ldap_bind(&refused), Ldap::Foreign);
    }

    #[test]
    fn mysql_packets_are_walked() {
        let data = b"\x02\x00\x00\x02\x01\x03\x01\x00\x00\x03\x00";
        assert_eq!(walk(data, 0, false), Walk::Found(6, 1, 0));
        assert_eq!(walk(&data[..8], 0, false), Walk::More);
        assert_eq!(walk(&data[..8], 0, true), Walk::Invalid);
        assert_eq!(walk(b"\x02\x00\x00\x02\x01\x04", 0, false), Walk::Full);
    }

    #[test]
    fn switch_replies() {
        assert_eq!(
            switch_reply(b"mysql_native_password", 2),
            Some(b"\x00\x00\x00\x03\x01\x00\x00\x00\x01".to_vec())
        );
        assert_eq!(
            switch_reply(b"sha256_password", 2),
            Some(b"\x01\x00\x00\x03\x00\x01\x00\x00\x00\x01".to_vec())
        );
        assert_eq!(switch_reply(b"other", 2), None);
    }

    #[test]
    fn a_hello_frame() {
        let mut frame = vec![101, 0, 0, 0, 1, 0, 0];
        for (key, kind, value) in [
            ("version", 8u8, &b"2.0"[..]),
            ("max-frame-size", 3, &[0xfc, 0x06][..]),
            ("capabilities", 8, b""),
        ] {
            frame.push(key.len() as u8);
            frame.extend_from_slice(key.as_bytes());
            frame.push(kind);
            if kind == 8 {
                frame.push(value.len() as u8);
            }
            frame.extend_from_slice(value);
        }
        let mut data = (frame.len() as u32).to_be_bytes().to_vec();
        data.extend(frame);
        assert_eq!(spop_hello(&data, 16380), Spop::Hello);
        assert_eq!(spop_hello(&data[..20], 16380), Spop::Short);
        assert_eq!(spop_hello(&data, 300), Spop::Error(9, None));
    }

    #[test]
    fn versions() {
        assert_eq!(version_number(b" 2.0 "), Some(2000));
        assert_eq!(version_number(b"2"), None);
        assert_eq!(version_number(b"0.5"), None);
    }
}
