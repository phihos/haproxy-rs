//! The frames of the Stream Processing Offload Protocol as bytes: what HAProxy
//! sends an agent and what it makes of the answers. No I/O.
//! C: include/haproxy/spoe.h, intops.h: encode_varint, decode_varint;
//! mux_spop.c: the frame functions; flt_spoe.c: spoe_process_actions

use hap_core::number::encode_varint;
use hap_sample::Data;

/// `SPOP_MIN_FRAME_SIZE`
pub const MIN_FRAME_SIZE: u64 = 256;
/// `SPOP_FRAME_HDR_SIZE`: what a `NOTIFY` leaves for its header.
pub const HEADER_ROOM: usize = 32;

pub const FIN: u32 = 1;

pub const HAPROXY_HELLO: u8 = 1;
pub const HAPROXY_DISCONNECT: u8 = 2;
pub const HAPROXY_NOTIFY: u8 = 3;
pub const AGENT_HELLO: u8 = 101;
pub const AGENT_DISCONNECT: u8 = 102;
pub const AGENT_ACK: u8 = 103;

/// `spop_errors`
pub mod error {
    pub const NONE: u32 = 0;
    pub const IO: u32 = 1;
    pub const TOO_BIG: u32 = 3;
    pub const INVALID: u32 = 4;
    pub const NO_VSN: u32 = 5;
    pub const BAD_VSN: u32 = 8;
    pub const BAD_FRAME_SIZE: u32 = 9;
    pub const FRAG_NOT_SUPPORTED: u32 = 10;
    pub const FRAMEID_NOTFOUND: u32 = 12;
}

/// `spop_err_reasons`
pub fn reason(code: u32) -> &'static str {
    match code {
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

const NULL: u8 = 0;
const BOOL: u8 = 1;
const INT32: u8 = 2;
const UINT32: u8 = 3;
const INT64: u8 = 4;
const UINT64: u8 = 5;
const IPV4: u8 = 6;
const IPV6: u8 = 7;
const STR: u8 = 8;
const BIN: u8 = 9;
const TYPE_MASK: u8 = 0x0f;
const TRUE: u8 = 0x10;

/// What is left of a payload to be read.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    /// `decode_varint()`, which refuses what does not fit 64 bits.
    pub fn varint(&mut self) -> Option<u64> {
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

    /// A string with its length ahead of it (`spoe_decode_buffer`).
    pub fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.varint()?;
        self.take(usize::try_from(length).ok()?)
    }

    /// Passes over a typed value (`spoe_skip_data`). Of a type nothing is
    /// known about, only the type is passed over.
    pub fn skip(&mut self) -> Option<()> {
        match self.byte()? & TYPE_MASK {
            INT32..=UINT64 => self.varint().map(drop),
            IPV4 => self.take(4).map(drop),
            IPV6 => self.take(16).map(drop),
            STR | BIN => self.string().map(drop),
            _ => Some(()),
        }
    }

    /// A typed value (`spoe_decode_data`): `Some(None)` for `NULL` and for a
    /// type which is not known.
    pub fn value(&mut self) -> Option<Option<Data>> {
        let kind = self.byte()?;
        Some(match kind & TYPE_MASK {
            BOOL => Some(Data::Bool((kind & 0xf0 == TRUE).into())),
            INT32..=UINT64 => Some(Data::Sint(self.varint()? as i64)),
            IPV4 => Some(Data::Ipv4(<[u8; 4]>::try_from(self.take(4)?).ok()?.into())),
            IPV6 => Some(Data::Ipv6(
                <[u8; 16]>::try_from(self.take(16)?).ok()?.into(),
            )),
            STR | BIN => {
                let text = self.string()?.to_vec();
                // A string with flags in its type is taken for bytes.
                Some(if kind == STR {
                    Data::Str(text)
                } else {
                    Data::Bin(text)
                })
            }
            _ => None,
        })
    }

    /// The value of a key which must be an integer.
    fn integer(&mut self) -> Option<u64> {
        if !(INT32..=UINT64).contains(&(self.byte()? & TYPE_MASK)) {
            return None;
        }
        self.varint()
    }

    /// The value of a key which must be a string.
    fn text(&mut self) -> Option<&'a [u8]> {
        if self.byte()? & TYPE_MASK != STR {
            return None;
        }
        self.string()
    }
}

/// Appends a string with its length ahead of it (`spoe_encode_buffer`).
/// `None` if it would take `out` past `limit`.
pub fn put_string(out: &mut Vec<u8>, text: &[u8], limit: usize) -> Option<()> {
    if out.len() >= limit {
        return None;
    }
    encode_varint(out, text.len() as u64);
    out.extend_from_slice(text);
    (out.len() <= limit).then_some(())
}

/// Appends a typed value (`spoe_encode_data`), `NULL` for none.
pub fn put_value(out: &mut Vec<u8>, value: Option<&Data>, limit: usize) -> Option<()> {
    if out.len() >= limit {
        return None;
    }
    match value {
        Some(Data::Bool(value)) => out.push(BOOL | if *value != 0 { TRUE } else { 0 }),
        Some(Data::Sint(value)) => {
            out.push(INT64);
            encode_varint(out, *value as u64);
        }
        Some(Data::Ipv4(address)) => {
            out.push(IPV4);
            out.extend_from_slice(&address.octets());
        }
        Some(Data::Ipv6(address)) => {
            out.push(IPV6);
            out.extend_from_slice(&address.octets());
        }
        Some(Data::Str(text)) => {
            out.push(STR);
            put_string(out, text, limit)?;
        }
        Some(Data::Bin(text)) => {
            out.push(BIN);
            put_string(out, text, limit)?;
        }
        Some(Data::Meth(method)) => {
            out.push(STR);
            put_string(out, method.name(), limit)?;
        }
        None => out.push(NULL),
    }
    (out.len() <= limit).then_some(())
}

/// A frame of `kind` with its length, which [`close`] fills in.
fn open(kind: u8, stream: u64, frame: u64) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, kind];
    out.extend_from_slice(&FIN.to_be_bytes());
    encode_varint(&mut out, stream);
    encode_varint(&mut out, frame);
    out
}

fn close(mut out: Vec<u8>) -> Vec<u8> {
    let length = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&length.to_be_bytes());
    out
}

fn put_key(out: &mut Vec<u8>, key: &str) {
    encode_varint(out, key.len() as u64);
    out.extend_from_slice(key.as_bytes());
}

fn put_text(out: &mut Vec<u8>, key: &str, value: &[u8]) {
    put_key(out, key);
    out.push(STR);
    encode_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn put_number(out: &mut Vec<u8>, key: &str, value: u64) {
    put_key(out, key);
    out.push(UINT32);
    encode_varint(out, value);
}

/// `HAPROXY-HELLO` of a connection which carries messages.
pub fn hello(max_frame: u64, pipelining: bool, engine: &[u8]) -> Vec<u8> {
    let mut out = open(HAPROXY_HELLO, 0, 0);
    put_text(&mut out, "supported-versions", b"2.0");
    put_number(&mut out, "max-frame-size", max_frame);
    let capabilities: &[u8] = if pipelining { b"pipelining" } else { b"" };
    put_text(&mut out, "capabilities", capabilities);
    put_text(&mut out, "engine-id", engine);
    close(out)
}

/// `HAPROXY-DISCONNECT`
pub fn disconnect(code: u32) -> Vec<u8> {
    let mut out = open(HAPROXY_DISCONNECT, 0, 0);
    put_number(&mut out, "status-code", code.into());
    put_text(&mut out, "message", reason(code).as_bytes());
    close(out)
}

/// `NOTIFY` with `messages`, unless the frame is longer than the agent takes.
pub fn notify(stream: u64, frame: u64, messages: &[u8], max_frame: u64) -> Option<Vec<u8>> {
    let mut out = open(HAPROXY_NOTIFY, stream, frame);
    out.extend_from_slice(messages);
    ((out.len() - 4) as u64 <= max_frame).then(|| close(out))
}

/// The header of a frame which has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// How long the payload is, after the header. Negative if the frame is
    /// shorter than its header.
    pub length: i64,
    pub kind: u8,
    pub flags: u32,
    pub stream: u64,
    pub frame: u64,
}

/// The header `data` begins with and the bytes it takes, `None` while it is
/// not all there (`spop_peek_frame_hdr`).
pub fn header(data: &[u8]) -> Option<(Header, usize)> {
    if data.len() < 11 {
        return None;
    }
    let word = |at: usize| u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
    let mut reader = Reader(&data[9..]);
    let stream = reader.varint()?;
    let frame = reader.varint()?;
    let used = data.len() - reader.0.len();
    // C holds the length in 32 bits.
    let length = i64::from(word(0).wrapping_sub(used as u32 - 4) as i32);
    let header = Header {
        length,
        kind: data[4],
        flags: word(5),
        stream,
        frame,
    };
    Some((header, used))
}

/// What an `AGENT-HELLO` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentHello {
    pub max_frame: u64,
    pub pipelining: bool,
}

/// `spoe_str_to_vsn()`, with a major number which wraps as an `int` does.
fn version(text: &[u8]) -> Option<i32> {
    let is_space = |c: &u8| c.is_ascii_whitespace() || *c == 0x0b;
    let mut rest = text;
    while rest.first().is_some_and(is_space) {
        rest = &rest[1..];
    }
    let dot = rest.iter().position(|c| !c.is_ascii_digit())?;
    let number = |digits: &[u8]| {
        digits.iter().fold(0i32, |n, &c| {
            n.wrapping_mul(10).wrapping_add(i32::from(c - b'0'))
        })
    };
    let major = number(&rest[..dot]);
    if rest[dot] != b'.' || major == 0 {
        return None;
    }
    rest = &rest[dot + 1..];
    let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    let minor = number(&rest[..digits]);
    if digits == 0 || minor > 999 || !rest[digits..].iter().all(is_space) {
        return None;
    }
    Some(major.wrapping_mul(1000).wrapping_add(minor))
}

/// Whether the list of capabilities names `pipelining`.
fn names_pipelining(mut text: &[u8]) -> bool {
    let is_space = |c: u8| c.is_ascii_whitespace() || c == 0x0b;
    let mut found = false;
    while !text.is_empty() {
        while text.first().is_some_and(|&c| is_space(c)) {
            text = &text[1..];
        }
        if let Some(rest) = text.strip_prefix(b"pipelining") {
            text = rest;
            found |= text.first().is_none_or(|&c| is_space(c) || c == b',');
        }
        let Some(comma) = text.iter().position(|&c| c == b',') else {
            break;
        };
        text = &text[comma + 1..];
    }
    found
}

/// The payload of an `AGENT-HELLO` on a connection which takes frames of
/// `max_frame` so far (`spop_conn_handle_hello`). The error is the code the
/// connection ends with.
pub fn agent_hello(payload: &[u8], max_frame: u64) -> Result<AgentHello, u32> {
    let mut reader = Reader(payload);
    let mut vsn = 0;
    let mut hello = AgentHello {
        max_frame,
        pipelining: false,
    };
    while !reader.0.is_empty() {
        let key = reader.string().filter(|k| !k.is_empty());
        match key.ok_or(error::INVALID)? {
            b"version" => {
                let text = reader.text().ok_or(error::INVALID)?;
                vsn = version(text).ok_or(error::INVALID)?;
                if vsn != 2000 {
                    return Err(error::BAD_VSN);
                }
            }
            b"max-frame-size" => {
                let size = reader.integer().ok_or(error::INVALID)?;
                if size < MIN_FRAME_SIZE || size > max_frame {
                    return Err(error::BAD_FRAME_SIZE);
                }
                hello.max_frame = size;
            }
            b"capabilities" => {
                let text = reader.text().ok_or(error::INVALID)?;
                hello.pipelining |= names_pipelining(text);
            }
            _ => reader.skip().ok_or(error::INVALID)?,
        }
    }
    if vsn == 0 {
        return Err(error::NO_VSN);
    }
    Ok(hello)
}

/// The status code an `AGENT-DISCONNECT` gives, `None` if it cannot be read
/// (`spop_conn_handle_disconnect`).
pub fn agent_disconnect(payload: &[u8]) -> Option<u32> {
    let mut reader = Reader(payload);
    let mut status = 0;
    while !reader.0.is_empty() {
        let key = reader.string().filter(|k| !k.is_empty())?;
        if key == b"status-code" {
            status = reader.integer()? as u32;
        } else {
            reader.skip()?;
        }
    }
    Some(status)
}

/// Something an `ACK` asks for.
#[derive(Debug, Clone, PartialEq)]
pub struct Action<'a> {
    /// The scope as variable names spell it.
    pub scope: &'static str,
    pub name: &'a [u8],
    /// What the variable is to hold, `None` to unset it.
    pub value: Option<Data>,
}

/// The actions of an `ACK`, up to the first which cannot be read
/// (`spoe_process_actions`).
pub fn actions(payload: &[u8]) -> impl Iterator<Item = Action<'_>> {
    let mut reader = Reader(payload);
    std::iter::from_fn(move || {
        // `NOOP` is what an empty `ACK` comes as, and like any type which is
        // not known it ends the list.
        let set = match reader.byte()? {
            1 => true,
            2 => false,
            _ => return None,
        };
        let action = (|| {
            if reader.0.len() <= 2 || reader.byte()? != if set { 3 } else { 2 } {
                return None;
            }
            let scope = match reader.byte()? {
                0 => "proc",
                1 => "sess",
                2 => "txn",
                3 => "req",
                4 => "res",
                _ => return None,
            };
            let name = reader.string()?;
            let value = if set { reader.value()? } else { None };
            Some(Action { scope, name, value })
        })();
        if action.is_none() {
            reader.0 = &[];
        }
        action
    })
}

#[cfg(test)]
mod tests;
