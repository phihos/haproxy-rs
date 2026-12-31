//! FastCGI records as both sides put them on the wire.
//! C: fcgi.c, fcgi.h

mod params;
#[cfg(test)]
mod tests;

pub use params::{Captures, Request, Unsendable, request_params};

/// The protocol's version byte.
pub const VERSION: u8 = 1;
/// Size of a record header, and of an empty record.
pub const HEADER: usize = 8;
/// The most one record carries.
pub const MAX_CONTENT: usize = 0xffff;
/// The flag of BEGIN_REQUEST which keeps the connection.
pub const KEEP_CONN: u8 = 1;

/// Record types.
pub mod kind {
    pub const BEGIN_REQUEST: u8 = 1;
    pub const ABORT_REQUEST: u8 = 2;
    pub const END_REQUEST: u8 = 3;
    pub const PARAMS: u8 = 4;
    pub const STDIN: u8 = 5;
    pub const STDOUT: u8 = 6;
    pub const STDERR: u8 = 7;
    pub const GET_VALUES: u8 = 9;
    pub const GET_VALUES_RESULT: u8 = 10;
    pub const UNKNOWN_TYPE: u8 = 11;
}

/// The protocol status of END_REQUEST.
pub mod status {
    pub const REQUEST_COMPLETE: u8 = 0;
    pub const CANT_MPX_CONN: u8 = 1;
    pub const OVERLOADED: u8 = 2;
    pub const UNKNOWN_ROLE: u8 = 3;
}

/// The header of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub kind: u8,
    pub id: u16,
    pub len: u16,
    pub padding: u8,
}

impl Header {
    /// C: fcgi_decode_record_hdr
    pub fn decode(input: &[u8]) -> Option<Header> {
        let &[version, kind, i1, i0, l1, l0, padding, _] = input.first_chunk::<HEADER>()?;
        Some(Header {
            version,
            kind,
            id: u16::from_be_bytes([i1, i0]),
            len: u16::from_be_bytes([l1, l0]),
            padding,
        })
    }
}

/// Appends a record header without padding.
pub fn put_header(out: &mut Vec<u8>, kind: u8, id: u16, len: u16) {
    let [i1, i0] = id.to_be_bytes();
    let [l1, l0] = len.to_be_bytes();
    out.extend_from_slice(&[VERSION, kind, i1, i0, l1, l0, 0, 0]);
}

/// Appends a record of `content`, which must not exceed [`MAX_CONTENT`].
pub fn put_record(out: &mut Vec<u8>, kind: u8, id: u16, content: &[u8]) {
    let len = u16::try_from(content.len()).unwrap_or(u16::MAX);
    put_header(out, kind, id, len);
    out.extend_from_slice(&content[..usize::from(len)]);
}

/// Appends BEGIN_REQUEST for the responder role.
pub fn put_begin_request(out: &mut Vec<u8>, id: u16, keep_conn: bool) {
    let flags = if keep_conn { KEEP_CONN } else { 0 };
    put_record(out, kind::BEGIN_REQUEST, id, &[0, 1, flags, 0, 0, 0, 0, 0]);
}

fn put_length(out: &mut Vec<u8>, len: usize) {
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let long = (len as u32) | 0x8000_0000;
            out.extend_from_slice(&long.to_be_bytes());
        }
    }
}

/// The room a name-value pair takes.
pub fn param_size(name: usize, value: usize) -> usize {
    let width = |len: usize| if len >> 7 == 0 { 1 } else { 4 };
    width(name) + name + width(value) + value
}

/// Appends a name-value pair. The name goes in upper case, with an underscore
/// for what is neither a letter nor a digit.
/// C: fcgi_encode_param
pub fn put_param(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    put_pair(out, b"", name, value);
}

/// What each byte of a name is sent as.
const IN_NAME: [u8; 256] = {
    let mut table = [b'_'; 256];
    let mut c = 0u8;
    loop {
        if c.is_ascii_alphanumeric() {
            table[c as usize] = c.to_ascii_uppercase();
        }
        if c == u8::MAX {
            break table;
        }
        c += 1;
    }
};

/// [`put_param`] of the name which `prefix` and `name` make.
fn put_pair(out: &mut Vec<u8>, prefix: &[u8], name: &[u8], value: &[u8]) {
    put_length(out, prefix.len() + name.len());
    put_length(out, value.len());
    for part in [prefix, name] {
        let at = out.len();
        out.extend_from_slice(part);
        for c in &mut out[at..] {
            *c = IN_NAME[usize::from(*c)];
        }
    }
    out.extend_from_slice(value);
}

/// Takes the name-value pair at the front of `input` and says how long it
/// is; `None` if it is not all there.
/// C: fcgi_decode_param
pub fn decode_param(input: &[u8]) -> Option<(usize, &[u8], &[u8])> {
    let length = |at: &mut usize| -> Option<usize> {
        let first = *input.get(*at)?;
        if first < 0x80 {
            *at += 1;
            return Some(usize::from(first));
        }
        let long = input.get(*at..*at + 4)?;
        *at += 4;
        let value = u32::from_be_bytes([long[0] & 0x7f, long[1], long[2], long[3]]);
        Some(value as usize)
    };
    let mut at = 0;
    let (name, value) = (length(&mut at)?, length(&mut at)?);
    let end = at.checked_add(name)?.checked_add(value)?;
    let text = input.get(at..end)?;
    let (name, value) = text.split_at(name);
    Some((end, name, value))
}

/// The protocol status of the content of END_REQUEST, if all of it is there.
/// C: fcgi_decode_end_request
pub fn end_request_status(content: &[u8]) -> Option<u8> {
    content.first_chunk::<8>().map(|c| c[4])
}
