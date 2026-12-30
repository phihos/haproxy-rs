//! The bytes of the protocol between peers: its integers and its messages.
//! C: peers.c

use hap_core::number::{decode_varint, encode_varint};

/// Message classes.
pub const CONTROL: u8 = 0;
pub const ERROR: u8 = 1;
pub const STICKTABLE: u8 = 10;
pub const RESERVED: u8 = 255;

/// Control messages.
pub const RESYNC_REQUEST: u8 = 0;
pub const RESYNC_FINISHED: u8 = 1;
pub const RESYNC_PARTIAL: u8 = 2;
pub const RESYNC_CONFIRM: u8 = 3;
pub const HEARTBEAT: u8 = 4;

/// Errors.
pub const PROTOCOL_ERROR: u8 = 0;
pub const SIZE_LIMIT: u8 = 1;

/// Stick-table messages; all have the high bit, which says that a length
/// follows the type.
pub const UPDATE: u8 = 0x80;
pub const INC_UPDATE: u8 = 0x81;
pub const DEFINE: u8 = 0x82;
pub const SWITCH: u8 = 0x83;
pub const ACK: u8 = 0x84;
pub const UPDATE_TIMED: u8 = 0x85;
pub const INC_UPDATE_TIMED: u8 = 0x86;

/// The bytes of a length, at most.
pub const MAX_LENGTH_BYTES: usize = 5;

/// Status codes of the handshake and of a session.
pub const CONNECTING: i32 = 100;
pub const CONNECTED: i32 = 110;
pub const SUCCESS: i32 = 200;
pub const TRY_AGAIN: i32 = 300;
pub const BAD_PROTOCOL: i32 = 501;
pub const BAD_VERSION: i32 = 502;
pub const BAD_HOST: i32 = 503;
pub const BAD_PEER: i32 = 504;

pub const MAJOR: u64 = 2;
pub const MINOR: u64 = 1;

/// A stick-table message of type `kind` with `body`.
pub fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2 + MAX_LENGTH_BYTES);
    frame_into(&mut out, kind, body);
    out
}

/// [`frame`], written over what `out` holds.
pub fn frame_into(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    out.clear();
    out.extend_from_slice(&[STICKTABLE, kind]);
    encode_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// A message without a body.
pub fn control(class: u8, kind: u8) -> [u8; 2] {
    [class, kind]
}

/// Reads through a received message (`intdecode`).
pub struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Cursor<'a> {
        Cursor { data, at: 0 }
    }

    /// The bytes read, which may be more than there are after [`skip`].
    ///
    /// [`skip`]: Cursor::skip
    pub fn position(&self) -> usize {
        self.at
    }

    /// Goes back to `position`.
    pub fn seek(&mut self, position: usize) {
        self.at = position;
    }

    /// The bytes left.
    pub fn left(&self) -> usize {
        self.data.len().saturating_sub(self.at)
    }

    /// Passes `n` bytes, past the end if there are not as many.
    pub fn skip(&mut self, n: usize) {
        self.at = self.at.saturating_add(n);
    }

    /// An integer, `None` if the message ends within it or before it, or if
    /// it takes more than 64 bits.
    pub fn int(&mut self) -> Option<u64> {
        let rest = self.data.get(self.at..)?;
        // More than 64 bits would be an invalid encoding: at most the first
        // byte and nine more.
        let (value, used) = decode_varint(&rest[..rest.len().min(10)])?;
        self.at += used;
        Some(value)
    }

    /// The next `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let found = self.data.get(self.at..end)?;
        self.at = end;
        Some(found)
    }

    /// Four bytes as a number in network order.
    pub fn u32(&mut self) -> Option<u32> {
        let bytes = self.bytes(4)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    }
}

/// What the next message of `input` is.
#[derive(Debug, PartialEq, Eq)]
pub enum Framed {
    /// Its class and type, where its body is and the bytes it takes.
    Message {
        class: u8,
        kind: u8,
        body: (usize, usize),
        total: usize,
    },
    /// More has to come.
    Partial,
    /// Its length is no integer.
    BadLength,
    /// It is longer than a buffer.
    TooLong,
}

/// `peer_recv_msg()`, `largest` being `tune.bufsize`.
pub fn next_message(input: &[u8], largest: usize) -> Framed {
    let [class, kind, rest @ ..] = input else {
        return Framed::Partial;
    };
    let (class, kind) = (*class, *kind);
    if kind & 0x80 == 0 {
        return Framed::Message {
            class,
            kind,
            body: (2, 2),
            total: 2,
        };
    }
    let seen = &rest[..rest.len().min(MAX_LENGTH_BYTES)];
    let Some((length, used)) = decode_varint(seen) else {
        return if seen.len() < MAX_LENGTH_BYTES {
            Framed::Partial
        } else {
            Framed::BadLength
        };
    };
    // C keeps 32 bits of it.
    let length = length as u32 as usize;
    if length > largest {
        return Framed::TooLong;
    }
    let start = 2 + used;
    if input.len() < start + length {
        return Framed::Partial;
    }
    Framed::Message {
        class,
        kind,
        body: (start, start + length),
        total: start + length,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_come_in_pieces() {
        let message = frame(SWITCH, &[1; 300]);
        assert_eq!(&message[..4], [10, 0x83, 0xfc, 3]);
        for n in 0..message.len() {
            assert_eq!(next_message(&message[..n], 16384), Framed::Partial);
        }
        assert_eq!(
            next_message(&message, 16384),
            Framed::Message {
                class: 10,
                kind: 0x83,
                body: (4, 304),
                total: 304
            }
        );
        assert_eq!(next_message(&message, 299), Framed::TooLong);
        assert_eq!(
            next_message(&[10, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff], 16384),
            Framed::BadLength
        );
    }

    #[test]
    fn integers_end_within_the_message() {
        let mut cursor = Cursor::new(&[0xf0, 0x80, 0x01, 5]);
        assert_eq!(cursor.int(), Some(240 + (0x80 << 4) + (1 << 11)));
        assert_eq!(cursor.int(), Some(5));
        assert_eq!(cursor.int(), None);
        let long = [0xff; 16];
        assert_eq!(Cursor::new(&long).int(), None);
    }
}
