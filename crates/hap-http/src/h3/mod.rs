//! HTTP/3 (RFC 9114) without the transport: frames, QPACK field sections to
//! and from messages, and what a connection does with each of its streams.
//! C: h3.c, h3_stats.c, qpack-*.c
//!
//! The caller owns the streams. For each it keeps a [`Stream`] made by
//! [`Connection::open`], hands what it has received to
//! [`Connection::receive`] and does what the [`Outcome`] says.

mod connection;
pub mod qpack;
mod receive;
mod send;
mod stats;
#[cfg(test)]
mod tests;
mod watch;

pub use connection::{
    Connection, LocalAction, LocalClose, Outcome, Received, Settings, Stream, StreamKind,
    local_close,
};
pub use send::{Unsendable, data_header, request_head, request_pseudo, response_head, trailers};
pub use stats::{COLUMNS, Counters};
pub use watch::{Function, Point, Step, Watch};

/// Frame types (RFC 9114 7.2). Those from 0x21 on which are not listed, and
/// any other, are ignored.
pub mod frame_type {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;
}

/// Types of unidirectional streams.
pub mod stream_type {
    pub const CONTROL: u64 = 0;
    pub const PUSH: u64 = 1;
    pub const QPACK_ENCODER: u64 = 2;
    pub const QPACK_DECODER: u64 = 3;
}

/// Identifiers of settings.
pub mod setting {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 1;
    pub const MAX_FIELD_SECTION_SIZE: u64 = 6;
    pub const QPACK_BLOCKED_STREAMS: u64 = 7;
}

/// An application error code of HTTP/3 or QPACK.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Code(pub u64);

macro_rules! codes {
    ($($name:ident = $value:literal,)*) => {
        impl Code {
            $(pub const $name: Code = Code($value);)*
        }

        impl std::fmt::Debug for Code {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match *self {
                    $(Code::$name => f.write_str(stringify!($name)),)*
                    Code(other) => write!(f, "Code({other:#x})"),
                }
            }
        }
    };
}

codes! {
    H3_NO_ERROR = 0x100,
    H3_GENERAL_PROTOCOL_ERROR = 0x101,
    H3_INTERNAL_ERROR = 0x102,
    H3_STREAM_CREATION_ERROR = 0x103,
    H3_CLOSED_CRITICAL_STREAM = 0x104,
    H3_FRAME_UNEXPECTED = 0x105,
    H3_FRAME_ERROR = 0x106,
    H3_EXCESSIVE_LOAD = 0x107,
    H3_ID_ERROR = 0x108,
    H3_SETTINGS_ERROR = 0x109,
    H3_MISSING_SETTINGS = 0x10a,
    H3_REQUEST_REJECTED = 0x10b,
    H3_REQUEST_CANCELLED = 0x10c,
    H3_REQUEST_INCOMPLETE = 0x10d,
    H3_MESSAGE_ERROR = 0x10e,
    H3_CONNECT_ERROR = 0x10f,
    H3_VERSION_FALLBACK = 0x110,
    QPACK_DECOMPRESSION_FAILED = 0x200,
    QPACK_ENCODER_STREAM_ERROR = 0x201,
    QPACK_DECODER_STREAM_ERROR = 0x202,
}
