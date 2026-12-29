//! HTTP/2 (RFC 9113) without the connection: frame headers and their rules,
//! settings and error codes, and header lists to messages and back.
//! C: h2.c, h2.h, and the parts of mux_h2.c that need no connection state

mod receive;
mod send;

pub use receive::{MsgFlags, Received, Refused, request, response};
pub use send::{
    RequestHead, ResponseState, ResponseStatus, Room, ServerName, Unsendable, fragment_headers,
    head_ends_message, request_frames, request_frames_in, request_head, response_frames,
    response_status, trailer_frames,
};

/// What a client sends before its first frame.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FRAME_HEADER_SIZE: usize = 9;
pub const MAX_STREAM_ID: u32 = (1 << 31) - 1;
pub const MAX_FRAME_LEN: u32 = (1 << 24) - 1;

/// Frame types. Others are ignored.
pub mod frame_type {
    pub const DATA: u8 = 0;
    pub const HEADERS: u8 = 1;
    pub const PRIORITY: u8 = 2;
    pub const RST_STREAM: u8 = 3;
    pub const SETTINGS: u8 = 4;
    pub const PUSH_PROMISE: u8 = 5;
    pub const PING: u8 = 6;
    pub const GOAWAY: u8 = 7;
    pub const WINDOW_UPDATE: u8 = 8;
    pub const CONTINUATION: u8 = 9;

    /// Whether the frame type may carry padding.
    pub fn is_padded(ft: u8) -> bool {
        matches!(ft, DATA | HEADERS | PUSH_PROMISE)
    }

    /// The name C prints; it has none for CONTINUATION.
    pub fn name(ft: u8) -> &'static str {
        match ft {
            DATA => "DATA",
            HEADERS => "HEADERS",
            PRIORITY => "PRIORITY",
            RST_STREAM => "RST_STREAM",
            SETTINGS => "SETTINGS",
            PUSH_PROMISE => "PUSH_PROMISE",
            PING => "PING",
            GOAWAY => "GOAWAY",
            WINDOW_UPDATE => "WINDOW_UPDATE",
            _ => "_UNKNOWN_",
        }
    }
}

/// Frame flags.
pub mod flag {
    /// DATA and HEADERS.
    pub const END_STREAM: u8 = 0x01;
    /// SETTINGS and PING.
    pub const ACK: u8 = 0x01;
    /// HEADERS, PUSH_PROMISE and CONTINUATION.
    pub const END_HEADERS: u8 = 0x04;
    pub const PADDED: u8 = 0x08;
    /// HEADERS.
    pub const PRIORITY: u8 = 0x20;
}

/// Error codes, RFC 9113 section 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    NoError,
    ProtocolError,
    InternalError,
    FlowControlError,
    SettingsTimeout,
    StreamClosed,
    FrameSizeError,
    RefusedStream,
    Cancel,
    CompressionError,
    ConnectError,
    EnhanceYourCalm,
    InadequateSecurity,
    Http11Required,
}

impl ErrorCode {
    const ALL: [(ErrorCode, &str); 14] = [
        (ErrorCode::NoError, "NO_ERROR"),
        (ErrorCode::ProtocolError, "PROTOCOL_ERROR"),
        (ErrorCode::InternalError, "INTERNAL_ERROR"),
        (ErrorCode::FlowControlError, "FLOW_CONTROL_ERROR"),
        (ErrorCode::SettingsTimeout, "SETTINGS_TIMEOUT"),
        (ErrorCode::StreamClosed, "STREAM_CLOSED"),
        (ErrorCode::FrameSizeError, "FRAME_SIZE_ERROR"),
        (ErrorCode::RefusedStream, "REFUSED_STREAM"),
        (ErrorCode::Cancel, "CANCEL"),
        (ErrorCode::CompressionError, "COMPRESSION_ERROR"),
        (ErrorCode::ConnectError, "CONNECT_ERROR"),
        (ErrorCode::EnhanceYourCalm, "ENHANCE_YOUR_CALM"),
        (ErrorCode::InadequateSecurity, "INADEQUATE_SECURITY"),
        (ErrorCode::Http11Required, "HTTP_1_1_REQUIRED"),
    ];

    /// The number on the wire.
    pub fn code(self) -> u32 {
        self as u32
    }

    pub fn from_code(code: u32) -> Option<ErrorCode> {
        Self::ALL.get(code as usize).map(|e| e.0)
    }

    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}

/// The nine bytes before each frame's payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Payload length, 24 bits.
    pub len: u32,
    pub ft: u8,
    pub flags: u8,
    /// Stream id; the reserved bit is ignored.
    pub sid: u32,
}

impl FrameHeader {
    /// The header at the start of `buf`, if it is all there.
    /// C: h2_peek_frame_hdr
    pub fn parse(buf: &[u8]) -> Option<FrameHeader> {
        let &[a, b, c, ft, flags, s0, s1, s2, s3] = buf.first_chunk()?;
        Some(FrameHeader {
            len: u32::from_be_bytes([0, a, b, c]),
            ft,
            flags,
            sid: u32::from_be_bytes([s0, s1, s2, s3]) & MAX_STREAM_ID,
        })
    }

    pub fn to_bytes(self) -> [u8; FRAME_HEADER_SIZE] {
        let [_, a, b, c] = self.len.to_be_bytes();
        let [s0, s1, s2, s3] = self.sid.to_be_bytes();
        [a, b, c, self.ft, self.flags, s0, s1, s2, s3]
    }
}

/// What C tells apart in the frames it receives from one side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request = 1,
    Response = 2,
}

/// Checks type, direction, stream id and length of a frame. `max_frame_size`
/// is what is in force. C: h2_frame_definition, h2_frame_check
pub fn check_frame(
    header: FrameHeader,
    direction: Direction,
    max_frame_size: u32,
) -> Result<(), ErrorCode> {
    use frame_type::*;
    const ANY: u32 = MAX_STREAM_ID;
    let max = MAX_FRAME_LEN;
    // allowed directions, stream ids, lengths
    let (dirs, ids, lens) = match header.ft {
        DATA | CONTINUATION => (3, 1..=ANY, 0..=max),
        HEADERS => (3, 1..=ANY, 1..=max),
        PRIORITY => (3, 1..=ANY, 5..=5),
        RST_STREAM => (3, 1..=ANY, 4..=4),
        SETTINGS => (3, 0..=0, 0..=max),
        PUSH_PROMISE => (0, 1..=ANY, 4..=max),
        PING => (3, 0..=0, 8..=8),
        GOAWAY => (3, 0..=0, 8..=max),
        WINDOW_UPDATE => (3, 0..=ANY, 4..=4),
        _ => return Ok(()),
    };
    if dirs & direction as u8 == 0 || !ids.contains(&header.sid) {
        return Err(ErrorCode::ProtocolError);
    }
    if !lens.contains(&header.len)
        || header.len > max_frame_size
        || (header.ft == SETTINGS && !header.len.is_multiple_of(6))
    {
        return Err(ErrorCode::FrameSizeError);
    }
    Ok(())
}

/// The padding of a frame with the PADDED flag: `payload_start` is the first
/// byte of the payload, if the length allows one. Returns the padding length;
/// the data is what lies between that byte and the padding.
pub fn padding_length(header: FrameHeader, payload_start: u8) -> Result<u32, ErrorCode> {
    let rest = header.len.checked_sub(1).ok_or(ErrorCode::FrameSizeError)?;
    if u32::from(payload_start) > rest {
        return Err(ErrorCode::ProtocolError);
    }
    Ok(u32::from(payload_start))
}

/// Setting identifiers.
pub mod setting {
    pub const HEADER_TABLE_SIZE: u16 = 1;
    pub const ENABLE_PUSH: u16 = 2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 3;
    pub const INITIAL_WINDOW_SIZE: u16 = 4;
    pub const MAX_FRAME_SIZE: u16 = 5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 6;
    pub const ENABLE_CONNECT_PROTOCOL: u16 = 8;
}

/// The settings of a payload, whose length [`check_frame`] checked.
pub fn settings(payload: &[u8]) -> impl Iterator<Item = (u16, u32)> + '_ {
    payload.chunks_exact(6).map(|c| {
        (
            u16::from_be_bytes([c[0], c[1]]),
            u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
        )
    })
}

/// The error a setting's value deserves, if any. C: h2c_handle_settings
pub fn check_setting(id: u16, value: u32) -> Result<(), ErrorCode> {
    match id {
        setting::INITIAL_WINDOW_SIZE if value > MAX_STREAM_ID => Err(ErrorCode::FlowControlError),
        setting::MAX_FRAME_SIZE if !(16384..=MAX_FRAME_LEN).contains(&value) => {
            Err(ErrorCode::ProtocolError)
        }
        setting::ENABLE_PUSH if value > 1 => Err(ErrorCode::ProtocolError),
        _ => Ok(()),
    }
}

/// A SETTINGS frame with these values.
pub fn settings_frame(values: &[(u16, u32)]) -> Vec<u8> {
    let header = FrameHeader {
        len: 6 * values.len() as u32,
        ft: frame_type::SETTINGS,
        flags: 0,
        sid: 0,
    };
    let mut out = header.to_bytes().to_vec();
    for (id, value) in values {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(len: u32, ft: u8, sid: u32) -> FrameHeader {
        FrameHeader {
            len,
            ft,
            flags: 0,
            sid,
        }
    }

    #[test]
    fn frame_headers() {
        let h = FrameHeader {
            len: 0x01_0203,
            ft: 1,
            flags: 5,
            sid: 7,
        };
        assert_eq!(FrameHeader::parse(&h.to_bytes()), Some(h));
        assert_eq!(
            FrameHeader::parse(b"\0\0\0\0\0\x80\0\0\x01").map(|h| h.sid),
            Some(1)
        );
        assert_eq!(FrameHeader::parse(&[0; 8]), None);
    }

    #[test]
    fn frame_rules() {
        let check = |len, ft, sid| check_frame(header(len, ft, sid), Direction::Request, 16384);
        assert_eq!(check(0, frame_type::DATA, 1), Ok(()));
        assert_eq!(check(0, frame_type::DATA, 0), Err(ErrorCode::ProtocolError));
        assert_eq!(
            check(0, frame_type::HEADERS, 1),
            Err(ErrorCode::FrameSizeError)
        );
        assert_eq!(
            check(4, frame_type::PUSH_PROMISE, 1),
            Err(ErrorCode::ProtocolError)
        );
        assert_eq!(
            check(7, frame_type::SETTINGS, 0),
            Err(ErrorCode::FrameSizeError)
        );
        assert_eq!(
            check(16385, frame_type::DATA, 1),
            Err(ErrorCode::FrameSizeError)
        );
        assert_eq!(check(1 << 23, 99, 0), Ok(()));
        assert_eq!(ErrorCode::from_code(9), Some(ErrorCode::CompressionError));
        assert_eq!(ErrorCode::Http11Required.name(), "HTTP_1_1_REQUIRED");
    }

    #[test]
    fn settings_and_padding() {
        let frame = settings_frame(&[(setting::MAX_FRAME_SIZE, 16384)]);
        assert_eq!(frame, b"\0\0\x06\x04\0\0\0\0\0\0\x05\0\0\x40\0");
        assert_eq!(settings(&frame[9..]).collect::<Vec<_>>(), [(5, 16384)]);
        assert_eq!(
            check_setting(setting::INITIAL_WINDOW_SIZE, 1 << 31),
            Err(ErrorCode::FlowControlError)
        );
        assert_eq!(
            check_setting(setting::MAX_FRAME_SIZE, 16383),
            Err(ErrorCode::ProtocolError)
        );
        assert_eq!(padding_length(header(3, 0, 1), 2), Ok(2));
        assert_eq!(
            padding_length(header(3, 0, 1), 3),
            Err(ErrorCode::ProtocolError)
        );
        assert_eq!(
            padding_length(header(0, 0, 1), 0),
            Err(ErrorCode::FrameSizeError)
        );
    }
}
