//! Frames (RFC 9000 19, `quic_frame.c`).
//!
//! [`Frames`] reads the payload of a packet, [`Frame::write`] builds one.
//! Data is borrowed from the packet, or from the sender's buffers.

mod build;
mod parse;
#[cfg(test)]
mod tests;

pub(crate) use parse::qmux_frame;
pub use parse::{AckFault, FrameError, Frames, qx_transport_parameters};

use std::ops::RangeInclusive;

use crate::Cid;
use crate::error::{APPLICATION_ERROR, ConnectionError};
use crate::packet::PacketType;
use crate::transport_params::TransportParameters;
use crate::varint;

/// The shortest part a cut of a CRYPTO or STREAM frame leaves on either side
/// ([`Frame::part`]). Data which is short as it is, is not cut data.
pub const MIN_PART: usize = 8;

pub const PADDING: u64 = 0x00;
pub const PING: u64 = 0x01;
pub const ACK: u64 = 0x02;
pub const ACK_ECN: u64 = 0x03;
pub const RESET_STREAM: u64 = 0x04;
pub const STOP_SENDING: u64 = 0x05;
pub const CRYPTO: u64 = 0x06;
pub const NEW_TOKEN: u64 = 0x07;
/// STREAM frames are `0x08..=0x0f`; see the three bits.
pub const STREAM: u64 = 0x08;
pub const STREAM_FIN: u64 = 0x01;
pub const STREAM_LEN: u64 = 0x02;
pub const STREAM_OFF: u64 = 0x04;
pub const MAX_DATA: u64 = 0x10;
pub const MAX_STREAM_DATA: u64 = 0x11;
pub const MAX_STREAMS_BIDI: u64 = 0x12;
pub const MAX_STREAMS_UNI: u64 = 0x13;
pub const DATA_BLOCKED: u64 = 0x14;
pub const STREAM_DATA_BLOCKED: u64 = 0x15;
pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
pub const NEW_CONNECTION_ID: u64 = 0x18;
pub const RETIRE_CONNECTION_ID: u64 = 0x19;
pub const PATH_CHALLENGE: u64 = 0x1a;
pub const PATH_RESPONSE: u64 = 0x1b;
pub const CONNECTION_CLOSE: u64 = 0x1c;
pub const CONNECTION_CLOSE_APP: u64 = 0x1d;
pub const HANDSHAKE_DONE: u64 = 0x1e;
/// The transport parameters of QUIC over streams (qmux), not allowed in any
/// QUIC packet.
pub const QX_TRANSPORT_PARAMETERS: u64 = 0x3f51_5330_0d0a_0d0a;

/// The bytes of a CONNECTION_CLOSE reason that C keeps.
pub const REASON_KEPT: usize = 64;

/// Whether `packet` may carry a frame of the known type `frame`.
pub fn allowed(frame: u64, packet: PacketType) -> bool {
    use PacketType::{Handshake, Initial, OneRtt, ZeroRtt};
    match frame {
        PADDING | PING | CONNECTION_CLOSE => {
            matches!(packet, Initial | ZeroRtt | Handshake | OneRtt)
        }
        ACK | ACK_ECN | CRYPTO => matches!(packet, Initial | Handshake | OneRtt),
        NEW_TOKEN | HANDSHAKE_DONE => packet == OneRtt,
        RESET_STREAM..=STOP_SENDING | 0x08..=PATH_RESPONSE | CONNECTION_CLOSE_APP => {
            matches!(packet, ZeroRtt | OneRtt)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ack<'a> {
    pub largest: u64,
    /// The field as sent; see [`Ack::delay_ms`].
    pub delay: u64,
    pub first_range: u64,
    /// The ranges after the first one.
    range_count: u64,
    /// Their integers, checked.
    ranges: &'a [u8],
    /// ECT0, ECT1 and ECN-CE of an ACK_ECN frame.
    pub ecn: Option<[u64; 3]>,
}

impl<'a> Ack<'a> {
    /// The acknowledged packet numbers, the highest range first.
    pub fn ranges(&self) -> impl Iterator<Item = RangeInclusive<u64>> + use<'a> {
        let mut data = self.ranges;
        let first = self.largest - self.first_range..=self.largest;
        let mut smallest = *first.start();
        let rest = (0..self.range_count).map_while(move |_| {
            let gap = varint::get(&mut data)?;
            let length = varint::get(&mut data)?;
            let last = smallest.checked_sub(gap)?.checked_sub(2)?;
            smallest = last.checked_sub(length)?;
            Some(smallest..=last)
        });
        std::iter::once(first).chain(rest)
    }

    /// The delay in milliseconds, with the peer's `ack_delay_exponent`
    /// (`quic_ack_delay_ms()`: 64 bit shift, then cut to 32 bits).
    pub fn delay_ms(&self, exponent: u64) -> u32 {
        (self.delay.wrapping_shl(exponent as u32) / 1000) as u32
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stream<'a> {
    pub id: u64,
    pub offset: u64,
    pub fin: bool,
    /// Whether the frame says its length; without it the data runs to the end
    /// of the packet.
    pub with_length: bool,
    pub data: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NewConnectionId {
    pub sequence: u64,
    pub retire_prior_to: u64,
    pub cid: Cid,
    pub reset_token: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame<'a> {
    /// A run of zero bytes, the type byte included.
    Padding {
        length: usize,
    },
    Ping,
    /// Only read; [`crate::ack::AckRanges`] writes it.
    Ack(Ack<'a>),
    ResetStream {
        id: u64,
        code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        code: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken {
        token: &'a [u8],
    },
    Stream(Stream<'a>),
    MaxData {
        max: u64,
    },
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        bidirectional: bool,
        max: u64,
    },
    DataBlocked {
        limit: u64,
    },
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    StreamsBlocked {
        bidirectional: bool,
        limit: u64,
    },
    NewConnectionId(NewConnectionId),
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    ConnectionClose {
        code: u64,
        frame_type: u64,
        reason: &'a [u8],
    },
    ConnectionCloseApp {
        code: u64,
        reason: &'a [u8],
    },
    HandshakeDone,
    QxTransportParameters(Box<TransportParameters>),
}

impl Frame<'_> {
    /// The type on the wire.
    pub fn frame_type(&self) -> u64 {
        match self {
            Self::Padding { .. } => PADDING,
            Self::Ping => PING,
            Self::Ack(ack) if ack.ecn.is_some() => ACK_ECN,
            Self::Ack(_) => ACK,
            Self::ResetStream { .. } => RESET_STREAM,
            Self::StopSending { .. } => STOP_SENDING,
            Self::Crypto { .. } => CRYPTO,
            Self::NewToken { .. } => NEW_TOKEN,
            Self::Stream(s) => {
                STREAM
                    | if s.fin { STREAM_FIN } else { 0 }
                    | if s.with_length { STREAM_LEN } else { 0 }
                    | if s.offset != 0 { STREAM_OFF } else { 0 }
            }
            Self::MaxData { .. } => MAX_DATA,
            Self::MaxStreamData { .. } => MAX_STREAM_DATA,
            Self::MaxStreams {
                bidirectional: true,
                ..
            } => MAX_STREAMS_BIDI,
            Self::MaxStreams { .. } => MAX_STREAMS_UNI,
            Self::DataBlocked { .. } => DATA_BLOCKED,
            Self::StreamDataBlocked { .. } => STREAM_DATA_BLOCKED,
            Self::StreamsBlocked {
                bidirectional: true,
                ..
            } => STREAMS_BLOCKED_BIDI,
            Self::StreamsBlocked { .. } => STREAMS_BLOCKED_UNI,
            Self::NewConnectionId(_) => NEW_CONNECTION_ID,
            Self::RetireConnectionId { .. } => RETIRE_CONNECTION_ID,
            Self::PathChallenge(_) => PATH_CHALLENGE,
            Self::PathResponse(_) => PATH_RESPONSE,
            Self::ConnectionClose { .. } => CONNECTION_CLOSE,
            Self::ConnectionCloseApp { .. } => CONNECTION_CLOSE_APP,
            Self::HandshakeDone => HANDSHAKE_DONE,
            Self::QxTransportParameters(_) => QX_TRANSPORT_PARAMETERS,
        }
    }

    /// Whether a packet with this frame has to be acknowledged.
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding { .. }
                | Self::Ack(_)
                | Self::ConnectionClose { .. }
                | Self::ConnectionCloseApp { .. }
                | Self::QxTransportParameters(_)
        )
    }

    /// The frame which closes a connection with `error` in a packet of type
    /// `packet` (`qc_build_cc_frm()`): Initial and Handshake packets do not
    /// show errors of the application.
    pub fn close(error: ConnectionError, packet: PacketType) -> Frame<'static> {
        if !error.application {
            Frame::ConnectionClose {
                code: error.code,
                frame_type: 0,
                reason: &[],
            }
        } else if matches!(packet, PacketType::Initial | PacketType::Handshake) {
            Frame::ConnectionClose {
                code: APPLICATION_ERROR,
                frame_type: 0,
                reason: &[],
            }
        } else {
            Frame::ConnectionCloseApp {
                code: error.code,
                reason: &[],
            }
        }
    }
}

impl<'a> Frame<'a> {
    /// For a CRYPTO or STREAM frame and a packet with `room` bytes left: the
    /// length of the frame which fits and how much of its data it takes, `None`
    /// if nothing does, or if the frame is of another kind
    /// (`quic_strm_frm_fillbuf()`).
    pub fn fit(&self, room: usize) -> Option<(usize, usize)> {
        let (header, payload) = match self {
            Self::Crypto { offset, data } => (1 + varint::size(*offset), data.len()),
            Self::Stream(s) => {
                let offset = if s.offset != 0 {
                    varint::size(s.offset)
                } else {
                    0
                };
                (1 + varint::size(s.id) + offset, s.data.len())
            }
            _ => return None,
        };
        let room = room.checked_sub(header)?;
        if payload == 0 {
            return Some((header, 0));
        }
        let most = varint::cap_length(room);
        if most == 0 {
            return None;
        }
        let take = payload.min(most);
        Some((header + varint::size(take as u64) + take, take))
    }

    /// How much data of a CRYPTO or STREAM frame goes into a packet with `room`
    /// bytes left, when `length` bytes are to be sent: all of them, or a part
    /// of them, and then the sender keeps both parts of the cut at
    /// [`MIN_PART`] bytes or more. `None` if the packet takes nothing. The
    /// frame may hold less than `length`, but no less than `room` bytes.
    pub fn part(&self, room: usize, length: usize) -> Option<usize> {
        let (_, take) = self.fit(room)?;
        if take >= length {
            return Some(take);
        }
        let take = take.min(length.saturating_sub(MIN_PART));
        (take >= MIN_PART).then_some(take)
    }

    /// Cuts a CRYPTO or STREAM frame after `at` bytes of data: the frame to send
    /// now, which says its length and has no FIN, and the rest
    /// (`quic_strm_frm_split()`). `None` for other frames or if there is no
    /// data beyond `at`.
    pub fn split(&self, at: usize) -> Option<(Frame<'a>, Frame<'a>)> {
        match self {
            Self::Crypto { offset, data } => {
                let (head, tail) = data.split_at_checked(at)?;
                let next = offset + at as u64;
                (!tail.is_empty()).then_some((
                    Self::Crypto {
                        offset: *offset,
                        data: head,
                    },
                    Self::Crypto {
                        offset: next,
                        data: tail,
                    },
                ))
            }
            Self::Stream(s) => {
                let (head, tail) = s.data.split_at_checked(at)?;
                (!tail.is_empty()).then_some((
                    Self::Stream(Stream {
                        data: head,
                        fin: false,
                        with_length: true,
                        ..*s
                    }),
                    Self::Stream(Stream {
                        data: tail,
                        offset: s.offset + at as u64,
                        ..*s
                    }),
                ))
            }
            _ => None,
        }
    }
}
