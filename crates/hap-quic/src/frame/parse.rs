//! Reading frames, with the checks of `qc_parse_pkt_frms()` and, for ACK
//! frames, of `qc_parse_ack_frm()`.

use super::*;
use crate::error::{FRAME_ENCODING_ERROR, PROTOCOL_VIOLATION};
use crate::packet::PacketType;
use crate::{Cid, Side};

/// Why the payload of a packet cannot be read further. The frames before have
/// taken effect; the packet is not acknowledged.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FrameError {
    /// Close the connection with this transport error.
    #[error("connection error {}", .0.code)]
    Close(ConnectionError),
    /// A frame is cut or its values are wrong: C leaves it at that.
    #[error("malformed frame")]
    Drop,
}

/// The part of an ACK frame which `qc_parse_ack_frm()` cannot read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckFault {
    Gap,
    Range,
    Ecn,
}

/// The frames of one packet.
pub struct Frames<'a> {
    /// The type of the frame read last, if it could be read.
    kind: Option<u64>,
    ack_fault: Option<AckFault>,
    data: &'a [u8],
    packet: PacketType,
    receiver: Side,
    next_packet_number: u64,
    /// Nothing has been read yet.
    start: bool,
}

impl<'a> Frames<'a> {
    /// `payload` is the decrypted payload, `receiver` our side and
    /// `next_packet_number` the next one we would send in the packet number
    /// space: an ACK frame may not name more than that.
    pub fn new(
        payload: &'a [u8],
        packet: PacketType,
        receiver: Side,
        next_packet_number: u64,
    ) -> Self {
        Self {
            kind: None,
            ack_fault: None,
            data: payload,
            packet,
            receiver,
            next_packet_number,
            start: true,
        }
    }

    /// Of a frame which was refused: its type, and what of an ACK frame.
    pub fn refused(&self) -> (Option<u64>, Option<AckFault>) {
        (self.kind, self.ack_fault)
    }

    fn frame(&mut self) -> Result<Frame<'a>, FrameError> {
        let close = |code| FrameError::Close(ConnectionError::transport(code));
        self.kind = None;
        let frame_type = varint::get(&mut self.data).ok_or(close(FRAME_ENCODING_ERROR))?;
        self.kind = Some(frame_type);
        if frame_type > HANDSHAKE_DONE && frame_type != QX_TRANSPORT_PARAMETERS {
            return Err(close(FRAME_ENCODING_ERROR));
        }
        if !allowed(frame_type, self.packet) {
            return Err(close(PROTOCOL_VIOLATION));
        }
        let frame = self.payload(frame_type).ok_or(FrameError::Drop)?;
        // RFC 9000 19.7 and 19.20: only a server sends these.
        if self.receiver == Side::Server
            && matches!(frame, Frame::NewToken { .. } | Frame::HandshakeDone)
        {
            return Err(close(PROTOCOL_VIOLATION));
        }
        Ok(frame)
    }

    fn payload(&mut self, frame_type: u64) -> Option<Frame<'a>> {
        let data = &mut self.data;
        Some(match frame_type {
            PADDING => {
                let zeros = data.iter().take_while(|&&b| b == 0).count();
                *data = data.get(zeros..)?;
                Frame::Padding { length: 1 + zeros }
            }
            PING => Frame::Ping,
            ACK | ACK_ECN => {
                let fault = &mut self.ack_fault;
                Frame::Ack(ack(data, frame_type, self.next_packet_number, fault)?)
            }
            RESET_STREAM => Frame::ResetStream {
                id: varint::get(data)?,
                code: varint::get(data)?,
                final_size: varint::get(data)?,
            },
            STOP_SENDING => Frame::StopSending {
                id: varint::get(data)?,
                code: varint::get(data)?,
            },
            CRYPTO => Frame::Crypto {
                offset: varint::get(data)?,
                data: varint::get_bytes(data)?,
            },
            NEW_TOKEN => Frame::NewToken {
                token: varint::get_bytes(data)?,
            },
            0x08..=0x0f => {
                let id = varint::get(data)?;
                let offset = if frame_type & STREAM_OFF != 0 {
                    varint::get(data)?
                } else {
                    0
                };
                let with_length = frame_type & STREAM_LEN != 0;
                let bytes = if with_length {
                    varint::get_bytes(data)?
                } else {
                    std::mem::take(data)
                };
                Frame::Stream(Stream {
                    id,
                    offset,
                    fin: frame_type & STREAM_FIN != 0,
                    with_length,
                    data: bytes,
                })
            }
            MAX_DATA => Frame::MaxData {
                max: varint::get(data)?,
            },
            MAX_STREAM_DATA => Frame::MaxStreamData {
                id: varint::get(data)?,
                max: varint::get(data)?,
            },
            MAX_STREAMS_BIDI | MAX_STREAMS_UNI => Frame::MaxStreams {
                bidirectional: frame_type == MAX_STREAMS_BIDI,
                max: varint::get(data)?,
            },
            DATA_BLOCKED => Frame::DataBlocked {
                limit: varint::get(data)?,
            },
            STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
                id: varint::get(data)?,
                limit: varint::get(data)?,
            },
            STREAMS_BLOCKED_BIDI | STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
                bidirectional: frame_type == STREAMS_BLOCKED_BIDI,
                limit: varint::get(data)?,
            },
            NEW_CONNECTION_ID => {
                let sequence = varint::get(data)?;
                let retire_prior_to = varint::get(data)?;
                let length = *take::<1>(data)?.first()?;
                let (cid, rest) = data.split_at_checked(usize::from(length))?;
                let cid = Cid::new(cid)?;
                *data = rest;
                Frame::NewConnectionId(NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token: take(data)?,
                })
            }
            RETIRE_CONNECTION_ID => Frame::RetireConnectionId {
                sequence: varint::get(data)?,
            },
            PATH_CHALLENGE => Frame::PathChallenge(take(data)?),
            PATH_RESPONSE => Frame::PathResponse(take(data)?),
            CONNECTION_CLOSE => Frame::ConnectionClose {
                code: varint::get(data)?,
                frame_type: varint::get(data)?,
                reason: varint::get_bytes(data)?,
            },
            CONNECTION_CLOSE_APP => Frame::ConnectionCloseApp {
                code: varint::get(data)?,
                reason: varint::get_bytes(data)?,
            },
            HANDSHAKE_DONE => Frame::HandshakeDone,
            // QX_TRANSPORT_PARAMETERS is allowed in no packet.
            _ => return None,
        })
    }
}

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (bytes, rest) = data.split_first_chunk::<N>()?;
    *data = rest;
    Some(*bytes)
}

/// An ACK frame after its type, all of its ranges checked.
fn ack<'a>(
    data: &mut &'a [u8],
    frame_type: u64,
    next_packet_number: u64,
    fault: &mut Option<AckFault>,
) -> Option<Ack<'a>> {
    let largest = varint::get(data)?;
    let delay = varint::get(data)?;
    let range_count = varint::get(data)?;
    let first_range = varint::get(data)?;
    if largest > next_packet_number {
        return None;
    }
    let mut smallest = largest.checked_sub(first_range)?;
    let ranges = *data;
    // Each range takes at least two bytes, so a large count ends with the data.
    for _ in 0..range_count {
        let Some(gap) = varint::get(data) else {
            *fault = Some(AckFault::Gap);
            return None;
        };
        let last = smallest.checked_sub(gap.checked_add(2)?)?;
        let Some(range) = varint::get(data) else {
            *fault = Some(AckFault::Range);
            return None;
        };
        smallest = last.checked_sub(range)?;
    }
    let ranges = ranges.get(..ranges.len() - data.len())?;
    let ecn = if frame_type == ACK_ECN {
        let counts = [varint::get(data), varint::get(data), varint::get(data)];
        let [Some(a), Some(b), Some(c)] = counts else {
            *fault = Some(AckFault::Ecn);
            return None;
        };
        Some([a, b, c])
    } else {
        None
    };
    Some(Ack {
        largest,
        delay,
        first_range,
        range_count,
        ranges,
        ecn,
    })
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            // RFC 9000 12.4: a packet has at least one frame.
            return std::mem::take(&mut self.start).then_some(Err(FrameError::Close(
                ConnectionError::transport(PROTOCOL_VIOLATION),
            )));
        }
        self.start = false;
        let frame = self.frame();
        if frame.is_err() {
            self.data = &[];
        }
        Some(frame)
    }
}

/// The transport parameters of a qmux connection, after their frame type: a
/// length and the parameters of a server
/// (`quic_parse_qmux_transport_parameters()`).
pub fn qx_transport_parameters(data: &mut &[u8]) -> Option<TransportParameters> {
    let body = varint::get_bytes(data)?;
    TransportParameters::decode_into(TransportParameters::default(), body, Side::Server)
}

/// The next frame of a qmux record, `None` if it is cut or of a type which is
/// not one of streams, of flow control or of closing. A STREAM frame without
/// a length takes the rest of the record.
pub(crate) fn qmux_frame<'a>(data: &mut &'a [u8]) -> Option<Frame<'a>> {
    let mut rest = *data;
    let frame_type = varint::get(&mut rest)?;
    if !matches!(
        frame_type,
        PADDING | RESET_STREAM | STOP_SENDING | 0x08
            ..=STREAMS_BLOCKED_UNI | CONNECTION_CLOSE | CONNECTION_CLOSE_APP
    ) {
        return None;
    }
    let mut frames = Frames::new(rest, PacketType::OneRtt, Side::Server, 0);
    let frame = frames.payload(frame_type)?;
    *data = frames.data;
    Some(frame)
}
