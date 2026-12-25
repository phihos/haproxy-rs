//! Writing frames (`qc_build_frm()`, `qc_frm_len()`).

use super::*;

/// What a frame is written to: the bytes, or only their number.
trait Sink {
    fn bytes(&mut self, bytes: &[u8]);
    fn int(&mut self, value: u64);
    fn zeros(&mut self, count: usize);

    fn counted(&mut self, bytes: &[u8]) {
        self.int(bytes.len() as u64);
        self.bytes(bytes);
    }
}

impl Sink for Vec<u8> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    fn int(&mut self, value: u64) {
        varint::put(self, value);
    }

    fn zeros(&mut self, count: usize) {
        self.resize(self.len() + count, 0);
    }
}

struct Length(usize);

impl Sink for Length {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0 += bytes.len();
    }

    fn int(&mut self, value: u64) {
        self.0 += varint::size(value.min(varint::MAX));
    }

    fn zeros(&mut self, count: usize) {
        self.0 += count;
    }
}

impl Frame<'_> {
    /// Appends the frame.
    pub fn write(&self, out: &mut Vec<u8>) {
        self.put(out);
    }

    /// The bytes [`write`](Self::write) appends.
    pub fn len(&self) -> usize {
        let mut length = Length(0);
        self.put(&mut length);
        length.0
    }

    /// A frame has its type at least.
    pub fn is_empty(&self) -> bool {
        false
    }

    fn put(&self, out: &mut dyn Sink) {
        out.int(self.frame_type());
        match self {
            Self::Padding { length } => out.zeros(length.saturating_sub(1)),
            Self::Ping | Self::HandshakeDone => {}
            Self::Ack(ack) => {
                out.int(ack.largest);
                out.int(ack.delay);
                out.int(ack.range_count);
                out.int(ack.first_range);
                out.bytes(ack.ranges);
                for count in ack.ecn.into_iter().flatten() {
                    out.int(count);
                }
            }
            Self::ResetStream {
                id,
                code,
                final_size,
            } => {
                out.int(*id);
                out.int(*code);
                out.int(*final_size);
            }
            Self::StopSending { id, code } => {
                out.int(*id);
                out.int(*code);
            }
            Self::Crypto { offset, data } => {
                out.int(*offset);
                out.counted(data);
            }
            Self::NewToken { token } => out.counted(token),
            Self::Stream(s) => {
                out.int(s.id);
                if s.offset != 0 {
                    out.int(s.offset);
                }
                if s.with_length {
                    out.counted(s.data);
                } else {
                    out.bytes(s.data);
                }
            }
            Self::MaxData { max } | Self::MaxStreams { max, .. } => out.int(*max),
            Self::MaxStreamData { id, max } => {
                out.int(*id);
                out.int(*max);
            }
            Self::DataBlocked { limit } | Self::StreamsBlocked { limit, .. } => out.int(*limit),
            Self::StreamDataBlocked { id, limit } => {
                out.int(*id);
                out.int(*limit);
            }
            Self::NewConnectionId(frame) => {
                out.int(frame.sequence);
                out.int(frame.retire_prior_to);
                out.bytes(&[frame.cid.len() as u8]);
                out.bytes(&frame.cid);
                out.bytes(&frame.reset_token);
            }
            Self::RetireConnectionId { sequence } => out.int(*sequence),
            Self::PathChallenge(data) | Self::PathResponse(data) => out.bytes(data),
            Self::ConnectionClose {
                code,
                frame_type,
                reason,
            } => {
                out.int(*code);
                out.int(*frame_type);
                out.counted(reason);
            }
            Self::ConnectionCloseApp { code, reason } => {
                out.int(*code);
                out.counted(reason);
            }
            Self::QxTransportParameters(params) => {
                // The length field has 8 bytes whatever its value.
                let body = params.encode_qx();
                out.bytes(&((3 << 62) | body.len() as u64).to_be_bytes());
                out.bytes(&body);
            }
        }
    }
}
