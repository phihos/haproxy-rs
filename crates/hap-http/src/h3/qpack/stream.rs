//! What the peer says on its QPACK encoder and decoder streams. With no
//! dynamic table there is little it may say. Closing either stream is an error
//! of the caller's (H3_CLOSED_CRITICAL_STREAM).
//! C: qpack_decode_enc, qpack_decode_dec

use super::decode::integer;
use crate::h3::Code;

/// What became of the start of the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    /// An instruction of this many bytes; it has no effect.
    Skip(usize),
    /// It is not complete.
    More,
    /// The connection is closed with the code.
    Error(Code),
}

/// The next instruction of the peer's encoder stream.
pub fn encoder_stream(data: &[u8]) -> Instruction {
    let Some(&first) = data.first() else {
        return Instruction::More;
    };
    // Set Dynamic Table Capacity, to 0 only
    if first & 0x20 != 0 && first & 0x1f == 0 {
        return Instruction::Skip(1);
    }
    Instruction::Error(Code::QPACK_ENCODER_STREAM_ERROR)
}

/// The most bytes an integer of 62 bits takes.
const LONGEST: usize = 10;

/// The next instruction of the peer's decoder stream.
pub fn decoder_stream(data: &[u8]) -> Instruction {
    let Some(&first) = data.first() else {
        return Instruction::More;
    };
    // Insert Count Increment: we insert nothing
    if first & 0xc0 == 0 {
        return Instruction::Error(Code::QPACK_DECODER_STREAM_ERROR);
    }
    // Section Acknowledgment or Stream Cancellation, of which nothing is used
    let bits = if first & 0x80 != 0 { 7 } else { 6 };
    let mut rest = &data[..data.len().min(LONGEST)];
    let had = rest.len();
    match integer(&mut rest, bits) {
        Some(_) => Instruction::Skip(had - rest.len()),
        // an integer which is too large looks the same as one not complete
        None if data.len() < LONGEST => Instruction::More,
        None => Instruction::Error(Code::QPACK_DECODER_STREAM_ERROR),
    }
}
