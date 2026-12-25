//! QPACK (RFC 9204) as HAProxy has it: no dynamic table in either direction.
//! C: qpack-dec.c, qpack-enc.c, qpack-tbl.c

mod decode;
mod encode;
mod stream;
mod table;

pub use decode::{Error, decode};
pub use encode::Section;
pub use stream::{Instruction, decoder_stream, encoder_stream};
pub use table::STATIC_TABLE;
