//! HPACK (RFC 7541): the header compression of HTTP/2.
//! C: hpack-dec.c, hpack-enc.c, hpack-huff.c, hpack-tbl.c

mod decode;
pub mod encode;
pub mod huffman;
mod table;

pub use decode::{Decoder, Error};
pub use table::{DEFAULT_TABLE_SIZE, STATIC_TABLE, Table};
