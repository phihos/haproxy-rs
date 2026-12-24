//! HTTP/1 over a connection, both sides: reading into messages, writing
//! messages out, and what that means for the connection (C's `mux_h1.c`).

pub mod encode;
mod front;
mod reader;

pub use encode::{Exchange, Want, Writer};
pub use front::Front;
pub use reader::{ReadError, Reader, write_all};

use hap_http::h1::{MsgFlags, Parser, State};

/// What the sender has announced and not sent yet: the rest of its chunk.
pub fn announced(parser: &Parser) -> u64 {
    if parser.flags().has(MsgFlags::CHNK) && parser.state() == State::Data {
        parser.curr_len()
    } else {
        0
    }
}
