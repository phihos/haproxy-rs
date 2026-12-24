//! HTTP/1 over a connection, both sides: reading into messages, writing
//! messages out, and what that means for the connection (C's `mux_h1.c`).

pub mod encode;
mod front;
mod reader;

pub use encode::{Exchange, Modes, Want, Writer};
pub use front::Front;
pub use reader::{ReadError, Reader, write_all};

use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::options::{Flags, HttpMode};
use hap_http::h1::{MsgFlags, Parser, State};

/// What `proxy`, the frontend, says of the client connection.
pub fn client_modes(proxy: &Proxy, global: &Global) -> Modes {
    Modes {
        force_close: proxy.options.http_mode == Some(HttpMode::Close),
        pretend_keepalive: false,
        keep_on_te_with_length: global.h1.keep_alive_on_te_with_cl,
    }
}

/// What the two proxies of a stream say of its server connection.
pub fn server_modes(frontend: &Proxy, backend: &Proxy, global: &Global) -> Modes {
    let server_close = Some(HttpMode::ServerClose);
    Modes {
        force_close: frontend.options.http_mode == server_close
            || backend.options.http_mode == server_close
            || backend.options.http_mode == Some(HttpMode::Close),
        pretend_keepalive: backend.options.on.contains(Flags::HTTP_PRETEND_KEEPALIVE),
        keep_on_te_with_length: global.h1.keep_alive_on_te_with_cl,
    }
}

/// What the sender has announced and not sent yet: the rest of its chunk.
pub fn announced(parser: &Parser) -> u64 {
    if parser.flags().has(MsgFlags::CHNK) && parser.state() == State::Data {
        parser.curr_len()
    } else {
        0
    }
}
