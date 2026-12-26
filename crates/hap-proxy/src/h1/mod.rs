//! HTTP/1 over a connection, both sides: reading into messages, writing
//! messages out, and what that means for the connection (C's `mux_h1.c`).

pub mod encode;
mod front;
mod reader;
#[cfg(test)]
mod tests;

pub use encode::{Exchange, Modes, Want, WriteError, Writer};
pub use front::{Front, Refused};
pub(crate) use reader::BUFFER_HEADER;
pub use reader::{ReadError, Reader, write_all};

use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::options::{Flags, HttpMode};
use hap_http::h1::{LiveHardening, MsgFlags, Options, Parser, State, Violations};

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

/// What the parser of a client's requests takes of the frontend: with `option
/// accept-unsafe-violations-in-http-request` the global list of violations.
pub fn client_violations(proxy: &Proxy, global: &Global) -> Violations {
    if proxy.options.on.contains(Flags::ACCEPT_UNSAFE_REQUEST) {
        global.accept_request_violations
    } else {
        Violations::NONE
    }
}

/// How the responses of a server of `backend` are read. One without
/// `http-hardening` is trusted.
pub fn response_options(
    mut options: Options,
    backend: &Proxy,
    hardening: Option<&LiveHardening>,
    global: &Global,
) -> Options {
    if backend.options.on.contains(Flags::ACCEPT_UNSAFE_RESPONSE) {
        options.accept = global.accept_response_violations;
    }
    options.hardening = hardening.unwrap_or(&global.hardening_trusted).get();
    options
}

/// What the sender has announced and not sent yet: the rest of its chunk.
pub fn announced(parser: &Parser) -> u64 {
    if parser.flags().has(MsgFlags::CHNK) && parser.state() == State::Data {
        parser.curr_len()
    } else {
        0
    }
}
