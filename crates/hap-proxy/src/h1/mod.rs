//! HTTP/1 over a connection, both sides: reading into messages, writing
//! messages out, and what that means for the connection (C's `mux_h1.c`).

pub mod encode;
mod front;
mod h1s;
pub(crate) mod reader;
pub(crate) mod spare;
pub(crate) mod split;
#[cfg(test)]
mod tests;

pub use encode::{Exchange, Modes, Passage, Want, WriteError, Writer};
pub use front::{Front, Refused, Sockets};
pub(crate) use front::{hand_out, streams_events, unread};
pub(crate) use h1s::H1s;
pub(crate) use reader::BUFFER_HEADER;
pub use reader::{ReadError, Reader, write_all};
pub(crate) use reader::{
    Talk, back_of_queue, exchange_passed, next_turn, read_lent, small_ones_wait,
};

use crate::filters::load;

use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::options::{Flags, HttpMode};
use hap_http::h1::{LiveHardening, MsgFlags, Options, Parser, State, Violations};

/// `tune.h1.{fe,be}.glitches-threshold`, for one side.
#[derive(Debug, Clone, Copy, Default)]
pub struct GlitchLimit {
    pub threshold: u32,
    /// `tune.glitches.kill.cpu-usage`
    pub max_idle: u8,
}

/// What becomes of a connection which has just counted a glitch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Glitched {
    #[default]
    Tolerated,
    /// At 75% of the threshold it takes no further request.
    Closes,
    /// At the threshold it is in error: nothing more is read or written.
    Fails,
}

impl GlitchLimit {
    /// `_h1_report_glitch`, `total` being the connection's glitches with the
    /// ones just counted.
    pub fn judge(self, total: u32) -> Glitched {
        let threshold = u64::from(self.threshold);
        if threshold == 0 || u64::from(total) < (threshold * 3 + 1) / 4 {
            Glitched::Tolerated
        } else if total >= self.threshold && load::idle_percent() <= self.max_idle {
            Glitched::Fails
        } else {
            Glitched::Closes
        }
    }
}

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
