//! One stream of a multiplexed connection, whatever it speaks: what the
//! proxy's streams and the health checks ask of it.

use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use hap_http::message::Message;
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;

use crate::fcgi;
use crate::h2::backend::{self, Taken};
use crate::quic::backend as quic;
use crate::server::ServerMux;
use crate::server::mux::Server;
use crate::stream::client::SendError;

pub enum Handle {
    H2(backend::Handle),
    Quic(quic::Handle),
    Fcgi(fcgi::Handle),
}

macro_rules! each {
    ($handle:expr, $inner:ident => $body:expr) => {
        match $handle {
            Handle::H2($inner) => $body,
            Handle::Quic($inner) => $body,
            Handle::Fcgi($inner) => $body,
        }
    };
}

impl Handle {
    /// The stream is the only one its client has: an HTTP/2 request may be
    /// written as soon as it is there.
    pub fn set_alone(&self) {
        if let Handle::H2(handle) = self {
            handle.set_alone();
        }
    }

    pub fn server(&self) -> &Rc<Server> {
        each!(self, h => h.server())
    }

    /// The glitches of the connection.
    pub(crate) fn glitches(&self) -> Arc<AtomicU32> {
        each!(self, h => h.glitches())
    }

    /// The multiplexer and this stream of it.
    pub(crate) fn mux(&self) -> ServerMux {
        each!(self, h => h.mux())
    }

    /// To ask the system about the connection; C has its own figures for
    /// QUIC, which `mux` leads to.
    pub(crate) fn probe(&self) -> Option<hap_net::Probe> {
        match self {
            Handle::H2(h) => h.probe(),
            Handle::Quic(_) => None,
            Handle::Fcgi(h) => h.probe(),
        }
    }

    pub fn tls(&self) -> Option<Arc<ConnectionData>> {
        each!(self, h => h.tls())
    }

    /// `ServerConn::late` of the connection.
    pub(crate) fn late(&self) -> Option<crate::server::tls::Late> {
        match self {
            Handle::H2(h) => h.late(),
            Handle::Fcgi(h) => h.late(),
            Handle::Quic(h) => h.late(),
        }
    }

    pub fn log_addresses(&self) -> (Option<LogAddress>, Option<LogAddress>) {
        each!(self, h => h.log_addresses())
    }

    /// Sends the head at the start of `message`, which is taken off it.
    pub async fn send_head(
        &self,
        message: &mut Message,
        server_name: Option<(&[u8], &[u8])>,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        match self {
            Handle::H2(h) => {
                h.send_head(message, server_name, max_headers, inactivity)
                    .await
            }
            // C's HTTP/3 has no `http-send-name-header`.
            Handle::Quic(h) => h.send_head(message, max_headers, inactivity).await,
            Handle::Fcgi(h) => h.send_head(message, server_name, inactivity).await,
        }
    }

    /// Sends what follows the head.
    pub async fn send_body(
        &self,
        message: &mut Message,
        drop_trailers: bool,
        max_headers: usize,
        inactivity: Option<Duration>,
    ) -> Result<(), SendError> {
        match self {
            Handle::H2(h) => {
                h.send_body(message, drop_trailers, max_headers, inactivity)
                    .await
            }
            Handle::Quic(h) => {
                h.send_body(message, drop_trailers, max_headers, inactivity)
                    .await
            }
            // FastCGI has no trailers.
            Handle::Fcgi(h) => h.send_body(message, inactivity).await,
        }
    }

    /// What an HTTP/2 server's stream takes of a body in one frame; see
    /// [`backend::Handle::reserve`]. The others are not read for.
    pub async fn reserve(
        &self,
        left: u64,
        inactivity: Option<Duration>,
    ) -> Result<Option<usize>, SendError> {
        match self {
            Handle::H2(h) => h.reserve(left, inactivity).await,
            Handle::Quic(_) | Handle::Fcgi(_) => Ok(None),
        }
    }

    /// Closes our side.
    pub fn finish_writing(&self) {
        match self {
            Handle::H2(h) => h.finish_writing(),
            Handle::Quic(h) => h.finish_writing(),
            // The request has ended by now, or is given up with the stream
            // (`fcgi_do_shutw`).
            Handle::Fcgi(_) => {}
        }
    }

    /// Moves what has arrived of the response into `message`, `limit` bytes
    /// of its body at most.
    pub fn take(&self, message: &mut Message, tunnel: bool, limit: usize) -> Taken {
        match self {
            Handle::H2(h) => h.take(message, tunnel, limit),
            Handle::Quic(h) => h.take(message, tunnel, limit),
            Handle::Fcgi(h) => h.take(message, limit),
        }
    }

    /// What `take` has just refused, for `show errors`, which only FastCGI
    /// keeps.
    pub fn take_invalid(&self) -> Option<Box<crate::fcgi::Invalid>> {
        match self {
            Handle::H2(_) | Handle::Quic(_) => None,
            Handle::Fcgi(h) => h.take_invalid(),
        }
    }

    /// Whether what was parsed of the response just refused counts as
    /// received.
    pub fn counts_refused(&self) -> bool {
        match self {
            Handle::H2(_) => true,
            Handle::Quic(_) => false,
            Handle::Fcgi(h) => h.counts_refused(),
        }
    }

    /// `fcgi::Handle::take_bare_end`.
    pub fn take_bare_end(&self) -> u64 {
        match self {
            Handle::H2(_) | Handle::Quic(_) => 0,
            Handle::Fcgi(h) => h.take_bare_end(),
        }
    }

    /// Waits until there is something to take.
    pub async fn readable(&self) {
        each!(self, h => h.readable().await)
    }

    pub fn has_more(&self) -> bool {
        each!(self, h => h.has_more())
    }

    /// Whether the server, its response sent, has given the request up.
    pub fn aborts_request(&self) -> bool {
        matches!(self, Handle::Quic(h) if h.aborts_request())
    }

    /// Whether the server has said all it will and it was all taken.
    pub fn complete(&self) -> bool {
        each!(self, h => h.complete())
    }

    /// Whether the server closed a tunnel cleanly.
    pub fn ended(&self) -> bool {
        match self {
            Handle::H2(h) => h.ended(),
            Handle::Quic(h) => h.ended(),
            Handle::Fcgi(h) => h.complete(),
        }
    }

    /// The server named the length of its body.
    pub fn content_length(&self) -> Option<u64> {
        match self {
            Handle::H2(h) => h.content_length(),
            Handle::Quic(h) => h.content_length(),
            Handle::Fcgi(h) => Some(h.body_len()),
        }
    }

    /// What is known of the response's framing, for one which HTTP/1's parser
    /// read.
    pub fn parser_flags(&self) -> Option<hap_http::h1::MsgFlags> {
        match self {
            Handle::H2(_) | Handle::Quic(_) => None,
            Handle::Fcgi(h) => Some(h.parser_flags()),
        }
    }

    /// The hardening conditions met in the response.
    pub fn hardening(&self) -> (hap_http::h1::Hardening, hap_http::h1::Hardening) {
        each!(self, h => h.hardening())
    }
}
