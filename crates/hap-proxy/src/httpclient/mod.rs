//! The HTTP client the proxy has for itself: the command `httpclient`, Lua's
//! `core.httpclient`, and whoever else has to ask a server something.
//! C: http_client.c
//!
//! # Using it
//!
//! A [`Request`] names method, URL and headers, has a [`Body`] which may come
//! in pieces, and may set `timeout server` or the address to connect to.
//! [`Client::start`] gives an [`Exchange`], whose [`Exchange::next`] yields
//! the head of the response, then its body in pieces, then `None`. Dropping
//! the exchange cancels the request wherever it stands.
//!
//! # How errors are told
//!
//! As in C, mostly not at all as errors: what the proxy answers in place of a
//! server (no server, a name which does not resolve, a timeout, a bad
//! response) is a response with its own body and the status 0. An exchange
//! which ends without a head, or in the middle of a body, has failed too.
//! [`StartError`] is only for requests which cannot be made.
//!
//! # How it runs
//!
//! A request is a stream like any other, of the internal proxy
//! `<HTTPCLIENT>` (`hap_config::proxy::http_client`), on the thread of its
//! caller: its rules resolve the name, its two servers connect with or without
//! TLS, and it is retried, logged, counted and listed by `show sess` as
//! streams are. In place of a client connection it has [`stream::Caller`].
//!
//! # What bounds memory
//!
//! The head and each piece of a response are at most a buffer. One piece waits
//! for the caller; while it does, the server is not read. Dropping the
//! exchange ends the stream, which frees what it holds and closes its server
//! connection. A caller which collects a whole body does so at its own risk.

mod request;
mod stream;

use std::sync::Arc;

use hap_core::addr::Address;
use tokio::sync::mpsc;

use crate::runtime::{Shared, ThreadInfo};

/// Where the body of a request comes from.
pub(crate) enum Body {
    None,
    /// All of it, which `content-length` announces.
    Whole(Vec<u8>),
    /// Pieces as the caller has them, up to the one after which it lets the
    /// sender go. They are sent chunked.
    Pieces(mpsc::Receiver<Vec<u8>>),
}

pub(crate) struct Request {
    pub method: Vec<u8>,
    pub url: Vec<u8>,
    /// Besides `Host`, `Accept` and `User-Agent`, which are added unless they
    /// are here, in the order they are sent.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Body,
    /// `timeout server` in milliseconds, 0 for none.
    pub server_timeout: u32,
    /// Where to connect instead of where the URL says.
    pub destination: Option<(Address, u16)>,
    /// The request line has the whole URL, as for a proxy
    /// (`HTTPCLIENT_O_HTTPPROXY`).
    pub absolute: bool,
}

impl Request {
    pub fn new(method: &[u8], url: &[u8]) -> Request {
        Request {
            method: method.to_vec(),
            url: url.to_vec(),
            headers: Vec::new(),
            body: Body::None,
            server_timeout: 0,
            destination: None,
            absolute: false,
        }
    }
}

/// The start of a response.
#[derive(Debug, Default)]
pub(crate) struct Head {
    /// 0 for a response the proxy made of an error.
    pub status: u16,
    pub version: Vec<u8>,
    pub reason: Vec<u8>,
    /// Names in lower case.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Debug)]
pub(crate) enum Event {
    Head(Head),
    Body {
        data: Vec<u8>,
        /// The response ends with it.
        last: bool,
    },
}

/// Why a request cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartError {
    /// Its head cannot be built.
    Head,
    /// Its URL does not say where to.
    Start,
}

/// A request under way.
#[derive(Debug)]
pub(crate) struct Exchange {
    events: mpsc::Receiver<Event>,
}

impl PartialEq for Exchange {
    /// No two requests are the same one.
    fn eq(&self, _: &Exchange) -> bool {
        false
    }
}

impl Exchange {
    /// What has come of the response; `None` once it has ended, however it
    /// did. Cancelling the wait loses nothing.
    pub async fn next(&mut self) -> Option<Event> {
        self.events.recv().await
    }
}

/// A client: the internal proxy whose servers its requests go to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Client {
    /// Its place in the proxies.
    proxy: usize,
    /// Its servers, without and with TLS.
    plain: Option<usize>,
    tls: Option<usize>,
}

impl Client {
    /// The client which `proxy`, the proxy at `at`, was made for.
    pub fn new(at: usize, proxy: &hap_config::proxy::Proxy) -> Client {
        use hap_config::proxy::http_client::{RAW_SERVER, TLS_SERVER};
        let server = |name: &[u8]| {
            let mut servers = proxy.servers.live();
            servers.find(|(_, s)| *s.name == name).map(|(at, _)| at)
        };
        Client {
            proxy: at,
            plain: server(RAW_SERVER),
            tls: server(TLS_SERVER),
        }
    }

    /// Starts `request` on the calling thread, which is `thread`.
    pub fn start(
        self,
        shared: &Arc<Shared>,
        thread: ThreadInfo,
        request: Request,
    ) -> Result<Exchange, StartError> {
        let head = request::head(&request, shared.message_capacity());
        let head = head.ok_or(StartError::Head)?;
        let target = self.target(&request).ok_or_else(|| {
            alert(b"httpclient: Failed to initialize appctx httpclient_start:379.");
            StartError::Start
        })?;
        let (events, received) = mpsc::channel(1);
        stream::spawn(shared, thread, self.proxy, head, request, target, events);
        Ok(Exchange { events: received })
    }

    /// The server a request goes to and where that connects.
    fn target(self, request: &Request) -> Option<stream::Target> {
        let origin = request::origin(&request.url)?;
        let server = if origin.tls {
            if self.tls.is_none() {
                alert(b"httpclient: SSL was disabled (wrong verify/ca-file)!");
            }
            self.tls?
        } else {
            self.plain?
        };
        let literal = request.destination.clone().or_else(|| {
            let address = address_of(origin.host)?;
            Some((address, origin.port))
        });
        Some(stream::Target {
            server,
            address: literal,
            port: origin.port,
        })
    }
}

/// The address a host is, without looking it up (`str2ip2`): nothing and `*`
/// are any address.
fn address_of(host: &[u8]) -> Option<Address> {
    let text = std::str::from_utf8(host).ok()?;
    let text = match text.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']').filter(|_| text.len() >= 4)?,
        None => text,
    };
    match text {
        "" | "*" => Some(Address::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        _ => text
            .parse()
            .map(Address::V6)
            .or_else(|_| text.parse().map(Address::V4))
            .ok(),
    }
}

fn alert(message: &[u8]) {
    crate::usermsgs::say("ALERT", b"", message, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_hosts_are_not_looked_up() {
        assert!(matches!(address_of(b"127.0.0.1"), Some(Address::V4(_))));
        assert!(matches!(address_of(b"[::1]"), Some(Address::V6(_))));
        assert!(matches!(address_of(b""), Some(Address::V4(_))));
        assert!(address_of(b"localhost").is_none());
        assert!(address_of(b"[]").is_none());
        assert!(address_of(b"010.0.0.1").is_none());
    }
}
