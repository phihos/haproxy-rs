//! Connections to servers: the address and the connect timeout,
//! and in [`idle`] and [`reuse`] those kept for later requests.
//! C: backend.c: connect_server, back_handle_st_cer

pub(crate) mod backend;
pub mod connect;
pub mod dynamic;
pub mod handle;
pub mod idle;
pub mod mux;
pub mod queue;
pub mod reuse;
pub mod shutdown;
pub mod state;
pub(crate) mod statefile;
#[cfg(test)]
mod tests;
pub mod tls;

use state::Settings;

use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use crate::runtime::timer::timeout;
use hap_config::proxy::server::Websocket;
use hap_config::proxy::{Mode, Proxy, Server};
use hap_core::addr::Address;
use hap_net::{
    ConnectError, ConnectOptions, Connecting, ErrorCode, StreamError, Transport, connect,
};
use hap_sample::logformat::LogAddress;
use hap_tls::connection::ConnectionData;

use crate::log::Record;
use crate::session::MuxFacts;

/// Why no connection could be had, which decides the termination state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The connect timeout expired (`sC`).
    Timeout,
    /// The server refused or could not be reached (`SC`).
    Refused,
    /// `connect()` itself failed, as to a UNIX socket nobody listens on:
    /// `SC` as a refusal, and the next attempt is made at once
    /// (`SF_ERR_SRVCL` from `connect_server`, without `SC_FL_ERROR`).
    Unreached,
    /// No socket can be had for a reason of the proxy's own, such as a file
    /// of `namespace` which is none (`SF_ERR_INTERNAL`): `500 IC`, and no
    /// other attempt is made.
    Internal,
    /// The client gave up while another attempt was waited for.
    Aborted,
    /// The server's certificate is not for the name that was sent: `SC` as a
    /// refusal, and no other attempt is made (`CO_ER_SSL_MISMATCH_SNI`).
    WrongName,
}

impl Failure {
    /// What becomes of an attempt which could not be begun.
    pub(crate) fn of_unbegun(error: ConnectError) -> Failure {
        match error.stream_error() {
            StreamError::Internal => Failure::Internal,
            _ => Failure::Unreached,
        }
    }
}

/// What is known of the connection to a server a stream has
/// (`sc_conn(strm->scb)`), which `bc_*`, `ssl_bc_*` and `ssl_s_*` read.
#[derive(Debug, Clone)]
pub struct ServerConn {
    /// With `ssl`; shared by the streams a kept connection serves.
    pub tls: Option<Arc<ConnectionData>>,
    /// `conn->err_code`; none while the connection is being made, also if it
    /// was given up then.
    pub error: Option<ErrorCode>,
    /// The glitches of its mux, if that is HTTP/2 (`bc_glitches`).
    pub(crate) glitches: Option<Arc<AtomicU32>>,
    /// The multiplexer it got and the stream's place in it.
    pub(crate) mux: ServerMux,
    /// To ask the system about the connection.
    pub(crate) probe: Option<hap_net::Probe>,
    /// Of a handshake which early data has overtaken: its end takes the
    /// place of `tls` and `error`.
    pub(crate) late: Option<tls::Late>,
}

impl ServerConn {
    /// What is left of a connection which could not be begun.
    pub(crate) fn unbegun(error: ErrorCode) -> Self {
        Self {
            glitches: None,
            mux: ServerMux::Unbegun,
            probe: None,
            tls: None,
            error: Some(error),
            late: None,
        }
    }

    /// What `ssl_bc_*` and `ssl_s_*` read.
    pub(crate) fn tls(&self) -> Option<&Arc<ConnectionData>> {
        let ended = self.late.as_ref().and_then(|late| late.end.get());
        ended.map(|ended| &ended.data).or(self.tls.as_ref())
    }

    /// `conn->err_code`: of a connection which was made without one, what
    /// its socket has said since.
    pub(crate) fn error_code(&self) -> Option<ErrorCode> {
        let made = self.made_error_code();
        if made == Some(ErrorCode::None)
            && let Some(errno) = self.probe.as_ref().and_then(hap_net::Probe::errno)
        {
            return Some(ErrorCode::from_errno(errno));
        }
        made
    }

    fn made_error_code(&self) -> Option<ErrorCode> {
        let Some(late) = &self.late else {
            return self.error;
        };
        match late.end.get() {
            Some(ended) if ended.error != ErrorCode::None => Some(ended.error),
            Some(_) => self.error,
            // It waits for the handshake, with nothing gone ahead.
            None if !late.ahead.load(std::sync::atomic::Ordering::Relaxed)
                && self.tls.as_ref().is_some_and(|tls| tls.pending) =>
            {
                None
            }
            None => self.error,
        }
    }

    /// Whether the server has not taken the early data
    /// (`CO_ER_SSL_EARLY_FAILED`).
    pub(crate) fn early_refused(&self) -> bool {
        self.error_code() == Some(ErrorCode::SslEarlyFailed)
    }
}

/// What carries the stream to a server (`bc_*`, `bs.*`).
#[derive(Clone, Default)]
pub(crate) enum ServerMux {
    /// None yet.
    #[default]
    None,
    /// HTTP/1: the requests before this one on the connection.
    H1(u32),
    /// What the stream and this know of it, the number 0 until the request
    /// head has gone out.
    H2(crate::h2::Link, Rc<crate::h2::Ties>),
    Quic(crate::quic::backend::Link, u64, Rc<Cell<Option<u64>>>),
    /// The request's number is 0 until its head has gone out.
    Fcgi(crate::fcgi::Link, Rc<crate::fcgi::Ties>),
    /// `mode tcp`
    Raw,
    /// `connect()` itself has failed: C keeps the connection, with its error
    /// and no multiplexer.
    Unbegun,
}

impl ServerMux {
    /// What `show sess` asks a multiplexed connection by.
    pub(crate) fn carried(&self) -> Option<(usize, u64)> {
        use crate::cli::muxes::carrier;
        match self {
            ServerMux::H2(link, ties) => Some((carrier(link), ties.sid.get().into())),
            ServerMux::Quic(link, id, _) => Some((carrier(link), *id)),
            ServerMux::Fcgi(link, ties) => Some((carrier(link), ties.sid.get().into())),
            _ => None,
        }
    }

    /// To ask the system about a multiplexed connection.
    pub fn probe(&self) -> Option<hap_net::Probe> {
        match self {
            ServerMux::H2(link, ..) => crate::h2::backend::probe(link),
            ServerMux::Quic(link, ..) => crate::quic::backend::probe(link),
            ServerMux::Fcgi(link, _) => crate::fcgi::probe(link),
            _ => None,
        }
    }

    pub fn facts(&self) -> Option<MuxFacts> {
        match self {
            ServerMux::None => None,
            ServerMux::H1(before) => Some(MuxFacts::h1(*before)),
            ServerMux::H2(link, ties) => {
                crate::h2::facts(link, ties.sid.get()).map(|facts| facts.or_abort(&ties.abort))
            }
            ServerMux::Quic(link, id, left) => {
                crate::quic::backend::facts(link, *id).map(|facts| facts.or_abort(left))
            }
            ServerMux::Fcgi(link, ties) => Some(crate::fcgi::facts(link, ties.sid.get())),
            ServerMux::Raw => Some(MuxFacts::raw()),
            ServerMux::Unbegun => None,
        }
    }
}

impl std::fmt::Debug for ServerMux {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ServerMux::None => "None",
            ServerMux::H1(_) => "H1",
            ServerMux::H2(..) => "H2",
            ServerMux::Quic(..) => "Quic",
            ServerMux::Fcgi(..) => "FCGI",
            ServerMux::Raw => "Raw",
            ServerMux::Unbegun => "Unbegun",
        })
    }
}

/// A connection being made, closed for writing first if it is given up and
/// `shut` says so.
struct Quit {
    connecting: Option<Connecting>,
    shut: bool,
}

impl Quit {
    /// Waits for the connection and takes it.
    async fn established(&mut self) -> Result<Option<Transport>, ConnectError> {
        if let Some(connecting) = &mut self.connecting {
            connecting.ready().await?;
        }
        Ok(self.connecting.take().map(Connecting::into_transport))
    }
}

impl Drop for Quit {
    fn drop(&mut self) {
        if self.shut
            && let Some(connecting) = &mut self.connecting
        {
            connecting.shutdown_write();
        }
    }
}

/// One attempt at a connection, and what is learned of it even if it is
/// cancelled.
pub struct Opening {
    pub tls: Option<Box<tls::Attempt>>,
    /// The stream is HTTP's, whose connection is closed for writing before it
    /// is given up.
    pub http: bool,
    /// HTTP/1 is spoken whatever a handshake agrees on, so C sets the mux up
    /// before it (`connect_server()`).
    pub mux_first: bool,
    /// Nothing of the client's waits which would hide that it has left.
    pub leaving_seen: bool,
    /// Whether there is a connection at all.
    made: bool,
    error: Option<ErrorCode>,
    /// Why no connection could be begun, for the caller to report.
    pub unmade: Option<ConnectError>,
    /// The stream in the lists, which is to tell of the connection while it is made.
    pub listed: Option<Arc<crate::stream::registry::Entry>>,
}

impl Opening {
    pub fn new(tls: Option<Box<tls::Attempt>>) -> Opening {
        Opening {
            tls,
            http: false,
            mux_first: false,
            leaving_seen: false,
            made: false,
            error: None,
            unmade: None,
            listed: None,
        }
    }

    /// The connection the stream is left with, with `transport` if the attempt
    /// succeeded.
    pub fn connection(&self, transport: Option<&Transport>) -> Option<ServerConn> {
        if !self.made {
            return None;
        }
        let tls = match &self.tls {
            // Nothing is left of one which `maxsslconn` refused.
            Some(tls) => Some(Arc::new(tls.data(transport, self.error.is_none())?)),
            None => None,
        };
        Some(ServerConn {
            glitches: None,
            mux: ServerMux::None,
            probe: None,
            tls,
            error: self.error,
            // Without a connection there was nothing to go ahead of.
            late: transport.and_then(|_| self.tls.as_ref()?.early.clone()),
        })
    }
}

/// Whether a new connection speaks HTTP/2: by `proto`, by what `ws` says for
/// a WebSocket, else by what TLS has agreed on.
/// `agreed` is what early data is sent for, ahead of the handshake.
pub fn speaks_h2(
    backend: &Proxy,
    server: &Server,
    websocket: bool,
    transport: &Transport,
    agreed: Option<&[u8]>,
) -> bool {
    if backend.mode != Mode::Http {
        return false;
    }
    let settings = &server.settings;
    let tls = transport.is_tls();
    if websocket {
        match settings.websocket {
            Websocket::H1 if !tls => return false,
            Websocket::H2 if !tls => return true,
            _ => {}
        }
    }
    match settings.mux {
        // What ALPN offers in its place decides for a WebSocket.
        Some(mux) if !(websocket && tls && settings.websocket != Websocket::Auto) => {
            mux.name == "h2"
        }
        _ => match agreed {
            Some(protocol) => protocol == b"h2",
            None => crate::h2::backend::negotiated(transport),
        },
    }
}

/// Whether a connection made for other requests serves a WebSocket too
/// (`srv_check_reuse_ws`). `tls` is whether TLS is used to the server now,
/// which `set server ... ssl` switches.
pub fn reuses_for_websocket(server: &Server, tls: bool) -> bool {
    let settings = &server.settings;
    let alpn = settings.ssl.alpn.as_deref().filter(|_| tls);
    let mux = settings.mux.map(|m| m.name);
    match alpn.filter(|_| mux.is_none()) {
        Some(alpn) => match settings.websocket {
            Websocket::Auto => alpn
                .first()
                .is_some_and(|&n| usize::from(n) + 1 == alpn.len()),
            Websocket::H2 => alpn == b"\x02h2",
            Websocket::H1 => alpn == b"\x08http/1.1",
        },
        None => match settings.websocket {
            Websocket::Auto => true,
            Websocket::H2 => mux == Some("h2"),
            Websocket::H1 => mux.is_none_or(|m| m == "h1"),
        },
    }
}

/// Where a server is for a client that connected to `client_destination`.
pub fn destination(server: &Settings, client_destination: Option<SocketAddr>) -> (Address, u16) {
    let mut address = server.address.clone();
    let mut port = server.port;
    if server.map_ports {
        port = port.wrapping_add(client_destination.map_or(0, |a| a.port()));
    }
    // An unspecified address is that of the client's connection.
    let unspecified = match address {
        Address::Unresolved(_) => true,
        Address::V4(ip) => ip.is_unspecified(),
        Address::V6(ip) => ip.is_unspecified(),
        _ => false,
    };
    if unspecified && let Some(to) = client_destination {
        address = match to.ip() {
            IpAddr::V4(ip) => Address::V4(ip),
            IpAddr::V6(ip) => Address::V6(ip),
        };
    }
    (address, port)
}

/// The connection of a handshake which has not succeeded, given up for its
/// failure or for `timeout connect`: a mux of HTTP/1 which was there before
/// the handshake shuts the socket down ahead of the reset, also under
/// `option nolinger`. Where the client has left, the reset goes alone.
struct Handshaking<'a> {
    transport: &'a mut Transport,
    fin_first: bool,
    aborted: &'a Cell<bool>,
}

impl Drop for Handshaking<'_> {
    fn drop(&mut self) {
        if self.fin_first && !self.aborted.get() {
            self.transport.send_fin();
        }
    }
}

/// One attempt to connect to `server` within `timeout connect`, given up if
/// `abort` completes first. Retrying is the caller's, which may choose another
/// server for it. With TLS the handshake is part of the attempt.
pub async fn open(
    server: &Settings,
    client_destination: Option<SocketAddr>,
    options: &ConnectOptions,
    record: &mut Record,
    opening: &mut Opening,
    limit: Option<Duration>,
    abort: impl Future<Output = ()>,
) -> Result<Transport, Failure> {
    let (address, port) = destination(server, client_destination);
    record.server_address = Some(match address {
        Address::V4(ip) => LogAddress::Ip((ip, port).into()),
        Address::V6(ip) => LogAddress::Ip((ip, port).into()),
        _ => LogAddress::Unix,
    });
    let aborted = Cell::new(false);
    // Pinned where they are made: a future which takes another by value holds it twice.
    let attempt = std::pin::pin!(async {
        match connect(&address, port, options) {
            Ok(connecting) => {
                opening.made = true;
                if let Some(entry) = &opening.listed {
                    entry.doing.lock().server_fd = Some(connecting.descriptor());
                }
                if let Ok(local) = connecting.local_address() {
                    record.source_address =
                        Some(local.inet().map_or(LogAddress::Unix, LogAddress::Ip));
                }
                // A limit which has passed (`set-timeout connect` with a value
                // past 31 bits) does not wait for what is under way.
                if limit == Some(Duration::ZERO) {
                    return Err(Failure::Timeout);
                }
                // Only a SOCKS4 proxy sees the difference: elsewhere there
                // is no connection to close yet.
                let mut connecting = Quit {
                    connecting: Some(connecting),
                    shut: opening.http && options.socks4.is_some(),
                };
                let transport = connecting.established().await.map_err(|why| {
                    opening.error = Some(why.code());
                    Failure::Refused
                })?;
                // Taken just once.
                let Some(mut transport) = transport else {
                    return Err(Failure::Refused);
                };
                if let Some(tls) = &mut opening.tls {
                    let shaking = Handshaking {
                        transport: &mut transport,
                        fin_first: opening.mux_first,
                        aborted: &aborted,
                    };
                    if let Err(failure) = Box::pin(tls.run(shaking.transport, limit)).await {
                        opening.error = Some(tls.error());
                        return Err(failure);
                    }
                    let mut shaking = shaking;
                    shaking.fin_first = false;
                }
                opening.error = Some(ErrorCode::None);
                Ok(transport)
            }
            Err(error) => {
                opening.unmade = Some(error);
                Err(Failure::of_unbegun(error))
            }
        }
    });
    let mut limited = std::pin::pin!(async {
        match limit {
            Some(limit) => timeout(limit, attempt)
                .await
                .unwrap_or(Err(Failure::Timeout)),
            None => attempt.await,
        }
    });
    let mut abort = std::pin::pin!(abort);
    let leaving_seen = opening.leaving_seen;
    tokio::select! {
        biased;
        opened = &mut limited => return match opened {
            // A client which has left by then counts for a connection which
            // failed (`back_handle_st_con`).
            Err(Failure::Refused) if leaving_seen => tokio::select! {
                biased;
                () = &mut abort => Err(Failure::Aborted),
                () = tokio::task::yield_now() => Err(Failure::Refused),
            },
            opened => opened,
        },
        () = &mut abort => {}
    }
    aborted.set(true);
    // C learns of the client's leaving and of what became of the connection in
    // the same turn. One which was made has had the request written by then
    // and stays; for one which failed the client's leaving counts
    // (`back_handle_st_con`).
    tokio::task::yield_now().await;
    tokio::select! {
        biased;
        opened = limited => opened.map_err(|why| match why {
            Failure::Refused => Failure::Aborted,
            why => why,
        }),
        () = std::future::ready(()) => Err(Failure::Aborted),
    }
}

/// A `timeout` setting, where 0 is none.
pub fn millis(value: u32) -> Option<Duration> {
    (value != 0).then(|| Duration::from_millis(value.into()))
}
