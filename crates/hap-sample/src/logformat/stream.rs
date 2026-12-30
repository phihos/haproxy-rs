//! What a stream tells the log-format aliases. Every method has a default for
//! "not there", which is what C writes for a session without a stream or
//! before the value is known.

use crate::context::Context;
use std::net::SocketAddr;

/// The address of one end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogAddress {
    Ip(SocketAddr),
    /// A UNIX socket, named or abstract.
    Unix,
    /// An address which was never filled in (`AF_UNSPEC`): no IP, port 0.
    Unspecified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    /// `%ci`, `%cp`
    Client,
    /// `%fi`, `%fp`
    Frontend,
    /// `%bi`, `%bp`: our end of the server connection.
    BackendSource,
    /// `%si`, `%sp`
    Server,
}

/// The dates and durations of a stream (`struct strm_logs`). Durations are
/// milliseconds, -1 when that point was not reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// When the session was accepted: seconds and microseconds.
    pub accept: (i64, u32),
    /// `t_handshake`
    pub handshake: i64,
    /// `t_idle`
    pub idle: i64,
    /// From the accept to the complete request (`request_ts`).
    pub request: i64,
    /// From the accept to leaving the queues (`t_queue`).
    pub queue: i64,
    /// From the accept to the server connection (`t_connect`).
    pub connect: i64,
    /// From the accept to the server's response (`t_data`).
    pub data: i64,
    /// From the accept to now or the end (`t_close`).
    pub close: i64,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            accept: (0, 0),
            handshake: -1,
            idle: -1,
            request: -1,
            queue: -1,
            connect: -1,
            data: -1,
            close: 0,
        }
    }
}

/// The counters a log line can show.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// `%ac`
    pub connections: i64,
    /// `%fc`
    pub frontend: i64,
    /// `%bc`
    pub backend: i64,
    /// `%sc`
    pub server: i64,
    /// `%rc`
    pub retries: i64,
    /// Puts the `+` before `%rc`.
    pub redispatched: bool,
    /// `%sq`
    pub server_queue: i64,
    /// `%bq`
    pub backend_queue: i64,
    /// `bc_reused`: the server connection served before.
    pub reused: bool,
    /// `%B`
    pub bytes_from_server: i64,
    /// `%U`
    pub bytes_from_client: i64,
    /// `%lc`: the frontend's `log_count`.
    pub logs: u32,
    /// `%rt`: the number of this request or session.
    pub request: u32,
}

/// A [`Context`] that can also be logged.
pub trait LogContext: Context {
    /// `None` if there is no such connection.
    fn log_address(&self, end: Endpoint) -> Option<LogAddress> {
        let client = self.client();
        match end {
            Endpoint::Client => client.source.map(LogAddress::Ip),
            Endpoint::Frontend => client.destination.map(LogAddress::Ip),
            Endpoint::BackendSource | Endpoint::Server => None,
        }
    }

    fn timing(&self) -> Timing {
        Timing {
            accept: self.now(),
            ..Timing::default()
        }
    }

    fn counts(&self) -> Counts {
        Counts::default()
    }

    /// `%ST`
    fn status(&self) -> i64 {
        0
    }

    /// Whether the frontend does not wait for the transfer to end before it
    /// logs, which puts a `+` before the values that may still grow. C:
    /// `!(fe->to_log & LW_BYTES)`, so with `option logasap`, and also when none
    /// of the frontend's own formats has `Requirements::complete`, whichever proxy
    /// the format being built is from.
    fn logs_early(&self) -> bool {
        false
    }

    /// Whether the backend is in HTTP mode, which decides what `%Td` counts
    /// from.
    fn http_backend(&self) -> bool {
        true
    }

    /// `%f`. This and the next two have their own methods so that a line need not ask for all the
    /// names at each of them.
    fn log_frontend_name(&self) -> &[u8] {
        self.names().frontend.map_or(b"", |(name, _)| name)
    }

    /// The backend, which is the frontend until one is chosen.
    fn backend_name(&self) -> &[u8] {
        let names = self.names();
        names
            .backend
            .or(names.frontend)
            .map_or(b"", |(name, _)| name)
    }

    /// `%s`: the server or the applet that handles the stream.
    fn target_name(&self) -> Option<&[u8]> {
        self.names().server.map(|(name, _)| name)
    }

    /// Whether the `bind` line uses TLS, which `%ft` marks with `~`.
    fn frontend_is_ssl(&self) -> bool {
        false
    }

    fn ssl_cipher(&self) -> Option<&[u8]> {
        None
    }

    fn ssl_version(&self) -> Option<&[u8]> {
        None
    }

    /// The request line as C keeps it for the logs (`txn->uri`, built by
    /// `http_fmt_req_line`): method, target and version, cut at
    /// `tune.http.logurilen`. `None` without a parsed request.
    fn request_line(&self) -> Option<&[u8]> {
        None
    }

    /// `%CC`
    fn client_cookie(&self) -> Option<&[u8]> {
        None
    }

    /// `%CS`
    fn server_cookie(&self) -> Option<&[u8]> {
        None
    }

    /// The captured request headers, one per `capture request header`; `None`
    /// if there are no captures.
    fn request_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        None
    }

    fn response_captures(&self) -> Option<&[Option<Vec<u8>>]> {
        None
    }

    /// The two characters of `%ts`: cause and state.
    fn termination(&self) -> [u8; 2] {
        *b"--"
    }

    /// The two cookie characters of `%tsc`; `None` if the backend does not
    /// handle cookies or there is no transaction.
    fn cookie_state(&self) -> Option<[u8; 2]> {
        None
    }

    /// `%ID`, generated now from `unique-id-format` if it was not yet.
    fn log_unique_id(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// `%OG` (`log_orig_to_str`).
    fn log_origin(&self) -> &str {
        "unspec"
    }
}
