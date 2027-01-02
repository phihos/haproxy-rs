//! What C's engine would hold for a stream in the state ours has said it is in:
//! the flags and analysers of the stream, of its two channels and of their ends,
//! and the times left.
//! C: stream.c: __strm_dump_to_buffer and the short form of
//! cli_io_handler_dump_sess; mux_h1.c: h1_dump_h1s_info, h1_dump_h1c_info

use std::time::Duration;

use hap_config::filters::FilterConfig;
use hap_config::proxy::{Mode, Proxy};
use hap_core::time::human_time;
use tokio::time::Instant;

use crate::stream::registry::{Doing, Identity, Internal, Mux, Role, ServerSide, Wait};

/// `CONNECT` of `enum http_meth_t`.
const CONNECT: u8 = 7;

/// Whether the response has made a tunnel of an HTTP stream.
fn is_tunnel(doing: &Doing) -> bool {
    doing.status == Some(101)
        || (doing.method == CONNECT && doing.status.is_some_and(|s| s / 100 == 2))
}

/// `GET` and `HEAD` of `enum http_meth_t`.
const SAFE: [u8; 2] = [1, 2];

/// Where the stream is, as far as what C shows depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Cli,
    /// `tcp-request content` waits.
    Inspect,
    /// The filter of an `fcgi-app` has the request's body waited for.
    Body,
    Tarpit,
    Queued,
    Connecting,
    /// The response's head is awaited.
    Awaiting,
    /// The response's body is passed on.
    Answering,
    Tunnel,
    Service,
    /// A stream of C's own: [`Role`].
    Internal(Role),
    /// Nothing has been done for the server yet.
    Before,
}

/// One channel.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Channel {
    pub flags: u32,
    pub analysers: u32,
    pub forward: i32,
    /// Bytes which wait in it for the server.
    pub held: u64,
    /// Those of them which its buffer has for the other side already (`co_data()`).
    pub unsent: u64,
    /// `analyse_exp`
    pub expiry: Option<i64>,
}

/// One side of the stream.
#[derive(Debug, Clone, Copy)]
pub(super) struct End {
    pub state: u8,
    pub flags: u32,
    /// `SE_FL_*`
    pub endpoint: u32,
    pub kind: Kind,
    /// The events the mux is asked for.
    pub sub: u8,
    pub input: u64,
    pub output: u64,
    /// Milliseconds: the timeout, and what is left of it.
    pub ioto: u32,
    pub rex: Option<i64>,
    pub wex: Option<i64>,
    pub rto: Option<i64>,
    pub wto: Option<i64>,
    /// `IOBUF_FL_*`
    pub iobuf: u32,
    /// The glitches of an HTTP/1 connection.
    pub glitches: u32,
    /// What is left of the timeout of the multiplexer's own task.
    pub task: Option<i64>,
    /// The end of what its peer sends has been read (`SC_FL_EOS`).
    pub ended: bool,
    /// It has been shut down for writing (`SC_FL_SHUT_DONE`).
    pub shut: bool,
    /// The multiplexer of HTTP/1 holds a full buffer which the socket has not taken.
    pub full: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Nothing,
    Connection(Mux),
    Applet,
}

impl Default for End {
    fn default() -> End {
        End {
            state: 0,
            flags: 0,
            endpoint: 0x50,
            kind: Kind::Nothing,
            sub: 0,
            input: 0,
            output: 0,
            ioto: 0,
            rex: None,
            wex: None,
            rto: None,
            wto: None,
            iobuf: 0,
            glitches: 0,
            task: None,
            ended: false,
            shut: false,
            full: false,
        }
    }
}

#[derive(Debug)]
pub(super) struct View {
    pub stage: Stage,
    pub flags: u32,
    pub transaction_flags: u32,
    pub request_state: &'static str,
    pub response_state: &'static str,
    pub status: i32,
    pub request: Channel,
    pub response: Channel,
    pub client: End,
    pub server: End,
    pub connect_expiry: Option<i64>,
    pub task_expiry: Option<i64>,
    /// Whether a tunnel of an HTTP stream has passed something of the request and of the
    /// response.
    pub passed: [bool; 2],
    /// Bytes of the tunnel go from socket to socket through a pipe of the system.
    pub splicing: bool,
    /// The calls of the filter of an `fcgi-app`, of a stream which has that one alone.
    pub fcgi_filter: Option<u32>,
}

pub(super) struct Source<'a> {
    pub identity: &'a Identity,
    pub doing: &'a Doing,
    pub frontend: &'a Proxy,
    /// The proxy the stream uses.
    pub backend: &'a Proxy,
    /// `timeout client` of the command line's `stats timeout`.
    pub cli_timeout: u32,
    pub now: Instant,
    /// The connection to the server is one of HTTP/2.
    pub server_h2: bool,
}

fn left(by: Instant, now: Instant) -> i64 {
    match by.checked_duration_since(now) {
        Some(left) => i64::try_from(left.as_millis()).unwrap_or(i64::MAX),
        None => -i64::try_from((now - by).as_millis()).unwrap_or(i64::MAX),
    }
}

/// `human_time()` of the milliseconds left.
pub(super) fn time(left: i64) -> String {
    human_time(i32::try_from(left).unwrap_or(i32::MAX), 1000)
}

impl Source<'_> {
    fn stage(&self) -> Stage {
        if self.identity.cli {
            return Stage::Cli;
        }
        if let Some(internal) = &self.identity.internal {
            return Stage::Internal(internal.role);
        }
        match (self.doing.wait, self.doing.server_side) {
            (Wait::Body, _) if self.fcgi_filter(Stage::Body).is_some() => Stage::Body,
            (Wait::Inspect, _) => Stage::Inspect,
            (Wait::Tarpit, _) => Stage::Tarpit,
            (Wait::Service, _) => Stage::Service,
            (Wait::Nothing | Wait::Body, ServerSide::Initial) => Stage::Before,
            (Wait::Nothing | Wait::Body, ServerSide::Queued) => Stage::Queued,
            (Wait::Nothing | Wait::Body, ServerSide::TurnAround | ServerSide::Connecting) => {
                Stage::Connecting
            }
            (Wait::Nothing | Wait::Body, ServerSide::Established) => {
                if !self.doing.http || is_tunnel(self.doing) {
                    Stage::Tunnel
                } else if self.doing.status.is_none() {
                    Stage::Awaiting
                } else {
                    Stage::Answering
                }
            }
        }
    }

    /// The time left of a timeout of `limit` milliseconds which counts from
    /// `since`.
    fn idle(&self, limit: u32, since: Instant) -> Option<i64> {
        (limit != 0 && limit.cast_signed() > 0)
            .then(|| left(since + Duration::from_millis(limit.into()), self.now))
    }

    /// The analysers of the response while its head is awaited.
    fn response_analysers(&self) -> u32 {
        let inspects = !self.backend.tcp.response.is_empty();
        let stores = !self.backend.store_response_rules.is_empty();
        // AN_RES_WAIT_HTTP and AN_RES_HTTP_PROCESS_BE
        0x0140_0000 | if inspects { 0x0020_0000 } else { 0 } | if stores { 0x0080_0000 } else { 0 }
    }

    /// The streams of `log-forward`, peers and sinks, whose two ends stay as
    /// they are while they last.
    fn internal(&self, internal: &Internal) -> View {
        let role = internal.role;
        let since = self.identity.begun;
        let limit = internal.timeout;
        let read = self.idle(limit, since);
        let channel = |flags| Channel {
            flags,
            forward: -1,
            ..Channel::default()
        };
        let (request, response) = match role {
            Role::Syslog => (0x1084_8100, 0x8000_8000),
            Role::PeerIn => (0x1084_8000, 0x8004_8101),
            Role::PeerOut => (0x0084_8000, 0x8000_8000),
            Role::Sink => (0x0080_8000, 0x8000_8000),
        };
        // The applet, on the side which C's peers and sinks do not connect.
        let applet = End {
            state: 8,
            kind: Kind::Applet,
            endpoint: 0x5000_0042,
            ..End::default()
        };
        let connection = |flags, endpoint, rex| End {
            state: 8,
            flags,
            endpoint,
            kind: Kind::Connection(Mux::Pass),
            sub: 1,
            ioto: limit,
            rex,
            rto: rex,
            ..End::default()
        };
        // The streams of a `ring` section and of a `log` line have
        // independent directions (`SC_FL_INDEP_STR`).
        let independent = match internal.proxy {
            Some(_) => 0,
            None => 0x40,
        };
        let (client, server) = match role {
            Role::Syslog => (
                End {
                    input: self.doing.bytes[0],
                    ..connection(0, 0x5064_0041, read)
                },
                End {
                    flags: 0x1,
                    output: self.doing.bytes[0],
                    ..applet
                },
            ),
            Role::PeerIn => (
                connection(0x40, 0x5064_0041, read),
                End {
                    flags: 0x41,
                    ..applet
                },
            ),
            Role::PeerOut => (
                End {
                    flags: 0x40,
                    ioto: limit,
                    rex: read,
                    rto: read,
                    ..applet
                },
                connection(0x449, 0x5064_0041, read),
            ),
            Role::Sink => (
                End {
                    flags: independent,
                    endpoint: 0x5010_0042,
                    ..applet
                },
                End {
                    rto: read,
                    ..connection(0x401 | independent, 0x5064_0041, None)
                },
            ),
        };
        let flags = match role {
            Role::Syslog => 0x8,
            Role::PeerIn => 0,
            Role::PeerOut | Role::Sink => 0x42,
        };
        View {
            stage: Stage::Internal(role),
            flags,
            transaction_flags: 0,
            request_state: "MSG_DONE",
            response_state: "MSG_RPBEFORE",
            status: -1,
            request: channel(request),
            response: channel(response),
            client,
            server,
            connect_expiry: None,
            fcgi_filter: None,
            passed: [false; 2],
            splicing: false,
            task_expiry: match role {
                Role::Sink => None,
                _ => read,
            },
        }
    }

    pub fn view(&self) -> View {
        if let Some(internal) = &self.identity.internal {
            return self.internal(internal);
        }
        let stage = self.stage();
        let doing = self.doing;
        // A connection which is being made has its multiplexer already.
        let server_mux = match doing.server_mux {
            // A multiplexed connection is not told of: the `server` line says.
            Mux::Pass if doing.http => {
                let server = doing.server.and_then(|at| self.backend.servers.get(at));
                match server.and_then(|s| s.settings.mux).map(|mux| mux.name) {
                    Some("h2") => Mux::H2,
                    Some("fcgi") => Mux::Fcgi,
                    _ => Mux::H1,
                }
            }
            mux => mux,
        };
        let http = doing.http && stage != Stage::Cli;
        let front = self.identity.front;
        // The request is all there.
        let complete = !front.unfinished || doing.status.is_some();
        let established = matches!(
            stage,
            Stage::Awaiting | Stage::Answering | Stage::Tunnel | Stage::Cli
        );
        let begun = self.identity.begun;
        let connected = begun + Duration::from_millis(doing.connected_at.into());

        let mut flags = 0;
        if stage == Stage::Cli {
            flags = 0x8;
        } else {
            if http {
                // SF_HTX and SF_TXN_HTTP
                flags |= 0x1000_0800;
                let routed = !matches!(stage, Stage::Before | Stage::Inspect | Stage::Body);
                if routed && SAFE.contains(&doing.method) {
                    flags |= 0x400;
                }
            }
            if doing.backend.is_some() {
                flags |= 0x8;
            }
            if doing.server.is_some() {
                // SF_ASSIGNED and SF_CURR_SESS
                flags |= 0x2 | if stage != Stage::Queued { 0x40 } else { 0 };
                if doing.reused {
                    flags |= 0x0010_0000;
                }
            }
        }

        if stage == Stage::Service {
            // What `use-service` leaves set: SF_ASSIGNED among them.
            flags |= 0x0001_1002;
        }

        let mut transaction_flags = 0;
        if stage == Stage::Tunnel && http {
            // TX_CON_WANT_TUN; no such response is one to cache.
            transaction_flags |= 0x8000;
            // SF_WEBSOCKET
            flags |= if doing.websocket { 0x0040_0000 } else { 0 };
        } else if SAFE.contains(&doing.method) {
            transaction_flags |= 0x3000;
        }
        if stage == Stage::Tarpit {
            transaction_flags |= 0x10;
        }
        let tunnel = is_tunnel(doing);
        let (request_state, response_state) = match (stage, doing.status) {
            _ if tunnel => ("MSG_TUNNEL", "MSG_TUNNEL"),
            (Stage::Tarpit | Stage::Body, _) => ("MSG_BODY", "MSG_RPBEFORE"),
            (_, Some(_)) => ("MSG_DONE", "MSG_DATA"),
            _ if !complete => ("MSG_DATA", "MSG_RPBEFORE"),
            _ => ("MSG_DONE", "MSG_RPBEFORE"),
        };
        let status = match stage {
            Stage::Tarpit => 500,
            _ => doing.status.map_or(-1, i32::from),
        };

        let [request_bytes, response_bytes] = doing.bytes;
        let pending = matches!(stage, Stage::Queued | Stage::Connecting);
        let (mut request, mut response) = (Channel::default(), Channel::default());
        response.flags = 0x8000_0000;
        match stage {
            Stage::Cli => {
                request.flags = 0x1084_8100;
                response.flags = 0x8000_8000;
                request.forward = -1;
                response.forward = -1;
            }
            Stage::Tunnel => {
                // Over HTTP nothing is read or written until something passes.
                request.flags = if http { 0x0084_8000 } else { 0x0084_8101 };
                response.flags = if http { 0x8004_8000 } else { 0x8004_8101 };
                request.forward = -1;
                response.forward = -1;
            }
            Stage::Inspect => {
                // AN_REQ_INSPECT_FE and AN_REQ_SWITCHING_RULES
                request.analysers = 0x22;
                request.expiry = doing
                    .wait_until
                    .map(|by| left(by.at(self.identity.begun), self.now));
                request.held = request_bytes;
            }
            Stage::Body => {
                // What is left of the analysers, the filter's included.
                request.analysers = 0x0006_0948;
                request.held = request_bytes;
            }
            Stage::Tarpit => {
                request.analysers = 0x200;
                request.expiry = doing
                    .wait_until
                    .map(|by| left(by.at(self.identity.begun), self.now));
            }
            Stage::Queued | Stage::Connecting => {
                request.flags = 0x0080_0000;
                request.analysers = if http { 0x8000 } else { 0 };
                request.held = request_bytes;
            }
            Stage::Awaiting => {
                request.flags = 0x0084_0000;
                request.analysers = 0x8000;
                response.analysers = self.response_analysers();
                request.forward = if complete { 0 } else { -1 };
            }
            Stage::Answering => {
                request.flags = 0x0084_0000;
                request.analysers = 0x8000;
                response.flags = 0x8004_0000;
                response.analysers = 0x0400_0000;
                response.forward = -1;
                request.forward = if complete { 0 } else { -1 };
            }
            Stage::Service => {
                request.flags = 0x0084_0000;
                request.analysers = 0x8000;
                response.analysers = self.response_analysers();
            }
            Stage::Before | Stage::Internal(_) => {}
        }

        let fcgi_filter = self.fcgi_filter(stage);
        if fcgi_filter.is_some() {
            // CF_FLT_ANALYZE, AN_REQ_FLT_END and AN_RES_FLT_END
            request.flags |= 0x2000_0000;
            request.analysers |= 0x0004_0000;
            response.flags |= 0x2000_0000;
            response.analysers |= 0x2000_0000;
            if stage == Stage::Awaiting {
                // AN_RES_FLT_START_BE
                response.analysers |= 0x1000_0000;
            }
        }

        let own = |at: usize, proxy| {
            Some(doing.limits[at])
                .filter(|&ms| ms != 0)
                .unwrap_or(proxy)
        };
        let client_limit = match stage {
            Stage::Cli => self.cli_timeout,
            _ => own(0, self.frontend.timeouts.client),
        };
        let server_limit = own(1, self.backend.timeouts.server);
        // The client of `core.httpclient` is an applet.
        let applet = !self.identity.cli && self.frontend.name == b"<HTTPCLIENT>";
        let mut client = End {
            state: ServerSide::Established as u8,
            kind: Kind::Connection(front.mux),
            sub: 1,
            input: request_bytes,
            output: response_bytes,
            ioto: client_limit,
            ..End::default()
        };
        // The command which asks has just been read.
        let read = match stage {
            Stage::Cli => self.idle(client_limit, self.now),
            _ => self.idle(client_limit, begun),
        };
        match stage {
            Stage::Cli => {
                client.endpoint = 0x5064_0041;
                client.rex = read;
            }
            _ if !http => {
                client.endpoint = match stage {
                    Stage::Inspect => 0x5064_0041,
                    _ => 0x5060_0041,
                };
                client.rex = read;
            }
            Stage::Tunnel => {
                // SC_FL_RCV_ONCE and SC_FL_NOHALF
                client.flags = 0x1400;
                client.endpoint = 0x5040_0041 | if doing.websocket { 0x2000 } else { 0 };
                // SE_FL_NOT_FIRST, which every stream of HTTP/2 has in C.
                client.endpoint |= if front.mux == Mux::H2 { 0x1000 } else { 0 };
                client.rex = read;
            }
            _ => {
                // SC_FL_RCV_ONCE, and SC_FL_EOI once the request is whole.
                client.flags = 0x400 | if complete { 0x2 } else { 0 };
                client.endpoint = match complete {
                    true => 0x5040_4041,
                    false => 0x5070_0041,
                };
                if !complete {
                    client.rex = read;
                }
            }
        }
        client.rto = read;
        if applet {
            // SC_FL_INDEP_STR
            client.kind = Kind::Applet;
            client.flags |= 0x40;
            client.endpoint = 0x5000_4042;
            (client.sub, client.ioto, client.rex) = (0, 0, None);
            transaction_flags |= 0x0008_0000;
        }

        if stage == Stage::Body {
            client.endpoint = 0x5050_0041;
        }

        if front.later {
            // TX_NOT_FIRST, SE_FL_NOT_FIRST
            transaction_flags |= 0x0004_0000;
            client.endpoint |= 0x1000;
        }
        // C has every stream of HTTP/2 and 3 as one which is not the first.
        if matches!(front.mux, Mux::H2 | Mux::Quic) && http {
            transaction_flags |= 0x0004_0000;
        }
        // RCV_ONCE is for what has not come through TLS.
        if front.tls && http {
            client.flags &= !0x400;
        }
        let mut server = End {
            state: doing.server_side as u8,
            // SC_FL_ISBACK
            flags: 0x1,
            ..End::default()
        };
        match stage {
            Stage::Cli | Stage::Service => {
                server.state = ServerSide::Established as u8;
                server.kind = Kind::Applet;
                server.endpoint = 0x5000_0042;
                server.input = response_bytes;
                server.output = request_bytes;
                server.rto = (stage == Stage::Cli).then_some(0);
                if stage == Stage::Service {
                    server.flags = 0x1411;
                }
            }
            Stage::Connecting => {
                server.flags = 0x1811;
                server.kind = Kind::Connection(server_mux);
                server.endpoint = 0x0040_0041;
                server.sub = 2;
                server.task = self.idle(server_limit, begun);
            }
            Stage::Queued => server.flags = 0x1811,
            Stage::Before | Stage::Inspect | Stage::Tarpit => server.state = 0,
            Stage::Body => (server.state, server.flags) = (0, 0x801),
            Stage::Internal(_) => {}
            Stage::Awaiting | Stage::Answering | Stage::Tunnel => {
                server.kind = Kind::Connection(server_mux);
                server.sub = 1;
                server.input = response_bytes;
                server.output = request_bytes;
                server.ioto = server_limit;
                let since = self.idle(server_limit, connected);
                server.rto = since;
                match stage {
                    Stage::Tunnel => {
                        server.endpoint = 0x5060_0041;
                        if http {
                            server.flags = 0x1001;
                            if server_mux != Mux::H1 {
                                server.endpoint = 0x5040_0041;
                            }
                        }
                        server.rex = since;
                    }
                    Stage::Awaiting => {
                        server.flags = if complete { 0x1411 } else { 0x401 };
                        server.endpoint = 0x5040_0041;
                        if complete {
                            server.rex = since;
                        }
                    }
                    _ => {
                        server.flags = 0x1011;
                        server.endpoint = 0x5060_0041;
                        server.rex = since;
                    }
                }
            }
        }
        if applet && server.state != 0 {
            server.flags |= 0x48;
        }
        if established && stage != Stage::Cli {
            server.state = ServerSide::Established as u8;
        }

        let connect_expiry = pending
            .then_some(doing.connect_by)
            .flatten()
            .map(|by| left(by, self.now));
        // C's task keeps the first of its deadlines, and that of the connection
        // until something else wakes it.
        let task_expiry = [
            client.rex,
            client.wex,
            server.rex,
            server.wex,
            connect_expiry,
            request.expiry,
            doing
                .connect_deadline
                // Over HTTP/2 the server's SETTINGS wake it.
                .filter(|_| established && http && !self.server_h2 || stage == Stage::Tunnel)
                .map(|by| left(by.at(begun), self.now)),
        ]
        .into_iter()
        .flatten()
        .filter(|&left| left > 0)
        .min();

        View {
            stage,
            flags,
            transaction_flags,
            request_state,
            response_state,
            status,
            request,
            response,
            client,
            server,
            connect_expiry,
            task_expiry,
            passed: [false; 2],
            splicing: false,
            fcgi_filter,
        }
    }

    /// Whether the stream has the filter of an `fcgi-app` and no other, and how often C has
    /// called it: for the head of the request, and for that of the response.
    fn fcgi_filter(&self, stage: Stage) -> Option<u32> {
        let calls = match stage {
            Stage::Tarpit | Stage::Body => 0,
            Stage::Queued | Stage::Connecting | Stage::Awaiting => 1,
            Stage::Answering => 2,
            _ => return None,
        };
        let filters = &self.backend.filters;
        let fcgi = matches!(filters.request[..], [at] if matches!(
            filters.all.get(at).map(|f| &f.config),
            Some(FilterConfig::Fcgi(_))
        ));
        let alone = fcgi
            && (std::ptr::eq(self.frontend, self.backend) || self.frontend.filters.all.is_empty());
        (alone && self.doing.http && self.doing.backend.is_some()).then_some(calls)
    }
}

/// `sc_state_str()`
pub(super) fn state_word(state: u8) -> &'static str {
    match state {
        0 => "INI",
        2 => "QUE",
        3 => "TAR",
        5 => "CON",
        8 => "EST",
        _ => "?",
    }
}

/// The name of a multiplexer.
pub(crate) fn mux_name(mux: Mux) -> &'static str {
    match mux {
        Mux::Pass => "PASS",
        Mux::H1 => "H1",
        Mux::H2 => "H2",
        Mux::Quic => "QUIC",
        Mux::Fcgi => "FCGI",
    }
}

pub(super) fn mode_word(mode: Mode) -> &'static str {
    match mode {
        Mode::Tcp => "tcp",
        Mode::Http => "http",
        Mode::Log | Mode::Spop => mode.name(),
        Mode::Peers => "?",
    }
}
