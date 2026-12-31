//! What the stream that evaluates expressions provides. Every method has a
//! default for "not there", so a context only implements what exists at its
//! point of processing.

use crate::args::Arg;
use crate::logformat::LogContext;
use crate::sample::{Sample, opt};
use crate::vars::{VarLimits, VarScopes};
use hap_core::term_events::TermLog;
use hap_core::time::Tm;
use hap_http::message::{BLOCK_OVERHEAD, Block, Message};
use hap_stick::{EntryRef, Table};
use hap_tls::connection::ConnectionData;
use std::net::SocketAddr;
use std::sync::Arc;

/// The half of a transaction a fetch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

impl Direction {
    pub fn of(opt_bits: u32) -> Direction {
        if opt_bits & opt::DIR == opt::DIR_RES {
            Direction::Response
        } else {
            Direction::Request
        }
    }
}

/// A local time with what `strftime` needs to name its zone.
#[derive(Debug, Clone, Default)]
pub struct LocalTime {
    pub tm: Tm,
    /// The instant itself, which `%s` prints.
    pub seconds: i64,
    /// Seconds east of UTC.
    pub offset: i32,
    /// The abbreviation of the zone, shared: every log line copies the whole.
    pub zone: std::sync::Arc<str>,
}

/// What the payload fetches see of a channel.
#[derive(Debug, Clone, Copy)]
pub enum Buffer<'a> {
    /// An HTTP stream, whose buffer holds a parsed message of `used` bytes of
    /// payload (`htx->data`). Only its length can be asked for.
    Http { used: usize },
    /// The bytes received in TCP mode.
    Raw {
        data: &'a [u8],
        /// The size of the buffer, which nothing can exceed.
        size: usize,
        /// How much may be in the buffer at once while receiving
        /// (`channel_recv_limit`).
        limit: usize,
        /// Whether more bytes may still arrive.
        open: bool,
    },
}

/// Source and destination of a connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct Addresses {
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
}

/// Names and numbers of the objects a stream is attached to.
#[derive(Debug, Clone, Copy, Default)]
pub struct Names<'a> {
    pub frontend: Option<(&'a [u8], i64)>,
    pub backend: Option<(&'a [u8], i64)>,
    pub server: Option<(&'a [u8], i64)>,
    /// The `name` of the `bind` line, and its id.
    pub listener: Option<(&'a [u8], i64)>,
}

pub trait Context {
    /// Runs the fetch a script registered as `lua.<name>` into `smp`. False if there is no result, which
    /// is what there is without a stream.
    fn lua_fetch(&mut self, _name: &[u8], _args: &[Arg], _smp: &mut Sample) -> bool {
        false
    }

    /// The same of a converter, which gets the value of `smp`.
    fn lua_conv(&mut self, _name: &[u8], _args: &[Arg], _smp: &mut Sample) -> bool {
        false
    }

    /// The version of the client's request, which the transaction keeps when
    /// the request itself has gone on (`txn->req.vsn`).
    /// The keys and settings of the converters of tokens.
    fn jwt(&self) -> Option<&hap_tls::jose::Jwt> {
        None
    }

    fn request_version(&self) -> Option<&[u8]> {
        None
    }

    /// The response's once its head is gone (`txn->rsp.vsn`).
    fn response_version(&self) -> Option<&[u8]> {
        None
    }

    /// The version `capture.req.ver` gives (`txn->req.vsn`): a stream has one
    /// once it has looked at the request.
    fn captured_version(&self) -> Option<&[u8]> {
        let line = self.message(Direction::Request)?.request_line()?;
        Some(&line.version)
    }

    /// `tune.bufsize`, which bounds what converters may produce.
    fn bufsize(&self) -> usize {
        16384
    }

    /// `tune.bufsize.large`, or 0 without such buffers.
    fn large_bufsize(&self) -> usize {
        0
    }

    /// The current date: seconds since the epoch and microseconds.
    fn now(&self) -> (i64, u32) {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_micros()))
    }

    /// Converts to local time. Without a time zone database it is UTC.
    fn local_time(&self, seconds: i64) -> LocalTime {
        LocalTime {
            tm: hap_core::time::gmtime(seconds),
            seconds,
            offset: 0,
            zone: "UTC".into(),
        }
    }

    /// 32 random bits.
    fn random(&mut self) -> u32 {
        0
    }

    /// `getenv()` on the environment of the configuration, with what `setenv`
    /// and its friends did to it.
    fn env_var(&self, _name: &[u8]) -> Option<&[u8]> {
        None
    }

    fn hostname(&self) -> &[u8] {
        b""
    }

    /// The process id.
    fn pid(&self) -> i64 {
        i64::from(std::process::id())
    }

    /// The thread and thread group, from 0 and 1.
    fn thread(&self) -> (i64, i64) {
        (0, 1)
    }

    fn uptime(&self) -> i64 {
        0
    }

    fn stopping(&self) -> bool {
        false
    }

    /// The line is one of a session which has no stream: C's fetches of a
    /// stream give nothing there (`!smp->strm`).
    fn without_stream(&self) -> bool {
        false
    }

    /// The method the multiplexer has of its stream (`h1s->meth`), which it
    /// has before the stream has a transaction.
    fn mux_method(&self) -> Option<&[u8]> {
        self.transaction_method().flatten()
    }

    /// A fetch of HTTP is about to look for a message of its direction. C makes the stream its
    /// transaction there if it has none (`smp_prefetch_htx`).
    fn prefetches(&self) {}

    /// The request or response as far as it has been parsed; `None` if this
    /// stream has no HTTP transaction.
    fn message(&self, _direction: Direction) -> Option<&Message> {
        None
    }

    /// Whether there is one buffer only, which the fetches of requests and of
    /// responses both read whenever they run: a health check's.
    fn one_sided(&self) -> bool {
        false
    }

    /// Whether this is the first request of its connection.
    fn first_request(&self) -> bool {
        true
    }

    /// Whether the client uses the server as a proxy, which changes the header
    /// authentication is read from.
    fn proxy_connection(&self) -> bool {
        false
    }

    /// Whether the request's `Authorization` header has been found to give no
    /// credentials, which then holds for the transaction.
    fn no_credentials(&self) -> bool {
        false
    }

    fn set_no_credentials(&mut self) {}

    /// A fetch or an action is about to look at where the client came to, which C asks the
    /// system for only then (`conn_get_dst`) and keeps.
    fn asks_destination(&self) {}

    /// The addresses of the client connection.
    fn client(&self) -> Addresses {
        Addresses::default()
    }

    /// The addresses of the connection itself, whatever a PROXY protocol
    /// header or a rule made of those the client has.
    fn connection(&self) -> Addresses {
        self.client()
    }

    /// The first TLV of type `kind` at position `from` or later in the PROXY
    /// protocol header of the client, with its position.
    fn pp_tlv(&self, _kind: u8, _from: usize) -> Option<(usize, &[u8])> {
        None
    }

    fn names(&self) -> Names<'_> {
        Names::default()
    }

    /// The `docroot` and `index` of the `fcgi-app` of the stream's backend.
    fn fcgi_app(&self) -> Option<(&[u8], &[u8])> {
        None
    }

    /// The addresses of the connection to the server the stream has, if it has
    /// one.
    fn server_connection(&self) -> Option<Addresses> {
        None
    }

    /// Whether an address is one of this machine (`addr_is_local`); `None`
    /// if the system does not say.
    fn is_local(&self, _addr: std::net::IpAddr) -> Option<bool> {
        None
    }

    /// The places of `term_events`; `None` for one which does not exist.
    fn term_events(&self) -> Option<[Option<TermLog>; 7]> {
        None
    }

    /// One figure of `TCP_INFO`, or of the QUIC connection, about the client's
    /// connection, or with `server` the server's. `None` without a connection
    /// which tells it.
    fn connection_info(&self, _server: bool, _what: ConnInfo) -> Option<i64> {
        None
    }

    /// `TCP_SAVED_SYN` of the client's connection: empty without `tcp-ss`
    /// and after the system has given it once, `None` without a TCP
    /// connection.
    fn saved_syn(&self) -> Option<Vec<u8>> {
        None
    }

    /// What the multiplexer of the client's connection, or with `server` the
    /// server's, says; `None` without a connection, `Some(None)` while there
    /// is no multiplexer yet.
    fn mux(&self, _server: bool) -> Option<Option<Mux>> {
        None
    }

    /// Which multiplexer that is; `None` without one, or with the
    /// pass-through one.
    fn mux_kind(&self, _server: bool) -> Option<MuxKind> {
        None
    }

    /// The stream of that multiplexer the transaction is on; as [`Context::mux`].
    fn mux_stream(&self, _server: bool) -> Option<Option<i64>> {
        None
    }

    /// Why the peer has reset that stream (`sedesc->abort_info`), `Some(None)`
    /// if it has not. `None` without a stream.
    fn stream_abort(&self, _server: bool) -> Option<Option<u64>> {
        None
    }

    /// Whether the client sent a PROXY protocol header (`CO_FL_RCVD_PROXY`);
    /// `None` without a client connection.
    fn received_proxy(&self) -> Option<bool> {
        None
    }

    /// The connections the `bind` line's listener has (`li->nbconn`).
    fn listener_connections(&self) -> Option<i64> {
        None
    }

    /// Whether the stream handles HTTP messages (`IS_HTX_STRM`); `None`
    /// without a stream.
    fn htx_stream(&self) -> Option<bool> {
        None
    }

    /// The method the request came with, which C's transaction remembers
    /// whatever rules make of it: `None` without a transaction, `Some(None)`
    /// while the request has not been looked at.
    fn transaction_method(&self) -> Option<Option<&[u8]>> {
        Some(None)
    }

    /// The last rule or filter which interrupted the processing.
    fn last_entity(&self) -> Option<Entity> {
        None
    }

    /// The one which was waiting to go on.
    fn waiting_entity(&self) -> Option<Entity> {
        None
    }

    /// Gives `f` the variables reachable from here. Does nothing if there are
    /// none.
    fn with_vars(&mut self, _f: &mut dyn FnMut(&mut VarScopes<'_>, &VarLimits)) {}

    /// This context as something that can be logged, which is where the
    /// fetches find timers, counters, captures, the request line of the logs
    /// and the unique id.
    /// What `nbsrv`, `be_conn`, `fe_conn` and the like ask about the proxy of
    /// this name, or with an empty one about the stream's own: its backend, or
    /// its frontend for what only a frontend has. `None` if there is no such
    /// proxy.
    fn proxy_value(&self, _name: &[u8], _what: ProxyValue) -> Option<i64> {
        None
    }

    /// The same of a server; an empty `backend` is the stream's.
    fn server_value(&self, _backend: &[u8], _server: &[u8], _what: ServerValue) -> Option<i64> {
        None
    }

    /// The name of the frontend's `default_backend` (`fe_defbe`).
    fn default_backend(&self) -> Option<&[u8]> {
        None
    }

    fn as_log(&mut self) -> Option<&mut dyn LogContext> {
        None
    }

    /// Whether more of the body may still arrive and fit, so that a fetch of
    /// the body should wait: the message has not ended and its buffer has room.
    fn more_body_expected(&self, direction: Direction) -> bool {
        self.message(direction)
            .is_some_and(|m| !m.eom() && m.free_data() > 0)
    }

    /// The advertised length of the body, or of the chunks announced so far
    /// (`sedesc->kip`).
    fn body_size(&self, direction: Direction) -> u64 {
        self.message(direction).map_or(0, |m| {
            m.blocks()
                .map(|b| match b {
                    Block::Data(d) => d.len() as u64,
                    _ => 0,
                })
                .sum()
        })
    }

    /// `txn->status`: the status of the response sent to the client, if
    /// already decided. The status of the response message is used otherwise.
    fn txn_status(&self) -> Option<u16> {
        None
    }

    /// The cache the response comes from, if it comes from one.
    fn cache_name(&self) -> Option<&[u8]> {
        None
    }

    /// Whether the response is being compressed (`HTTP_MSGF_COMPRESSING`).
    fn response_compressed(&self) -> bool {
        false
    }

    /// The algorithm it is compressed with, while the filter which does it
    /// is there to be asked.
    fn response_compression(&self) -> Option<&'static str> {
        None
    }

    /// The most attempts to connect the stream may make after the first, and
    /// those it has made.
    fn retries(&self) -> Option<(i64, i64)> {
        None
    }

    /// Whether it has gone to another server than it was given.
    fn redispatched(&self) -> Option<bool> {
        None
    }

    /// The glitches the mux of the client's connection has counted, or with
    /// `server` that of the server's (`MUX_CTL_GET_GLITCHES`). `None` without
    /// a connection which counts them, `Some(None)` while its mux is not
    /// there yet.
    fn glitches(&self, _server: bool) -> Option<Option<u32>> {
        None
    }

    /// The stick table `name`.
    fn table(&self, _name: &[u8]) -> Option<Arc<Table>> {
        None
    }

    /// The entry that counter `number` tracks, the stream's or else the
    /// session's; `None` from `tune.stick-counters` on. `sc*_trackers` count
    /// the [`EntryRef`]s of an entry, so keep one per counter which tracks it.
    fn tracked(&self, _number: u32) -> Option<&EntryRef> {
        None
    }

    /// The millisecond tick tables and rates count in
    /// (`hap_core::freq::tick`).
    fn ticks(&self) -> u32 {
        0
    }

    /// The stream's priority class and offset in queues, `None` without a
    /// stream.
    fn priority(&self) -> Option<(i64, i64)> {
        None
    }

    /// `txn->server_status`: the status the server sent.
    fn server_status(&self) -> Option<u16> {
        None
    }

    /// The channel of `direction`; `None` without a stream.
    fn buffer(&self, direction: Direction) -> Option<Buffer<'_>> {
        let message = self.message(direction)?;
        Some(Buffer::Http {
            used: message.blocks().map(|b| b.size() - BLOCK_OVERHEAD).sum(),
        })
    }

    /// Stores `value` in the capture slot `index` of the frontend, cut to the
    /// length the slot was declared with. False if there is no such slot.
    fn set_capture(&mut self, _direction: Direction, _index: usize, _value: &[u8]) -> bool {
        false
    }

    /// Whether the password of `user` of the userlist `list` is `password`
    /// (`check_user`).
    fn check_user(&mut self, _list: &[u8], _user: &[u8], _password: &[u8]) -> bool {
        false
    }

    /// The groups `user` of the userlist `list` belongs to.
    fn user_groups(&self, _list: &[u8], _user: &[u8]) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// The HTTP hardening conditions met on the client's or the server's
    /// stream, or with `fixed` the rules enforced; `None` if the protocol does
    /// not say (`MUX_SCTL_GET_HDNG_*`).
    fn hardening(&self, _client: bool, _fixed: bool) -> Option<u32> {
        None
    }

    /// Whether the client's connection is one with TLS (`conn_is_ssl()`).
    fn client_is_tls(&self) -> bool {
        self.tls().is_some()
    }

    /// What is known of its TLS, once there is something to know.
    fn tls(&self) -> Option<&ConnectionData> {
        None
    }

    /// What is known of the TLS of the connection to the server the stream
    /// has (`sc_conn(strm->scb)`), if that connection is one with TLS.
    fn server_tls(&self) -> Option<&ConnectionData> {
        None
    }

    /// The error of that connection, with TLS or without, once it has been
    /// made or has failed.
    fn server_error(&self) -> Option<ConnectionError> {
        None
    }

    /// Whether the logs of the frontend may ask the client's transport for
    /// something (`CO_FL_XPRT_TRACKED`).
    fn transport_tracked(&self) -> bool {
        false
    }

    /// The error of the client's connection (`conn->err_code`).
    fn connection_error(&self) -> Option<ConnectionError> {
        None
    }

    /// `worker_id`, or with `master` `master_id`: the identifiers of the
    /// master-worker mode.
    fn process_uuid(&self, _master: bool) -> Option<&[u8]> {
        None
    }

    /// The cause and state of the stream's end so far, if there is a stream
    /// (`txn.sess_term_state`).
    fn termination_state(&self) -> Option<[u8; 2]> {
        None
    }

    /// One of the stream's own timeouts in milliseconds, which `set-timeout`
    /// changes (`cur_client_timeout` and its siblings).
    fn current_timeout(&self, _what: ProxyValue) -> Option<i64> {
        None
    }

    /// What has happened to the stream, for the `when` converter.
    fn condition(&self, _what: Condition) -> bool {
        false
    }

    /// Writes a line of the `debug` converter to the sink `sink`.
    fn debug_event(&mut self, _sink: &[u8], _line: &[u8]) {}

    /// Figures about the process and this stream's task.
    fn measure(&self, _what: Measure) -> Option<i64> {
        None
    }
}

/// Why a connection failed: what `fc_err` and its siblings give.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectionError {
    pub number: u8,
    /// `conn_err_code_name()`
    pub name: &'static str,
    /// `conn_err_code_str()`
    pub text: &'static str,
}

/// Figures [`Context::connection_info`] is asked for, in the order of C's
/// `get_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnInfo {
    /// Microseconds.
    Rtt,
    RttVar,
    Unacked,
    Sacked,
    Lost,
    Retrans,
    Fackets,
    Reordering,
}

/// What a multiplexer says of its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mux {
    /// 1, 2 or 3; `None` for one which carries no HTTP messages.
    pub http: Option<u8>,
    /// `MUX_CTL_GET_NBSTRM`
    pub streams: u32,
    /// `MUX_CTL_GET_MAXSTRM`
    pub limit: u32,
}

/// Which multiplexer a connection has, the pass-through one aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuxKind {
    H1,
    H2,
    Fcgi,
    Spop,
    Quic,
    /// The multiplexer of QUIC over a stream connection.
    Qmux,
}

/// What `last_entity` and `waiting_entity` name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entity {
    /// The rule written there.
    Rule { file: Vec<u8>, line: u32 },
    /// A filter, by its identifier.
    Filter(Vec<u8>),
    /// The wait for the request's body (`option http-buffer-request`).
    BufferRequest,
}

/// The states of a stream `when` can ask about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    /// It was redispatched, failed beyond the proxy's own doing, needed
    /// retries, or answers with a status of 500 and more in HTTP mode.
    Error,
    /// It is connected to a server.
    Forwarded,
    /// It is handled by an applet.
    Applet,
}

/// What [`Context::proxy_value`] is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyValue {
    UsableServers,
    BackendConnections,
    BackendFreeConnections,
    BackendSessionRate,
    ConnectionSlots,
    Queued,
    QueuedPerServer,
    FrontendConnections,
    FrontendRequestRate,
    FrontendSessionRate,
    ConnectTimeout,
    MaxRetries,
    QueueTimeout,
    ServerTimeout,
    BackendTarpitTimeout,
    TunnelTimeout,
    ClientTimeout,
    FrontendTarpitTimeout,
}

/// What [`Context::server_value`] is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerValue {
    Connections,
    FreeConnections,
    Up,
    Queued,
    SessionRate,
    Weight,
    InitialWeight,
    UserWeight,
}

/// What [`Context::measure`] is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Measure {
    /// `act_conn`
    Connections,
    /// `cpu_calls`
    CpuCalls,
    /// `cpu_ns_avg`, `cpu_ns_tot`
    CpuTime,
    /// `lat_ns_avg`, `lat_ns_tot`
    Latency,
    /// `cpu_usage_thr`
    CpuUsageThread,
    /// `cpu_usage_grp`
    CpuUsageGroup,
    /// `cpu_usage_proc`
    CpuUsageProcess,
    /// `req.bytes_in` (`logs->req_in`), and likewise the other three.
    RequestBytesIn,
    RequestBytesOut,
    ResponseBytesIn,
    ResponseBytesOut,
    /// Whether `tune.h2.fe` and the QUIC listeners are on: 1 if nothing says
    /// otherwise.
    H2Enabled,
    QuicEnabled,
}
