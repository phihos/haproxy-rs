//! One QUIC connection, of either side, as C has it in `quic_conn.c`,
//! `quic_rx.c`, `quic_tx.c`, `quic_ssl.c` and `quic_retransmit.c`. No sockets
//! and no clock: datagrams and times go in, datagrams and [`Event`]s come out.
//!
//! - [`accept`] decides about a datagram of no known connection (Retry,
//!   stateless reset, a new connection).
//! - [`Connection::receive`] takes every datagram of the connection, then
//!   [`Connection::transmit`] gives what is to be sent.
//! - [`Connection::timeout`] is when to call [`Connection::on_timeout`],
//!   followed by `transmit` again. [`Connection::phase`] says when the
//!   connection is to be dropped.
//!
//! What the runtime has to provide is [`Host`]; what the streams do is
//! [`Streams`].
//!
//! A server takes 0-RTT packets if the [`ServerTls`] of [`Host::accept_tls`]
//! allows early data, and may then answer before the handshake is complete
//! ([`Connection::early_ready`]). A client whose [`Connect::early`] has the
//! server's transport parameters of an earlier connection sends what it has to
//! say in 0-RTT packets if the TLS session allows it. A client cannot follow a server
//! which switches to another version, as rustls has no way to: its
//! `version_information` offers the version it uses and no other.

pub mod accept;
mod crypto;
mod handshake;
mod retransmit;
mod rx;
mod snapshot;
mod space;
mod streams;
#[cfg(test)]
mod tests;
mod tx;
mod watch;
pub use snapshot::{Snapshot, SpaceSnapshot};
pub use tx::recycle;
pub use watch::{Failure, MigrationRefused, Note, Timers, Watch};

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use hap_core::freq::tick;
use hap_tls::quic::{DirectionalKeys, Keys, OneRtt, initial_keys};
use rustls::quic::{ClientConnection, ServerConnection};

pub use streams::{Refused, Streams};

use crate::amplification::Amplification;
use crate::cid::LocalCids;
use crate::error::ConnectionError;
use crate::recovery::{self, Recovery, TxMemory};
use crate::transport_params::TransportParameters;
use crate::{Cid, ClusterSecret, Side, Version};
use space::{PnSpace, Sent};

/// A tick which never comes (`TICK_ETERNITY`).
const ETERNITY: u32 = 0;
/// Packets which wait for keys, in bytes (`QUIC_CONN_RX_BUFSZ`).
const PENDING_LIMIT: usize = 1 << 16;
/// How long an acknowledgement may wait (`QUIC_ACK_DELAY`), milliseconds.
const ACK_DELAY: u32 = 20;
/// The longest closing or draining period.
const CLOSING_LIMIT: u32 = 1000;

/// What the connection needs of the runtime.
pub trait Host {
    /// Fills `out` with random bytes.
    fn random(&mut self, out: &mut [u8]);

    /// The wall clock in seconds, for tokens.
    fn wall_seconds(&self) -> u32;

    /// A new connection ID, already in the table of IDs; `None` if none can be
    /// had, which closes the connection.
    fn issue_cid(&mut self) -> Option<Cid>;

    /// The peer has retired `cid`: take it out of the table.
    fn retire_cid(&mut self, cid: Cid);

    /// The TLS side of a new server connection, for the ClientHello `hello`
    /// (a whole handshake message), with our transport parameters `params`.
    /// The error is the TLS alert to close with.
    fn accept_tls(
        &mut self,
        hello: &[u8],
        version: Version,
        params: Vec<u8>,
    ) -> Result<ServerTls, u8>;

    /// What a server's TLS side sends in Initial packets: the ServerHello,
    /// or what asks for another ClientHello.
    fn server_hello(&mut self, _message: &[u8]) {}

    /// The handshake messages of a client's Initial packets, sent (the
    /// ClientHello) or received (the ServerHello), for the fetches.
    fn client_initial(&mut self, _sent: bool, _data: &[u8]) {}
}

/// What [`Host::accept_tls`] gives.
pub struct ServerTls {
    pub connection: ServerConnection,
    /// The bind line does not have `TLS_AES_128_GCM_SHA256`, which rustls
    /// needs in the list: refuse the handshake if it is chosen.
    pub refuse_aes128: bool,
}

/// The settings of a connection, from `tune.quic.*`, `tune.bufsize` and the
/// `bind` or `server` line.
#[derive(Clone, Copy, Debug)]
pub struct Config<'a> {
    pub recovery: recovery::Settings,
    pub secret: &'a ClusterSecret,
    /// `tune.quic.*.cc.max-frame-loss`
    pub max_frame_loss: u32,
    pub bufsize: u32,
    /// `timeout client-hs` or `timeout client`, on the backend the server's;
    /// 0 for none. Milliseconds.
    pub handshake_timeout: u32,
    /// The memory counter of the thread's congestion windows.
    pub memory: &'a Rc<TxMemory>,
}

/// Where the handshake is (`enum quic_handshake_state`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum State {
    Initial,
    Handshake,
    Complete,
    Confirmed,
}

/// Whether the connection lives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Open,
    /// We have sent CONNECTION_CLOSE.
    Closing,
    /// The peer has.
    Draining,
    /// Forget the connection and its IDs.
    Dead,
}

/// What happened, for [`Connection::poll_event`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    /// The handshake is complete: a server accepts the connection, a client
    /// starts its streams.
    Complete,
    /// The idle or handshake timeout.
    TimedOut,
    /// The peer's CONNECTION_CLOSE.
    PeerClosed(ConnectionError),
    /// A client got a token for its next connection to the server.
    NewToken(Vec<u8>),
}

/// Numbers for the statistics (`struct quic_conn_cntrs`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    pub received_datagrams: u64,
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_parsing: u64,
    pub dropped_buffer: u64,
    pub data_blocked: u64,
    pub stream_data_blocked: u64,
    pub streams_blocked_bidi: u64,
    pub streams_blocked_uni: u64,
    /// The bytes which left as segments of one call, as the caller says.
    pub segmented_bytes: u64,
}

enum Tls {
    /// A server which has not seen the whole ClientHello; the bytes so far.
    Hello(Vec<u8>),
    Server(Box<ServerConnection>, bool),
    Client(Box<ClientConnection>),
    /// The connection is closing and the handshake is given up.
    Done,
}

#[derive(Clone, Copy, Debug, Default)]
struct Idle {
    /// `max_idle_timeout` of both sides.
    max: u32,
    expire: u32,
    ack: u32,
    handshake: u32,
    /// When the task of C would run.
    task: u32,
    restarted_after_read: bool,
}

/// One connection.
pub struct Connection<S: Streams, H: Host> {
    side: Side,
    host: H,
    streams: S,
    config: ConnectionConfig,
    state: State,
    phase: Phase,
    /// The version of the first Initial packet, and the one negotiated.
    original_version: Version,
    negotiated_version: Option<Version>,
    /// The ID we send to, the first one of ours and the one of the first
    /// Initial packet.
    dcid: Cid,
    scid: Cid,
    odcid: Cid,
    /// A client has taken the server's ID.
    scid_received: bool,
    peer: SocketAddr,
    cids: LocalCids,
    local_params: TransportParameters,
    peer_params: TransportParameters,
    tls: Tls,
    /// What the TLS side of a client refused the server's handshake for.
    tls_error: Option<rustls::Error>,
    /// The space TLS writes to.
    tls_space: recovery::Space,
    initial: Option<Keys>,
    /// The Initial keys of the negotiated version.
    negotiated_initial: Option<Keys>,
    handshake: Option<Keys>,
    one_rtt: Option<OneRtt>,
    /// The keys of 0-RTT packets: a server's if it takes them, a client's
    /// until it has those of 1-RTT packets.
    early: Option<DirectionalKeys>,
    /// The parameters a client sends 0-RTT data with.
    early_params: Option<TransportParameters>,
    /// The client's first datagram had a token which holds.
    token_validated: bool,
    /// The application has not accepted the connection, and no 0-RTT packet
    /// is opened yet ([`Connection::hold_early`]).
    early_held: bool,
    spaces: [PnSpace<S::Record>; 3],
    recovery: Recovery<space::Carried<S::Record>>,
    /// The payload of a datagram.
    mtu: u64,
    amplification: Amplification,
    pending: Vec<rx::Pending>,
    pending_bytes: usize,
    error: ConnectionError,
    immediate_close: bool,
    /// The close is one which the streams are not told of.
    quiet_close: bool,
    /// See [`Connection::stream_datagrams`].
    stream_datagrams: usize,
    /// The datagrams which arrived since the last CONNECTION_CLOSE and how
    /// many it takes to send another one.
    since_close: u32,
    close_every: u32,
    close_datagram: Vec<u8>,
    scratch: tx::Scratch<S::Record>,
    idle: Idle,
    retransmit: bool,
    probe_needed: [bool; 3],
    speeded_up: bool,
    ack_timer_fired: bool,
    spin: bool,
    auth_failures: u64,
    retry_token: Vec<u8>,
    /// A client's token of an earlier connection, or the server's to send.
    token: Vec<u8>,
    events: std::collections::VecDeque<Event>,
    counters: Counters,
    watch: Option<Watch>,
}

#[derive(Clone)]
struct ConnectionConfig {
    secret: ClusterSecret,
    max_frame_loss: u32,
    crypto_window: usize,
}

/// What a server knows about a connection which [`accept`] takes.
#[derive(Clone, Debug)]
pub struct Accept {
    pub version: Version,
    /// The IDs of the client's Initial packet.
    pub dcid: Cid,
    pub scid: Cid,
    /// The first ID of ours, [`Cid::derive`] of `dcid`, already in the table.
    pub cid: Cid,
    /// The original ID, from a Retry token.
    pub retry_original: Option<Cid>,
    /// A token validated the address.
    pub validated: bool,
    pub peer: SocketAddr,
}

/// What a client chooses for its connection.
pub struct Connect {
    pub version: Version,
    /// The first ID of ours, already in the table.
    pub cid: Cid,
    pub peer: SocketAddr,
    /// The token of an earlier connection's NEW_TOKEN frame, or empty.
    pub token: Vec<u8>,
    /// The TLS side, made with [`Connection::client_parameters`].
    pub tls: ClientConnection,
    /// What the server has said of itself before, of [`early_parameters`],
    /// if data may go ahead of the handshake.
    pub early: Option<TransportParameters>,
}

/// What of a server's transport parameters is remembered for 0-RTT data
/// (`qc_early_transport_params_cpy()`).
pub fn early_parameters(peer: &TransportParameters) -> TransportParameters {
    TransportParameters {
        max_udp_payload_size: peer.max_udp_payload_size,
        initial_max_data: peer.initial_max_data,
        initial_max_stream_data_bidi_local: peer.initial_max_stream_data_bidi_local,
        initial_max_stream_data_bidi_remote: peer.initial_max_stream_data_bidi_remote,
        initial_max_stream_data_uni: peer.initial_max_stream_data_uni,
        initial_max_streams_bidi: peer.initial_max_streams_bidi,
        initial_max_streams_uni: peer.initial_max_streams_uni,
        active_connection_id_limit: peer.active_connection_id_limit,
        ..TransportParameters::defaults()
    }
}

impl<S: Streams, H: Host> Connection<S, H> {
    /// A server connection (`qc_new_conn()`): the datagram with the Initial
    /// packet is then given to [`receive`](Self::receive). `local` are the
    /// parameters of [`TransportParameters::local`].
    pub fn accept(
        config: &Config<'_>,
        local: &TransportParameters,
        accept: Accept,
        host: H,
        streams: S,
        now: recovery::Time,
    ) -> Self {
        let token = config.secret.stateless_reset_token(&accept.cid);
        let params = local.for_frontend(token, accept.dcid, accept.cid, accept.retry_original);
        let mut connection = Self::new(
            config,
            Side::Server,
            params,
            (accept.scid, accept.cid, accept.dcid),
            accept.version,
            accept.peer,
            Tls::Hello(Vec::new()),
            host,
            streams,
            now,
        );
        connection.validate_address_if(accept.validated);
        connection.token_validated = accept.validated;
        connection
    }

    /// The transport parameters of a client connection with the ID `cid`, for
    /// its ClientHello.
    pub fn client_parameters(
        local: &TransportParameters,
        cid: Cid,
        version: Version,
    ) -> Option<Vec<u8>> {
        let mut params = local.for_backend(cid).encode(Side::Client, None)?;
        // `version_information`, last as C has it: the chosen version and the
        // ones we can switch to, which is none.
        params.extend_from_slice(&[0x11, 8]);
        for _ in 0..2 {
            params.extend_from_slice(&version.wire().to_be_bytes());
        }
        Some(params)
    }

    /// A client connection; [`transmit`](Self::transmit) gives its first
    /// datagram.
    pub fn connect(
        config: &Config<'_>,
        local: &TransportParameters,
        connect: Connect,
        mut host: H,
        streams: S,
        now: recovery::Time,
    ) -> Self {
        let mut odcid = [0; 20];
        host.random(&mut odcid);
        let odcid = Cid::new(&odcid).unwrap_or_default();
        let mut connection = Self::new(
            config,
            Side::Client,
            local.for_backend(connect.cid),
            (odcid, connect.cid, odcid),
            connect.version,
            connect.peer,
            Tls::Client(Box::new(connect.tls)),
            host,
            streams,
            now,
        );
        connection.token = connect.token;
        connection.validate_address_if(true);
        if let Some(early) = connect.early {
            connection.streams.peer_parameters(&early);
            connection.peer_params = early.clone();
            connection.early_params = Some(early);
        }
        connection.pump_tls();
        if connection.early_params.is_some()
            && let Tls::Client(tls) = &connection.tls
        {
            connection.early = tls.zero_rtt_keys();
        }
        connection
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        config: &Config<'_>,
        side: Side,
        local_params: TransportParameters,
        (dcid, scid, odcid): (Cid, Cid, Cid),
        version: Version,
        peer: SocketAddr,
        tls: Tls,
        host: H,
        streams: S,
        now: recovery::Time,
    ) -> Self {
        let mtu = if peer.is_ipv4() {
            recovery::MTU_IPV4
        } else {
            recovery::MTU_IPV6
        };
        let recovery = Recovery::new(&config.recovery, side, mtu, config.memory.clone(), now);
        let mut streams = streams;
        streams.congestion_window(recovery.cwnd());
        let mut cids = LocalCids::default();
        cids.register(scid, config.secret);
        let idle = Idle {
            max: u32::try_from(local_params.max_idle_timeout).unwrap_or(u32::MAX),
            handshake: match config.handshake_timeout {
                0 => ETERNITY,
                timeout => tick::add(now.ms, timeout),
            },
            ..Idle::default()
        };
        let mut connection = Self {
            side,
            host,
            streams,
            config: ConnectionConfig {
                secret: config.secret.clone(),
                max_frame_loss: config.max_frame_loss,
                crypto_window: crypto::window(config.bufsize),
            },
            state: State::Initial,
            phase: Phase::Open,
            original_version: version,
            negotiated_version: None,
            dcid,
            scid,
            odcid,
            scid_received: false,
            watch: None,
            peer,
            cids,
            local_params,
            peer_params: TransportParameters::defaults(),
            tls,
            tls_error: None,
            tls_space: recovery::Space::Initial,
            initial: Some(initial_keys(version.tls(), &odcid, side)),
            negotiated_initial: None,
            handshake: None,
            one_rtt: None,
            early: None,
            early_params: None,
            token_validated: false,
            early_held: false,
            spaces: Default::default(),
            recovery,
            mtu,
            amplification: Amplification::default(),
            pending: Vec::new(),
            pending_bytes: 0,
            error: ConnectionError::transport(crate::error::NO_ERROR),
            immediate_close: false,
            quiet_close: false,
            stream_datagrams: 0,
            since_close: 0,
            close_every: 1,
            close_datagram: Vec::new(),
            scratch: tx::Scratch::default(),
            idle,
            retransmit: false,
            probe_needed: [false; 3],
            speeded_up: false,
            ack_timer_fired: false,
            spin: false,
            auth_failures: 0,
            retry_token: Vec::new(),
            token: Vec::new(),
            events: Default::default(),
            counters: Counters::default(),
        };
        connection.rearm_idle(now.ms, true, false);
        connection
    }

    fn validate_address_if(&mut self, validated: bool) {
        if validated {
            self.amplification.validated = true;
            self.recovery.path.validated = true;
        }
    }

    /// A server has taken early data and then allows less than was
    /// remembered of it: the connection closes, and its streams wait on
    /// (`quic_transport_params_store()` does not call `qc_notify_err()`).
    pub fn closed_quietly(&self) -> bool {
        self.quiet_close
    }

    pub fn side(&self) -> Side {
        self.side
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// A server takes 0-RTT data of an address which a token has validated:
    /// it serves it, and answers, before the handshake is complete. Without a
    /// token the data waits for the handshake (`QUIC_FL_CONN_NO_TOKEN_RCVD`).
    pub fn early_ready(&self) -> bool {
        self.side == Side::Server
            && self.early.is_some()
            && self.token_validated
            && self.state < State::Complete
    }

    /// 0-RTT packets wait until [`Self::release_early`]: a server opens none
    /// before it has accepted the connection (`qc_wait_for_conn()`).
    pub fn hold_early(&mut self) {
        self.early_held = true;
    }

    /// The connection is accepted. What waited is opened with the next packet
    /// or timer, not at once: nothing wakes C's connection for it.
    pub fn release_early(&mut self) {
        self.early_held = false;
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The bytes of a full datagram on the path (`qc->path->mtu`).
    pub fn mtu(&self) -> usize {
        self.mtu as usize
    }

    pub fn peer_address(&self) -> SocketAddr {
        self.peer
    }

    /// The error we close with, or closed with.
    pub fn error(&self) -> ConnectionError {
        self.error
    }

    pub fn version(&self) -> Version {
        self.negotiated_version.unwrap_or(self.original_version)
    }

    pub fn source_cid(&self) -> Cid {
        self.scid
    }

    pub fn original_destination_cid(&self) -> Cid {
        self.odcid
    }

    /// The ID of the first Initial packet, the one the peer goes by and the
    /// first of ours, for a dump.
    pub fn connection_ids(&self) -> [Cid; 3] {
        [self.odcid, self.dcid, self.scid]
    }

    pub fn local_parameters(&self) -> &TransportParameters {
        &self.local_params
    }

    pub fn peer_parameters(&self) -> &TransportParameters {
        &self.peer_params
    }

    /// The IDs to take out of the table when the connection is dropped.
    pub fn local_cids(&self) -> &LocalCids {
        &self.cids
    }

    /// The path's loss detection and congestion control, for the statistics
    /// and for pacing.
    pub fn recovery(&mut self) -> &mut Recovery<impl Sized + use<S, H>> {
        &mut self.recovery
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    pub fn streams(&mut self) -> &mut S {
        &mut self.streams
    }

    pub fn streams_ref(&self) -> &S {
        &self.streams
    }

    pub fn host(&mut self) -> &mut H {
        &mut self.host
    }

    /// The TLS connection once there is one, for the logs and samples.
    pub fn tls(&self) -> Option<&rustls::CommonState> {
        match &self.tls {
            Tls::Server(tls, _) => Some(tls),
            Tls::Client(tls) => Some(tls),
            Tls::Hello(_) | Tls::Done => None,
        }
    }

    /// Why a client closed the connection with an alert of TLS, if it did.
    pub fn tls_error(&self) -> Option<&rustls::Error> {
        self.tls_error.as_ref()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Close with `error` (`quic_set_connection_close()`): the next
    /// [`transmit`](Self::transmit) sends it. Only the first error counts.
    pub fn close(&mut self, error: ConnectionError) {
        if self.immediate_close || self.phase == Phase::Dead {
            return;
        }
        self.tell(watch::Note::Closing);
        self.immediate_close = true;
        self.error = error;
    }

    /// When [`on_timeout`](Self::on_timeout) is due: a tick of the clock of
    /// [`recovery::Time`].
    pub fn timeout(&self) -> Option<u32> {
        if self.phase == Phase::Dead {
            return None;
        }
        let task = self.idle.task;
        let loss = match self.phase {
            Phase::Open => self.recovery.timer(),
            _ => None,
        };
        match loss {
            Some(loss) if task == ETERNITY || tick::is_before(loss, task) => Some(loss),
            _ => (task != ETERNITY).then_some(task),
        }
    }

    /// Runs what is due (`qc_process_timer()`, `qc_idle_timer_task()`).
    pub fn on_timeout(&mut self, now: recovery::Time) {
        // Every run of the connection opens what it can.
        if self.phase == Phase::Open && !self.early_held && !self.pending.is_empty() {
            self.after_packets(now);
        }
        if self.phase == Phase::Open
            && self
                .recovery
                .timer()
                .is_some_and(|t| tick::is_expired(t, now.ms))
        {
            self.on_loss_timer(now);
        }
        if self.idle.task == ETERNITY || !tick::is_expired(self.idle.task, now.ms) {
            return;
        }
        if self.idle.ack != ETERNITY && tick::is_expired(self.idle.ack, now.ms) {
            self.idle.ack = ETERNITY;
            self.idle.task = self.idle.expire;
            if self.phase != Phase::Draining {
                self.ack_timer_fired = true;
            }
            return;
        }
        if self.phase == Phase::Open {
            self.tell(watch::Note::TimedOut);
            self.events.push_back(Event::TimedOut);
        }
        self.phase = Phase::Dead;
    }

    /// Its socket says that nothing listens at the peer's address any more.
    /// The caller forgets the connection; this only tells a watcher.
    pub fn peer_refused(&self) {
        if self.watch.is_some() {
            self.tell(watch::Note::PeerRefused {
                probes: self.recovery.pto_count(),
                window: self.recovery.cwnd(),
                in_flight: recovery::Space::ALL
                    .iter()
                    .map(|&s| self.recovery.bytes_in_flight(s))
                    .sum(),
            });
        }
    }

    /// Has `watch` told what happens from now.
    pub fn watch(&mut self, watch: Option<Watch>) {
        self.recovery.watch(watch.clone().map(|watch| {
            let told = move |step| watch(watch::Note::Path(step));
            std::rc::Rc::new(told) as recovery::CcWatch
        }));
        self.watch = watch;
    }

    pub fn watched(&self) -> bool {
        self.watch.is_some()
    }

    #[inline]
    fn tell(&self, note: watch::Note<'_>) {
        if let Some(watch) = &self.watch {
            watch(note);
        }
    }

    /// Tells a watcher that recovery has set its timer.
    fn tell_timer(&self, now: u32) {
        if self.watch.is_some() {
            let initial = !self.discarded(recovery::Space::Initial);
            let handshake = !self.discarded(recovery::Space::Handshake);
            self.tell(watch::Note::SetTimer {
                view: self.recovery.timer_view(),
                // The Initial space is released with the Handshake one.
                listed: [initial || handshake, handshake, true],
                now,
            });
        }
    }

    fn timers(&self, now: u32) -> watch::Timers {
        let left = |at| (at != ETERNITY).then(|| tick::remain(now, at).max(0) as u32);
        watch::Timers {
            ack: left(self.idle.ack),
            idle: left(self.idle.expire),
            task: left(self.idle.task),
        }
    }

    /// `3 * quic_pto()` for the idle and closing periods.
    fn rearm_idle(&mut self, now: u32, read: bool, arm_ack: bool) {
        self.idle.restarted_after_read = read;
        let pto = self.recovery.pto();
        let probe = pto.saturating_mul(3);
        let after = if matches!(self.phase, Phase::Closing | Phase::Draining) {
            probe.min(CLOSING_LIMIT)
        } else {
            probe.max(self.idle.max)
        };
        self.tell(watch::Note::Arming { probe: pto, after });
        self.idle.expire = tick::add(now, after);
        if arm_ack {
            let armed = self.idle.ack == ETERNITY;
            if armed {
                self.idle.ack = tick::add(now, ACK_DELAY);
                self.idle.task = self.idle.ack;
            }
            if self.watch.is_some() {
                self.tell(watch::Note::Armed {
                    ack: true,
                    armed,
                    timers: self.timers(now),
                });
            }
            return;
        }
        if self.watch.is_some() {
            self.tell(watch::Note::Armed {
                ack: false,
                armed: false,
                timers: self.timers(now),
            });
        }
        self.idle.task = first(self.idle.ack, self.idle.expire);
        if self.state < State::Complete {
            self.idle.task = first(self.idle.handshake, self.idle.expire);
        }
    }

    /// Forgets a packet number space: its keys, what is in flight and what
    /// waits to be sent (`quic_pktns_discard()`).
    fn discard(&mut self, space: recovery::Space, now: recovery::Time) {
        if self.spaces[space as usize].discarded {
            return;
        }
        self.tell(watch::Note::Discarded(space));
        let s = &mut self.spaces[space as usize];
        *s = PnSpace {
            discarded: true,
            ..PnSpace::default()
        };
        self.recovery.discard(space, now);
        self.tell_timer(now.ms);
        match space {
            recovery::Space::Initial => {
                self.initial = None;
                self.negotiated_initial = None;
            }
            recovery::Space::Handshake => self.handshake = None,
            recovery::Space::Application => {}
        }
        self.probe_needed[space as usize] = false;
        self.drop_pending(space);
    }

    fn discarded(&self, space: recovery::Space) -> bool {
        self.spaces[space as usize].discarded
    }

    /// `quic_conn_closed_err_count_inc()` and the draining of the peer's
    /// CONNECTION_CLOSE.
    fn drain(&mut self, error: ConnectionError, now: u32) {
        // Each frame is counted, also one which follows in the same datagram.
        self.events.push_back(Event::PeerClosed(error));
        if self.phase == Phase::Draining {
            return;
        }
        self.tell(watch::Note::Draining);
        self.phase = Phase::Draining;
        self.immediate_close = true;
        self.rearm_idle(now, false, false);
    }

    /// The queued frames of a space which are still wanted.
    fn queue(&mut self, space: recovery::Space, frame: space::Control) {
        self.spaces[space as usize]
            .queue
            .push_back(Sent::Control(space::Frm {
                what: frame,
                losses: 0,
                acked: Rc::new(Cell::new(false)),
            }));
    }
}

/// The earlier of two ticks, where 0 is never.
fn first(a: u32, b: u32) -> u32 {
    if a == ETERNITY || (b != ETERNITY && tick::is_before(b, a)) {
        b
    } else {
        a
    }
}

/// The configuration of a server's TLS, needed by [`Host::accept_tls`].
pub type ServerConfig = Arc<rustls::ServerConfig>;
