//! HTTP/3 over QUIC on `bind` lines: sockets and connections, joined to
//! [`hap_quic::connection`], [`hap_quic::streams::Mux`] and
//! [`hap_http::h3`].
//! C: quic_sock.c, proto_quic.c, and what xprt_quic.c, quic_rx.c, mux_quic.c
//! and h3.c ask of the system.
//!
//! # Who owns what
//!
//! - **The socket of a listener**: each thread which accepts on the `bind`
//!   line has a descriptor of it in its runtime and reads from it
//!   ([`listen`]).
//! - **The socket of a connection**: unless `quic-socket listener` or
//!   `tune.quic.fe.sock-per-conn` say otherwise, a connected socket beside the
//!   listener's, which the connection's task sends to and reads. What it reads
//!   goes the same way as what the listener's socket gets. It is how a soft
//!   stop can finish the requests of a connection once the listener's socket
//!   is closed, and how the port of a peer which left is learned of.
//! - **A connection**: a task on the thread which read its first datagram. It
//!   alone drives the transport. The connection, its streams and its HTTP/3
//!   state are shared only with the tasks of its requests, which run on the
//!   same thread ([`conn::Link`]).
//! - **A datagram**: whatever thread reads it looks its destination
//!   connection ID up in the table of the process and puts it into the inbox
//!   of the connection's task. The inbox is bounded; a full one drops, as a
//!   full ring does in C.
//! - **What wakes a connection**: a datagram in its inbox or on its socket;
//!   its timer (loss detection, acknowledgements, idle and handshake, the
//!   timeouts of the mux, pacing); the application, through
//!   [`conn::Conn::wake`], when a request's task has written, read or left;
//!   the state of the process.

pub(crate) mod backend;
mod conn;
pub(crate) use conn::elasticity;
mod host;
mod hq;
mod pass;
pub(crate) mod qmux;
mod rules;
mod stats;
pub(crate) use stats::Totals;
pub(crate) mod show;
mod shown;
mod stream;
mod streams;

pub(crate) use conn::Link;

use crate::session::MuxFacts;
use crate::watchdog::watched;
use hap_sample::ConnInfo;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroI32;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::task::{Poll, Waker};

use hap_config::global::Global;
use hap_core::freq::FreqCtr;
use hap_net::{Datagrams, Receiver};
use hap_quic::connection::accept::{self, Decision, Load};
use hap_quic::recovery::TxMemory;
use hap_quic::{Cid, ClusterSecret};
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};
use tokio::task::{spawn_local, yield_now};

use crate::Owner;
use crate::listener::{self, Socket};
use crate::runtime::{Shared, State, ThreadInfo};
use crate::trace::quic::transport;

/// The longest datagram which is read; what does not fit is cut off
/// (`QUIC_MAX_UDP_PAYLOAD_SIZE`).
const DATAGRAM_LIMIT: usize = 2048;
/// The datagrams which may wait for one connection. C shares a ring of
/// `tune.bufsize` times a constant among all of a thread's connections.
const INBOX: usize = 256;
/// The datagrams read from a connection's own socket before the rest of the
/// thread gets its turn. C reads such a socket until it is empty.
const OWN_BURST: usize = 200;

/// A datagram on its way to its connection.
#[derive(Debug)]
struct Datagram {
    bytes: Vec<u8>,
    from: SocketAddr,
}

/// The connection IDs of the process and the inboxes of their connections.
type Table = Mutex<HashMap<Cid, mpsc::Sender<Datagram>>>;

/// What one listening socket counts, over all threads.
#[derive(Debug, Default)]
struct Listening {
    /// Connections whose handshake is not complete (`quic_curr_handshake`).
    handshakes: AtomicU32,
    /// Connections which have not been accepted yet (`quic_curr_accept`).
    unaccepted: AtomicU32,
    /// `tune.quic.fe.sec.stateless-reset-rate`
    resets: Mutex<FreqCtr>,
}

/// What all threads share of QUIC.
#[derive(Debug)]
pub(crate) struct Quic {
    table: Table,
    /// `cluster-secret`, or one of this process.
    secret: ClusterSecret,
    /// What the first connection ID of a client is derived with.
    boot_seed: [u8; 20],
    listening: Mutex<HashMap<usize, Arc<Listening>>>,
    /// What each side of each proxy counts, and whether it is the backend's.
    totals: Mutex<HashMap<(usize, bool), Arc<Totals>>>,
    /// Streams beyond the first, per thread group
    /// (`committed_extra_streams`).
    committed: Mutex<HashMap<usize, Arc<AtomicU32>>>,
    /// Bytes of the congestion windows of all connections.
    tx_memory: Arc<AtomicU64>,
    /// The connections `show quic` names.
    pub(crate) listed: show::Registry,
}

impl Quic {
    pub(crate) fn new(global: &Global) -> Quic {
        let mut secret = [0; 16];
        let mut boot_seed = [0; 20];
        // Without randomness there are no secrets to be had; the handshakes
        // would fail on their own.
        if !hap_tls::connection::random_bytes(&mut secret)
            || !hap_tls::connection::random_bytes(&mut boot_seed)
        {
            eprintln!("Cannot get random bytes");
            std::process::exit(1);
        }
        let secret = match &global.cluster_secret {
            Some(text) => ClusterSecret::from_configured(text),
            None => ClusterSecret::from_random(secret),
        };
        Quic {
            table: Table::default(),
            secret,
            boot_seed,
            listening: Mutex::default(),
            totals: Mutex::default(),
            committed: Mutex::default(),
            tx_memory: Arc::default(),
            listed: show::Registry::default(),
        }
    }

    fn listening(&self, socket: usize) -> Arc<Listening> {
        self.listening.lock().entry(socket).or_default().clone()
    }

    /// `clear counters`
    pub(crate) fn clear_counters(&self) {
        for totals in self.totals.lock().values() {
            totals.clear();
        }
    }

    pub(crate) fn totals(&self, proxy: usize, back: bool) -> Arc<Totals> {
        self.totals.lock().entry((proxy, back)).or_default().clone()
    }

    pub(crate) fn committed(&self, group: usize) -> Arc<AtomicU32> {
        self.committed.lock().entry(group).or_default().clone()
    }
}

/// Waits for the process's state to change. `false` once it cannot any more.
/// The receiver is handed back, so that one future serves until a change.
async fn next_change(mut state: watch::Receiver<State>) -> (watch::Receiver<State>, bool) {
    let alive = state.changed().await.is_ok();
    (state, alive)
}

/// What [`tokio::sync::Notify`] does, for the one task of a connection and
/// those of its requests, which share its thread: telling it and waiting for it
/// take no lock and no list of waiters.
#[derive(Default)]
pub(crate) struct Wake {
    told: Cell<bool>,
    waiter: Cell<Option<Waker>>,
}

impl Wake {
    pub(crate) fn notify_one(&self) {
        if !self.told.replace(true)
            && let Some(waiter) = self.waiter.take()
        {
            waiter.wake();
        }
    }

    /// Forgets what was told: the caller is about to look.
    pub(crate) fn clear(&self) {
        self.told.set(false);
    }

    /// Waits until told; at once if that happened since the last wait.
    pub(crate) fn notified(&self) -> impl Future<Output = ()> + '_ {
        std::future::poll_fn(|cx| {
            if self.told.replace(false) {
                return Poll::Ready(());
            }
            let waiter = match self.waiter.take() {
                Some(waiter) if waiter.will_wake(cx.waker()) => waiter,
                _ => cx.waker().clone(),
            };
            self.waiter.set(Some(waiter));
            Poll::Pending
        })
    }
}

/// The memory counter of the calling thread's congestion windows.
fn tx_memory(shared: &Shared) -> Rc<TxMemory> {
    thread_local! {
        static MEMORY: OnceCell<Rc<TxMemory>> = const { OnceCell::new() };
    }
    MEMORY.with(|memory| {
        memory
            .get_or_init(|| {
                let total = shared.quic.tx_memory.clone();
                Rc::new(TxMemory::new(total, shared.global.quic.mem_tx_max))
            })
            .clone()
    })
}

/// What the reader of a listener works with.
struct Listener {
    shared: Arc<Shared>,
    thread: ThreadInfo,
    socket: Socket,
    proxy: usize,
    bind: usize,
    /// The listener's socket, until it stops.
    datagrams: RefCell<Option<Rc<Datagrams>>>,
    /// The port it is bound to.
    port: u16,
    listening: Arc<Listening>,
    frontend: Arc<Totals>,
    /// The address the socket is bound to.
    address: Option<IpAddr>,
}

/// The datagrams of the listeners which are read or taken in before the rest of
/// the thread gets its turn: `tune.maxpollevents`, 200 unless it is above zero.
/// C: quic_lstnr_sock_fd_iocb, quic_lstnr_dghdlr
fn burst(max_poll_events: Option<NonZeroI32>) -> usize {
    max_poll_events
        .and_then(|n| usize::try_from(n.get()).ok())
        .unwrap_or(200)
}

/// Reads the datagrams of `receiver` until the soft stop.
pub(crate) async fn listen(
    shared: Arc<Shared>,
    thread: ThreadInfo,
    socket: Socket,
    receiver: Receiver,
) {
    let Owner::Frontend { proxy, bind } = socket.owner else {
        return;
    };
    let datagrams = match receiver.datagrams() {
        Ok(datagrams) => Rc::new(datagrams),
        Err(error) => {
            // Without it the process would look alive and serve nothing.
            eprintln!("Cannot register a listener: {error}");
            std::process::exit(1);
        }
    };
    let listener = Rc::new(Listener {
        port: datagrams.port(),
        listening: shared.quic.listening(socket.place()),
        frontend: shared.quic.totals(proxy, false),
        address: receiver.endpoint().address.ip(),
        shared,
        thread,
        socket,
        proxy,
        bind,
        datagrams: RefCell::new(Some(datagrams.clone())),
    });
    let mut state = listener.shared.state.subscribe();
    let burst = burst(listener.shared.global.no_effect.max_poll_events);
    let mut buffer = [0; DATAGRAM_LIMIT];
    loop {
        if *state.borrow_and_update() == State::Stopping {
            // The port is left to who binds it next; connections which have
            // a socket of their own go on.
            listener.datagrams.replace(None);
            return;
        }
        tokio::select! {
            readable = datagrams.readable() => {
                if readable.is_err() {
                    // The runtime is going away.
                    return;
                }
            }
            _ = state.changed() => continue,
        }
        for _ in 0..burst {
            match datagrams.try_receive(&mut buffer) {
                Ok(Some(got)) => {
                    let bytes = &buffer[..got.length];
                    listener.datagram(bytes, got.from, got.to.or(listener.address));
                }
                // An error of an earlier send, which C does not look at.
                Ok(None) | Err(_) => break,
            }
        }
        yield_now().await;
    }
}

impl Listener {
    /// Sends the datagram where it belongs (`quic_lstnr_dgram_dispatch()`,
    /// `quic_rx_pkt_retrieve_conn()`).
    fn datagram(self: &Rc<Self>, bytes: &[u8], from: SocketAddr, to: Option<IpAddr>) {
        let quic = &self.shared.quic;
        // `port_is_restricted()`
        if (1..1024).contains(&from.port()) && !self.shared.global.privileged_ports_quic {
            return;
        }
        let Some(dcid) = hap_quic::packet::datagram_dcid(bytes) else {
            return;
        };
        {
            let table = quic.table.lock();
            let known = table.get(&dcid).or_else(|| {
                // Initial and 0-RTT packets name the ID the client chose,
                // until it has ours.
                let long = bytes.first().is_some_and(|b| b & 0x80 != 0);
                let derived = long.then(|| Cid::derive(&dcid, from, &quic.boot_seed))??;
                table.get(&derived)
            });
            if let Some(inbox) = known {
                self.deliver(inbox, bytes, from);
                return;
            }
        }
        let global = &self.shared.global.quic;
        let line = &self.shared.proxies[self.proxy].binds[self.bind];
        let threads = self.shared.threads.max(1);
        let listener = accept::Listener {
            force_retry: line.quic.force_retry,
            retry_threshold: global.retry_threshold,
            max_queued: self.backlog() / 2,
            reset_rate: global.stateless_reset_rate.div_ceil(threads),
        };
        let load = Load {
            handshakes: self.listening.handshakes.load(Ordering::Relaxed),
            unaccepted: self.listening.unaccepted.load(Ordering::Relaxed),
            half_open: self.frontend.half_open.load(Ordering::Relaxed),
        };
        let now = self.shared.clock.now() as u32;
        let wall = wall_seconds();
        let arrival = rules::Arrival {
            proxy: self.proxy,
            bind: self.bind,
            socket: self.socket.place(),
            thread: self.thread,
            source: from,
            destination: to.map(|ip| SocketAddr::new(ip, self.port)),
        };
        let mut tally = accept::Tally::default();
        let decision = accept::accept(
            bytes,
            from,
            &listener,
            load,
            &quic.secret,
            |initial| {
                if transport::on(&self.shared) {
                    transport::initial(&self.shared, initial.version, !initial.bare);
                }
                let verdict = rules::run(&self.shared, &arrival);
                if verdict == accept::Verdict::Drop && transport::on(&self.shared) {
                    let origin = conn::Origin::client(self.proxy, self.socket.place(), true);
                    let ids = origin.tracing(&self.shared).ids();
                    transport::dropped_by_rules(&self.shared, ids, initial.version);
                }
                verdict
            },
            &mut self.listening.resets.lock(),
            now,
            wall,
            &mut |out| {
                hap_tls::connection::random_bytes(out);
            },
            &mut tally,
        );
        if let Some((version, why)) = tally.token_error
            && transport::on(&self.shared)
        {
            transport::initial(&self.shared, version, true);
            transport::token_refused(&self.shared, why);
        }
        if (tally.retry_sent || tally.reset_sent) && transport::on(&self.shared) {
            // A short header has no version.
            let version = match bytes {
                [first, a, b, c, d, ..] if first & 0x80 != 0 => {
                    u32::from_be_bytes([*a, *b, *c, *d])
                }
                _ => 0,
            };
            transport::answered(&self.shared, tally.retry_sent, version);
        }
        if let Decision::Send(answer) = &decision {
            // Lost if there is no room, and then not counted as sent.
            let datagrams = self.datagrams.borrow();
            if !datagrams
                .as_ref()
                .is_some_and(|d| d.try_send(answer, from, to).is_ok())
            {
                if transport::on(&self.shared) {
                    transport::answer_lost(&self.shared, tally.retry_sent, tally.reset_sent);
                }
                tally.reset_sent = Default::default();
                tally.retry_sent = Default::default();
            }
            if tally.reset_sent && transport::on(&self.shared) {
                transport::reset_sent(&self.shared, bytes);
            }
        }
        if tally.dropped && transport::on(&self.shared) {
            transport::bad_header(&self.shared, bytes);
        }
        self.count(tally);
        if let Decision::Connect(initial) = decision {
            self.connect(initial, bytes, from, to);
        }
    }

    /// Adds what came of a datagram to the frontend's counters.
    fn count(&self, tally: accept::Tally) {
        for (at, what) in [
            (stats::column::DROPPED_PACKET, tally.dropped),
            (stats::column::TOO_SHORT_DATAGRAM, tally.short_initial),
            (stats::column::RETRY_SENT, tally.retry_sent),
            (stats::column::RETRY_VALIDATED, tally.retry_validated),
            (stats::column::RETRY_ERROR, tally.retry_error),
            (stats::column::STATELESS_RESET, tally.reset_sent),
        ] {
            self.frontend.add(at, u64::from(what));
        }
    }

    /// The backlog of the `bind` line.
    fn backlog(&self) -> u32 {
        let proxy = &self.shared.proxies[self.proxy];
        let line = &proxy.binds[self.bind];
        let own = self.shared.frontend_limit(self.proxy);
        hap_net::listener_backlog(line.backlog, proxy.backlog, line.max_conn, own)
    }

    fn deliver(&self, inbox: &mpsc::Sender<Datagram>, bytes: &[u8], from: SocketAddr) {
        let datagram = Datagram {
            bytes: bytes.to_vec(),
            from,
        };
        if inbox.try_send(datagram).is_err() {
            self.frontend.add(stats::column::RXBUF_FULL, 1);
        }
    }

    /// Makes a connection for the first datagram of a client
    /// (`qc_new_conn()`).
    fn connect(
        self: &Rc<Self>,
        initial: accept::Initial,
        bytes: &[u8],
        from: SocketAddr,
        to: Option<IpAddr>,
    ) {
        let quic = &self.shared.quic;
        // Nothing new comes to a listener which stops.
        if self.datagrams.borrow().is_none() {
            return;
        }
        // Both limits drop the datagram: the client sends it again.
        let tls = match self.shared.tls.connections.take() {
            Some(permit) => permit,
            None => return,
        };
        let Some(process) = listener::reserve(&self.shared) else {
            return;
        };
        let Some(cid) = Cid::derive(&initial.dcid, from, &quic.boot_seed) else {
            return;
        };
        let (inbox, received) = mpsc::channel(INBOX);
        {
            let mut table = quic.table.lock();
            // Another thread may have been first.
            if let Some(known) = table.get(&cid) {
                self.deliver(known, bytes, from);
                return;
            }
            self.deliver(&inbox, bytes, from);
            table.insert(cid, inbox.clone());
        }
        let destination = to.map(|ip| SocketAddr::new(ip, self.port));
        spawn_local(watched(crate::clock::fresh(conn::run(
            conn::New {
                shared: self.shared.clone(),
                thread: self.thread,
                socket: self.socket.clone(),
                proxy: self.proxy,
                bind: self.bind,
                reader: self.clone(),
                listening: self.listening.clone(),
                frontend: self.frontend.clone(),
                initial,
                cid,
                peer: from,
                destination,
                inbox,
                origin: conn::Origin::client(self.proxy, self.socket.place(), true),
            },
            process,
            tls,
            received,
        ))));
    }
}

/// The wall clock in seconds, for tokens.
fn wall_seconds() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

/// What the fetches ask of a client's connection and of its stream `id`,
/// unless it is being worked on (`qmux_ctl`, `qmux_sctl`).
pub(crate) fn facts(link: &Link, id: u64) -> Option<MuxFacts> {
    let conn = link.try_borrow().ok()?;
    let app = conn.app.as_ref();
    Some(MuxFacts {
        http: Some(conn.quic.http_major()),
        id: i64::try_from(id).unwrap_or(i64::MAX),
        abort: app.and_then(|a| a.streams.get(&id)).and_then(|s| s.abort),
        streams: app.map_or(0, |a| a.attached as u32),
        limit: u32::try_from(conn.quic.streams_ref().bidi_window()).unwrap_or(u32::MAX),
    })
}

/// What `TCP_INFO` would say of a client's QUIC connection (`quic_get_info`).
pub(crate) fn info(link: &Link, what: ConnInfo) -> Option<Option<i64>> {
    let Ok(mut conn) = link.try_borrow_mut() else {
        return Some(None);
    };
    match &mut conn.quic {
        qmux::Wire::Quic(quic) => Some(figure(quic.recovery(), what)),
        // TCP knows the path.
        qmux::Wire::Qmux(_) => None,
    }
}

/// Those figures taken where there is no link to ask: the rules of a QUIC
/// connection run before its streams have one.
#[derive(Clone, Copy)]
pub(crate) struct Figures([Option<i64>; 4]);

const FIGURES: [ConnInfo; 4] = [
    ConnInfo::Rtt,
    ConnInfo::RttVar,
    ConnInfo::Lost,
    ConnInfo::Reordering,
];

impl Figures {
    pub(crate) fn of<F>(recovery: &hap_quic::recovery::Recovery<F>) -> Figures {
        Figures(FIGURES.map(|what| figure(recovery, what)))
    }

    pub(crate) fn get(&self, what: ConnInfo) -> Option<i64> {
        let at = FIGURES.iter().position(|&of| of == what)?;
        self.0[at]
    }
}

/// The figures of a path which C has, both times in microseconds.
pub(crate) fn figure<F>(recovery: &hap_quic::recovery::Recovery<F>, what: ConnInfo) -> Option<i64> {
    let value = match what {
        ConnInfo::Rtt => u64::from(recovery.rtt().smoothed) * 1000,
        ConnInfo::RttVar => u64::from(recovery.rtt().variation) * 1000,
        ConnInfo::Lost => recovery.lost_packets(),
        ConnInfo::Reordering => recovery.reordered_packets(),
        _ => return None,
    };
    i64::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_datagrams_of_a_turn() {
        let n = NonZeroI32::new;
        assert_eq!(burst(None), 200);
        assert_eq!(burst(n(-1)), 200);
        assert_eq!(burst(n(1)), 1);
        assert_eq!(burst(n(1_000_000)), 1_000_000);
    }
}
