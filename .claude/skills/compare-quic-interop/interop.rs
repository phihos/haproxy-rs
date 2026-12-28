//! Our two ends against the reference over UDP: see SKILL.md.
//! Copy to crates/hap-quic/src/connection/tests/interop.rs and do not commit it there.

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use super::pair::*;
use super::super::accept::{Decision, Listener, Load, Verdict, accept};
use super::*;
use crate::frame::Frame;
use crate::recovery::Time;
use crate::streams::{self, Event as StreamEvent, Mux};
use hap_core::freq::FreqCtr;
use rustls::pki_types::ServerName;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

fn env(name: &str, or: u32) -> u32 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(or)
}

fn clock(start: Instant) -> Time {
    let ns = start.elapsed().as_nanos() as u64 + 1_000_000_000;
    Time { ms: (ns / 1_000_000) as u32, ns }
}

fn config<'a>(secret: &'a ClusterSecret, memory: &'a Rc<TxMemory>) -> Config<'a> {
    Config { recovery: settings(), secret, max_frame_loss: 10, bufsize: 16384, handshake_timeout: 5000, memory }
}

struct Net {
    socket: UdpSocket,
    seed: u64,
    /// Percent.
    loss: u32,
}

impl Net {
    fn lose(&mut self) -> bool {
        let mut b = [0; 2];
        random(&mut self.seed, &mut b);
        u32::from(u16::from_le_bytes(b)) % 100 < self.loss
    }
}

/// One stream of `hq-interop` (HTTP/0.9 on a stream): what goes out and what
/// has come.
#[derive(Default)]
struct Exchange {
    out: Vec<u8>,
    written: usize,
    waiting: bool,
    finished: bool,
    got: usize,
    /// FNV-1a of what came; on a server the request line is not counted.
    hash: u64,
    line: bool,
    ended: bool,
}

/// The application: a client asks `REQUESTS` times for `/x`, with a body of
/// `UP` bytes; a server answers each request with `DOWN` bytes.
struct Hq {
    mux: Mux,
    side: Side,
    ready: bool,
    to_open: u32,
    open: BTreeMap<u64, Exchange>,
    done: Vec<(u64, usize, u64)>,
}

fn pattern(length: u32) -> impl Iterator<Item = u8> {
    (0..length).map(|i| (i * 31 % 251) as u8)
}

fn fnv(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
}

impl Hq {
    fn new(side: Side) -> Self {
        let settings = streams::Settings { bufsize: 16384, small: 1024, max_frame_loss: 10, max_total_streams: 0, elasticity: None };
        Self {
            mux: Mux::new(side, &local_parameters(side), settings),
            side,
            ready: false,
            to_open: if side == Side::Client { env("REQUESTS", 1) } else { 0 },
            open: BTreeMap::new(),
            done: Vec::new(),
        }
    }

    fn run(&mut self) {
        let server = self.side == Side::Server;
        while let Some(event) = self.mux.poll_event() {
            match event {
                // The control streams of HTTP/3 peers are left alone.
                StreamEvent::Opened(id) if server && id & 2 == 0 => {
                    self.mux.attach(id);
                    self.open.insert(id, Exchange { hash: 0xcbf2_9ce4_8422_2325, ..Default::default() });
                }
                StreamEvent::Writable(id) => {
                    if let Some(x) = self.open.get_mut(&id) {
                        x.waiting = false;
                    }
                }
                StreamEvent::Reset { id, code } | StreamEvent::StopSending { id, code } => {
                    eprintln!("stream {id} given up with {code}");
                }
                _ => {}
            }
        }
        while self.ready && self.to_open > 0 {
            let Ok(id) = self.mux.open(true) else { break };
            self.to_open -= 1;
            self.mux.attach(id);
            let mut out = b"GET /x\r\n".to_vec();
            out.extend(pattern(env("UP", 0)));
            self.open.insert(id, Exchange { out, line: true, hash: 0xcbf2_9ce4_8422_2325, ..Default::default() });
        }
        let ids: Vec<u64> = self.open.keys().copied().collect();
        for id in ids {
            let Some(x) = self.open.get_mut(&id) else { continue };
            while let Some((data, fin)) = self.mux.read(id) {
                let length = data.len();
                for &b in data {
                    if x.line {
                        x.got += 1;
                        x.hash = fnv(x.hash, b);
                    }
                    x.line |= b == b'\n';
                }
                if length == 0 {
                    if fin && !x.ended {
                        x.ended = true;
                        if server {
                            x.out = pattern(env("DOWN", 100)).collect();
                        }
                    }
                    break;
                }
                self.mux.consume(id, length);
            }
            if !x.finished && !x.waiting && (!server || x.ended) {
                x.written += self.mux.write(id, &x.out[x.written..], true);
                x.finished = x.written == x.out.len();
                x.waiting = !x.finished;
            }
            if x.finished && x.ended {
                self.done.push((id, x.got, x.hash));
                self.open.remove(&id);
                self.mux.detach(id);
            }
        }
        self.mux.process();
    }
}

impl Streams for Hq {
    fn wants_to_send_ends(&self) -> bool {
        false
    }
    fn fill_ends(&mut self, _: usize, _: &mut Vec<u8>, _: &mut Vec<Self::Record>) -> bool {
        false
    }
    type Record = streams::Record;

    fn congestion_window(&mut self, bytes: u64) {
        self.mux.set_window(bytes);
        self.run();
    }

    fn peer_parameters(&mut self, parameters: &TransportParameters) {
        self.mux.peer_parameters(parameters);
        self.ready = true;
    }

    fn receive(&mut self, frame: &Frame<'_>) -> Result<(), Refused> {
        let result = self.mux.receive(frame);
        self.run();
        result
    }

    fn has_lost(&self) -> bool {
        self.mux.has_lost()
    }

    fn fill_lost(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>) {
        self.mux.fill_lost(room, out, records);
    }

    fn wants_to_send(&self) -> bool {
        self.mux.wants_to_send()
    }

    fn fill(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>) {
        self.mux.fill(room, out, records);
        self.run();
    }

    fn resend(&mut self, record: &Self::Record, room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>) {
        self.mux.resend(record, room, out, records);
    }

    fn is_acked(&self, record: &Self::Record) -> bool {
        self.mux.is_acked(record)
    }

    fn acked(&mut self, record: Self::Record) {
        self.mux.acked(record);
        self.run();
    }

    fn lost(&mut self, record: Self::Record) -> bool {
        self.mux.lost(record)
    }
}

fn show(c: &mut Connection<Hq, TestHost>, events: &[Event]) {
    let hq = c.streams();
    let done = hq.done.len();
    let got: usize = hq.done.iter().map(|d| d.1).sum();
    let mut hashes: Vec<(usize, u64)> = hq.done.iter().map(|d| (d.1, d.2)).collect();
    hashes.dedup();
    eprintln!("streams done {done}, open {}, gaps {}; (bytes, hash) {hashes:x?}", hq.open.len(), hq.mux.gap_limit());
    eprintln!(
        "state {:?} phase {:?} version {:?} error {:?} stream bytes {got} events {:?}\ncounters {:?}\npeer {:?}",
        c.state(), c.phase(), c.version(), c.error(),
        events.iter().map(|e| match e { Event::NewToken(t) => format!("NewToken({})", t.len()), e => format!("{e:?}") }).collect::<Vec<_>>(),
        c.counters(), c.peer_parameters()
    );
}

fn run_client(token: Vec<u8>, port: u32) -> Vec<u8> {
    let start = Instant::now();
    let secret = ClusterSecret::from_configured(b"c");
    let memory = Rc::new(TxMemory::new(Arc::new(AtomicU64::new(0)), 0));
    let peer: SocketAddr = format!("127.0.0.1:{port}").parse().expect("peer");
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let mut net = Net { socket, seed: u64::from(env("SEED", 1)) * 2 + 1, loss: env("LOSS", 0) };
    let version = Version::V1;
    let local = local_parameters(Side::Client);
    let cid = Cid::random([9; 8]);
    let params = Connection::<Hq, TestHost>::client_parameters(&local, cid, version).expect("params");
    let tls = rustls::quic::ClientConnection::new(client_tls(b"hq-interop"), version.tls(), ServerName::try_from("a.example").expect("name"), params).expect("client");
    let host = TestHost::new(env("SEED", 1) as u64 + 3);
    let mut c = Connection::connect(&config(&secret, &memory), &local, Connect { version, cid, peer, token, tls, early: None }, host, Hq::new(Side::Client), clock(start));
    let mut events = Vec::new();
    let mut new_token = Vec::new();
    let mut closed = false;
    let mut buf = [0; 65536];
    while start.elapsed() < Duration::from_millis(u64::from(env("MS", 2000))) && c.phase() != Phase::Dead {
        for d in c.transmit(clock(start), 64) {
            if !net.lose() {
                net.socket.send_to(&d, peer).expect("send");
            }
        }
        while let Some(e) = c.poll_event() {
            if let Event::NewToken(t) = &e { new_token = t.clone(); }
            events.push(e);
        }
        // All that is there, or the kernel drops some.
        net.socket.set_read_timeout(Some(Duration::from_millis(5))).expect("timeout");
        for _ in 0..64 {
            let Ok((n, from)) = net.socket.recv_from(&mut buf) else { break };
            if !net.lose() {
                c.receive(&buf[..n], from, clock(start));
            }
            net.socket.set_read_timeout(Some(Duration::from_micros(100))).expect("timeout");
        }
        c.on_timeout(clock(start));
        if !closed && start.elapsed() > Duration::from_millis(u64::from(env("MS", 2000)) - 300) {
            closed = true;
            c.close(ConnectionError::application(0x100));
        }
    }
    show(&mut c, &events);
    new_token
}

#[test]
#[ignore]
fn interop_client() {
    let port = env("PORT", 18443);
    let token = run_client(Vec::new(), port);
    if env("AGAIN", 0) == 1 {
        eprintln!("--- with the token");
        run_client(token, port);
    }
}

#[test]
#[ignore]
fn interop_server() {
    let start = Instant::now();
    let secret = ClusterSecret::from_configured(b"s");
    let memory = Rc::new(TxMemory::new(Arc::new(AtomicU64::new(0)), 0));
    let socket = UdpSocket::bind(format!("127.0.0.1:{}", env("PORT", 18444))).expect("bind");
    let mut net = Net { socket, seed: u64::from(env("SEED", 1)) * 2 + 1, loss: env("LOSS", 0) };
    let mut c: Option<(Connection<Hq, TestHost>, SocketAddr)> = None;
    let mut events = Vec::new();
    let mut resets = FreqCtr::default();
    let mut buf = [0; 65536];
    let mut seed = 11;
    while start.elapsed() < Duration::from_millis(u64::from(env("MS", 4000))) {
        net.socket.set_read_timeout(Some(Duration::from_millis(5))).expect("timeout");
        if let Ok((n, from)) = net.socket.recv_from(&mut buf) {
            if !net.lose() {
                let datagram = &buf[..n];
                match &mut c {
                    Some((c, peer)) if *peer == from => c.receive(datagram, from, clock(start)),
                    _ => {
                        let listener = Listener { force_retry: env("RETRY", 0) == 1, retry_threshold: 100, max_queued: 100, reset_rate: 100 };
                        let decision = accept(datagram, from, &listener, Load::default(), &secret, |_| Verdict::Accept, &mut resets, clock(start).ms, 1_000_000, &mut |o| random(&mut seed, o), &mut Default::default());
                        eprintln!("datagram {n} from {from}: {}", match &decision { Decision::Send(d) => format!("send {} {:02x}", d.len(), d[0]), d => format!("{d:?}") });
                        match decision {
                            Decision::Send(d) => { net.socket.send_to(&d, from).expect("send"); }
                            Decision::Connect(i) => {
                                // The reference takes a new connection for another request.
                                if let Some((old, _)) = &mut c {
                                    show(old, &events);
                                    events.clear();
                                }
                                let cid = Cid::derive(&i.dcid, from, &[3; 20]).expect("cid");
                                let mut new = Connection::accept(&config(&secret, &memory), &local_parameters(Side::Server), Accept { version: i.version, dcid: i.dcid, scid: i.scid, cid, retry_original: i.retry_original, validated: i.validated, peer: from }, TestHost::new(77).alpn(b"hq-interop"), Hq::new(Side::Server), clock(start));
                                new.receive(datagram, from, clock(start));
                                c = Some((new, from));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some((c, peer)) = &mut c {
            c.on_timeout(clock(start));
            for d in c.transmit(clock(start), 64) {
                if !net.lose() {
                    net.socket.send_to(&d, *peer).expect("send");
                }
            }
            while let Some(e) = c.poll_event() {
                events.push(e);
            }
        }
    }
    match &mut c {
        Some((c, _)) => show(c, &events),
        None => eprintln!("no connection"),
    }
}
