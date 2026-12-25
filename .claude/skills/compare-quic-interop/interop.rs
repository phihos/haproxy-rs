//! Our two ends against the reference over UDP: see SKILL.md.
//! Copy to crates/hap-quic/src/connection/tests/interop.rs and do not commit it there.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use super::pair::*;
use super::super::accept::{Decision, Listener, Load, Verdict, accept};
use super::*;
use crate::recovery::Time;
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

fn show(c: &mut Connection<TestStreams, TestHost>, events: &[Event]) {
    let got = c.streams().received_len();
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
    let params = Connection::<TestStreams, TestHost>::client_parameters(&local, cid, version).expect("params");
    let tls = rustls::quic::ClientConnection::new(client_tls(b"h3"), version.tls(), ServerName::try_from("a.example").expect("name"), params).expect("client");
    let host = TestHost::new(env("SEED", 1) as u64 + 3);
    let mut c = Connection::connect(&config(&secret, &memory), &local, Connect { version, cid, peer, token, tls }, host, TestStreams::default(), clock(start));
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
        net.socket.set_read_timeout(Some(Duration::from_millis(5))).expect("timeout");
        if let Ok((n, from)) = net.socket.recv_from(&mut buf) {
            if !net.lose() {
                c.receive(&buf[..n], from, clock(start));
            }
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
    let mut c: Option<(Connection<TestStreams, TestHost>, SocketAddr)> = None;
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
                        let decision = accept(datagram, from, &listener, Load::default(), &secret, |_| Verdict::Accept, &mut resets, clock(start).ms, 1_000_000, &mut |o| random(&mut seed, o));
                        eprintln!("datagram {n} from {from}: {}", match &decision { Decision::Send(d) => format!("send {} {:02x}", d.len(), d[0]), d => format!("{d:?}") });
                        match decision {
                            Decision::Send(d) => { net.socket.send_to(&d, from).expect("send"); }
                            Decision::Connect(i) if c.is_none() => {
                                let cid = Cid::derive(&i.dcid, from, &[3; 20]).expect("cid");
                                let mut new = Connection::accept(&config(&secret, &memory), &local_parameters(Side::Server), Accept { version: i.version, dcid: i.dcid, scid: i.scid, cid, retry_original: i.retry_original, validated: i.validated, peer: from }, TestHost::new(77).alpn(b"h3"), TestStreams::default(), clock(start));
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
