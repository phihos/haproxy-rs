// Many transfers with every byte checked, and a report of each which makes no progress. Used by stall.py (rustc -O).
// serve PORT: the origin. GET /gK/d/ID/N answers N bytes; POST /gK/u/ID/N reads N bytes, checks them and answers
//   "ok"; POST /gK/x/ID/N reads N bytes and then answers N. `?p=MS` makes the origin stop reading a body half way.
// relay PORT TO LOSS% REORDER% SEED: UDP relay which drops datagrams, and holds some back until the next one (or 10 ms).
// run PORT SECONDS SEED CONNS STREAMS STALL_S SIZES KINDS PAUSE% CUT%: CONNS*STREAMS HTTP/1 clients of the gateway.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PERIOD: usize = 1 << 22;

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn chance(&mut self, percent: f64) -> bool {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64) * 100.0 < percent
    }
}

fn pattern() -> Vec<u8> {
    let mut r = Rng::new(7);
    (0..PERIOD).map(|_| (r.next() >> 24) as u8).collect()
}

/// The piece of the body of transfer `id` which begins at `at`.
fn body(p: &[u8], id: u64, at: usize, max: usize) -> &[u8] {
    let from = (id as usize * 7919 + at) % PERIOD;
    &p[from..from + max.min(PERIOD - from)]
}

/// Whether `data` is what the body has at `at`; `Err` with the first wrong offset.
fn check(p: &[u8], id: u64, mut at: usize, mut data: &[u8]) -> Result<(), usize> {
    while !data.is_empty() {
        let want = body(p, id, at, data.len());
        if data[..want.len()] != *want {
            return Err(at + want.iter().zip(data).take_while(|(a, b)| a == b).count());
        }
        at += want.len();
        data = &data[want.len()..];
    }
    Ok(())
}

fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn send_body(c: &mut TcpStream, p: &[u8], id: u64, n: usize, mut moved: impl FnMut(usize)) -> std::io::Result<()> {
    let mut at = 0;
    while at < n {
        let piece = body(p, id, at, (n - at).min(65536));
        c.write_all(piece)?;
        at += piece.len();
        moved(at);
    }
    Ok(())
}

fn serve(port: u16) {
    let p = Arc::new(pattern());
    for c in TcpListener::bind(("127.0.0.1", port)).unwrap().incoming() {
        let mut c = c.unwrap();
        let p = p.clone();
        std::thread::Builder::new().stack_size(1 << 17).spawn(move || {
            let mut buf = Vec::new();
            let mut tmp = vec![0; 65536];
            loop {
                while let Some(end) = head_end(&buf) {
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    buf.drain(..end);
                    let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                    let part: Vec<&str> = path.split('/').collect();
                    if part.len() < 5 {
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
                        continue;
                    }
                    let (kind, id, n): (&str, u64, usize) = (part[2], part[3].parse().unwrap(), part[4].parse().unwrap());
                    let pause: u64 = query.strip_prefix("p=").and_then(|v| v.parse().ok()).unwrap_or(0);
                    if kind != "d" {
                        let mut at = 0;
                        let mut paused = pause == 0;
                        while at < n {
                            let have = if buf.is_empty() {
                                match c.read(&mut tmp) {
                                    Ok(0) | Err(_) => return,
                                    Ok(m) => buf.extend_from_slice(&tmp[..m]),
                                }
                                continue;
                            } else {
                                buf.len().min(n - at)
                            };
                            if let Err(bad) = check(&p, id, at, &buf[..have]) {
                                println!("ORIGIN BAD upload {path} at {bad}");
                                return;
                            }
                            buf.drain(..have);
                            at += have;
                            if !paused && at >= n / 2 {
                                paused = true;
                                std::thread::sleep(Duration::from_millis(pause));
                            }
                        }
                    }
                    if kind == "u" {
                        if c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").is_err() {
                            return;
                        }
                    } else {
                        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n");
                        if c.write_all(head.as_bytes()).is_err() || send_body(&mut c, &p, id, n, |_| ()).is_err() {
                            return;
                        }
                    }
                }
                match c.read(&mut tmp) {
                    Ok(0) | Err(_) => return,
                    Ok(m) => buf.extend_from_slice(&tmp[..m]),
                }
            }
        }).unwrap();
    }
}

/// What a direction of the relay does with a datagram.
struct Path {
    rng: Rng,
    loss: f64,
    reorder: f64,
    held: Option<(Vec<u8>, Instant)>,
}

impl Path {
    fn pass(&mut self, data: &[u8], send: &dyn Fn(&[u8])) {
        if self.rng.chance(self.loss) {
            return;
        }
        if self.held.is_none() && self.rng.chance(self.reorder) {
            self.held = Some((data.to_vec(), Instant::now()));
            return;
        }
        send(data);
        if let Some((d, _)) = self.held.take() {
            send(&d);
        }
    }
    fn tick(&mut self, send: &dyn Fn(&[u8])) {
        if self.held.as_ref().is_some_and(|(_, t)| t.elapsed() > Duration::from_millis(10)) {
            send(&self.held.take().unwrap().0);
        }
    }
}

fn relay(port: u16, to: u16, loss: f64, reorder: f64, seed: u64) {
    let front = Arc::new(UdpSocket::bind(("127.0.0.1", port)).unwrap());
    let mut backs: Vec<(SocketAddr, Arc<UdpSocket>, Path)> = Vec::new();
    front.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    let mut buf = vec![0u8; 65536];
    loop {
        let got = front.recv_from(&mut buf);
        for (_, back, path) in &mut backs {
            path.tick(&|d| drop(back.send(d)));
        }
        let Ok((n, from)) = got else { continue };
        let i = backs.iter().position(|b| b.0 == from).unwrap_or_else(|| {
            let back = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).unwrap());
            back.connect(("127.0.0.1", to)).unwrap();
            back.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
            let (reader, front) = (back.clone(), front.clone());
            let mut path = Path { rng: Rng::new(seed * 31 + backs.len() as u64 * 2), loss, reorder, held: None };
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                loop {
                    let send = |d: &[u8]| drop(front.send_to(d, from));
                    if let Ok(n) = reader.recv(&mut buf) {
                        path.pass(&buf[..n], &send);
                    }
                    path.tick(&send);
                }
            });
            let path = Path { rng: Rng::new(seed * 31 + backs.len() as u64 * 2 + 1), loss, reorder, held: None };
            backs.push((from, back, path));
            backs.len() - 1
        });
        let (_, back, path) = &mut backs[i];
        path.pass(&buf[..n], &|d| drop(back.send(d)));
    }
}

/// What a client is doing, for the watchdog.
#[derive(Clone)]
struct Now {
    what: String,
    phase: &'static str,
    at: usize,
    moved: Instant,
    /// The client or the origin holds it on purpose until then.
    held: Instant,
    reported: bool,
    busy: bool,
}

fn run(a: &[String]) {
    let port: u16 = a[0].parse().unwrap();
    let seconds: f64 = a[1].parse().unwrap();
    let seed: u64 = a[2].parse().unwrap();
    let conns: usize = a[3].parse().unwrap();
    let streams: usize = a[4].parse().unwrap();
    let stall: f64 = a[5].parse().unwrap();
    let sizes: Arc<Vec<usize>> = Arc::new(a[6].split(',').map(|s| s.parse().unwrap()).collect());
    let kinds: Arc<Vec<u8>> = Arc::new(a[7].bytes().collect());
    let pause: f64 = a[8].parse().unwrap();
    let cut: f64 = a[9].parse().unwrap();
    let p = Arc::new(pattern());
    let start = Instant::now();
    let end = start + Duration::from_secs_f64(seconds);
    let done: Arc<Mutex<std::collections::BTreeMap<String, u64>>> = Arc::default();
    let bytes = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let idle = Instant::now();
    let states: Vec<Arc<Mutex<Now>>> = (0..conns * streams)
        .map(|_| Arc::new(Mutex::new(Now { what: String::new(), phase: "", at: 0, moved: idle, held: idle, reported: false, busy: false })))
        .collect();
    let threads: Vec<_> = states.iter().enumerate().map(|(w, state)| {
        let (state, sizes, kinds, p, done, bytes, failed) = (state.clone(), sizes.clone(), kinds.clone(), p.clone(), done.clone(), bytes.clone(), failed.clone());
        std::thread::Builder::new().stack_size(1 << 17).spawn(move || {
            let mut rng = Rng::new(seed * 1009 + w as u64);
            let group = w % conns;
            let mut conn: Option<TcpStream> = None;
            let mut buf = vec![0u8; 1 << 16];
            let mut count = 0u64;
            while Instant::now() < end {
                count += 1;
                let id = (w as u64) << 20 | count;
                let n = sizes[rng.next() as usize % sizes.len()];
                let kind = kinds[rng.next() as usize % kinds.len()] as char;
                // Who waits, where and how long.
                let (mut wait_client, mut wait_origin, mut at_cut) = (0, 0, usize::MAX);
                if rng.chance(pause) {
                    let ms = 500 + rng.next() % 5000;
                    if kind == 'u' || (kind == 'x' && rng.chance(50.0)) { wait_origin = ms } else { wait_client = ms }
                }
                if rng.chance(cut) {
                    at_cut = rng.next() as usize % (n + 1);
                }
                let what = format!("/g{group}/{kind}/{id}/{n}");
                {
                    let mut s = state.lock().unwrap();
                    let now = Instant::now();
                    let held = if wait_origin > 0 { now + Duration::from_millis(wait_origin) } else { idle };
                    *s = Now { what: what.clone(), phase: "connect", at: 0, moved: now, held, reported: false, busy: true };
                }
                let moved = |phase: &'static str, at: usize| {
                    let mut s = state.lock().unwrap();
                    (s.phase, s.at, s.moved) = (phase, at, Instant::now());
                };
                let result: Result<bool, String> = (|| {
                    let c = match &mut conn {
                        Some(c) => c,
                        None => {
                            let c = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect {e}"))?;
                            c.set_read_timeout(Some(Duration::from_secs(40))).unwrap();
                            c.set_write_timeout(Some(Duration::from_secs(40))).unwrap();
                            conn.insert(c)
                        }
                    };
                    let query = if wait_origin > 0 { format!("?p={wait_origin}") } else { String::new() };
                    let head = if kind == 'd' {
                        format!("GET {what}{query} HTTP/1.1\r\nhost: a.example\r\n\r\n")
                    } else {
                        format!("POST {what}{query} HTTP/1.1\r\nhost: a.example\r\ncontent-length: {n}\r\n\r\n")
                    };
                    moved("send head", 0);
                    c.write_all(head.as_bytes()).map_err(|e| format!("send head {e}"))?;
                    if kind != 'd' {
                        let send = n.min(at_cut);
                        send_body(c, &p, id, send, |at| moved("send", at)).map_err(|e| format!("send {e}"))?;
                        if at_cut < n {
                            return Ok(false);
                        }
                    }
                    moved("head", 0);
                    let mut got = 0;
                    let head_len = loop {
                        match c.read(&mut buf[got..]) {
                            Ok(0) => return Err("closed before head".into()),
                            Err(e) => return Err(format!("read head {e}")),
                            Ok(m) => got += m,
                        }
                        if let Some(e) = head_end(&buf[..got]) { break e; }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_len]).to_ascii_lowercase();
                    if !head.starts_with("http/1.1 200") {
                        return Err(format!("status {:?}", head.lines().next()));
                    }
                    let want = if kind == 'u' { 2 } else { n };
                    if !head.contains(&format!("content-length: {want}\r\n")) {
                        return Err(format!("length in {head:?}"));
                    }
                    let mut at = 0;
                    let mut first = head_len..got;
                    let pause_at = if wait_client > 0 { rng.next() as usize % (want + 1) } else { usize::MAX };
                    loop {
                        let data = &buf[first.clone()];
                        if kind == 'u' {
                            if data != &b"ok"[at..(at + data.len()).min(2)] { return Err("wrong answer".into()); }
                        } else if let Err(bad) = check(&p, id, at, data) {
                            return Err(format!("wrong byte at {bad}"));
                        }
                        at += data.len();
                        moved("body", at);
                        if at >= at_cut && at < want {
                            return Ok(false);
                        }
                        if at >= pause_at && wait_client > 0 {
                            state.lock().unwrap().held = Instant::now() + Duration::from_millis(wait_client);
                            std::thread::sleep(Duration::from_millis(wait_client));
                            wait_client = 0;
                            moved("body", at);
                        }
                        if at >= want { break; }
                        match c.read(&mut buf) {
                            Ok(0) => return Err(format!("cut short at {at} of {want}")),
                            Err(e) => return Err(format!("read at {at} of {want}: {e}")),
                            Ok(m) => first = 0..m,
                        }
                    }
                    if at > want { return Err(format!("{at} bytes where {want}")); }
                    Ok(true)
                })();
                state.lock().unwrap().busy = false;
                match result {
                    Ok(true) => {
                        *done.lock().unwrap().entry(format!("{kind} {n}")).or_default() += 1;
                        bytes.fetch_add(n as u64, Relaxed);
                    }
                    Ok(false) => {
                        *done.lock().unwrap().entry("cut by us".into()).or_default() += 1;
                        conn = None;
                    }
                    Err(e) => {
                        failed.fetch_add(1, Relaxed);
                        println!("FAIL {:.1} {what} {e}", start.elapsed().as_secs_f64());
                        conn = None;
                    }
                }
            }
        }).unwrap()
    }).collect();
    // Until when a connection was last held: nothing before that counts.
    let mut until = vec![idle; conns];
    while threads.iter().any(|t| !t.is_finished()) {
        std::thread::sleep(Duration::from_millis(100));
        let now = Instant::now();
        let all: Vec<Now> = states.iter().map(|s| s.lock().unwrap().clone()).collect();
        // A connection one of whose streams is held may stop the others: its window.
        for (w, s) in all.iter().enumerate() {
            if s.busy && s.held > idle {
                until[w % conns] = until[w % conns].max(s.held.min(now + Duration::from_secs(10)));
            }
        }
        for (w, s) in all.iter().enumerate() {
            let since = now.saturating_duration_since(s.moved.max(until[w % conns])).as_secs_f64();
            if s.busy && !s.reported && since > stall {
                println!("STALL {:.1} {} in {} at {} for {since:.1}s", start.elapsed().as_secs_f64(), s.what, s.phase, s.at);
                states[w].lock().unwrap().reported = true;
            }
        }
    }
    let done = done.lock().unwrap();
    let total: u64 = done.values().sum();
    println!("DONE {total} transfers, {} MB, {} failed, {:.0}s; {done:?}", bytes.load(Relaxed) / 1_000_000, failed.load(Relaxed), start.elapsed().as_secs_f64());
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "serve" => serve(a[2].parse().unwrap()),
        "relay" => relay(a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap()),
        _ => run(&a[2..]),
    }
}
