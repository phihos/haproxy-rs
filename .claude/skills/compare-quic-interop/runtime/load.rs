// Load and origin for speed.py, which builds it with `rustc -O`.
// load PORT PATH CONNS REQUESTS RATE(0=closed): keep-alive HTTP/1 GETs (CLOSE=1: a connection each), one line of JSON.
// UP=bytes makes each request a POST with that body.
// serve PORT: GET /N (or an absolute URI ending in /N) answers N bytes; a request body is read first.
// relay PORT TO LOSS% SEED: UDP, dropping that share of the datagrams of each direction (cheap beside a Python relay).
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::collections::HashMap;
use std::time::{Duration, Instant};

fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn drops(state: &mut u64, loss: f64) -> bool {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    ((*state % 1_000_000) as f64) < loss * 10_000.0
}

fn relay(port: u16, to: u16, loss: f64, seed: u64) {
    let front = std::sync::Arc::new(UdpSocket::bind(("127.0.0.1", port)).unwrap());
    let mut backs: HashMap<std::net::SocketAddr, UdpSocket> = HashMap::new();
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, from) = front.recv_from(&mut buf).unwrap();
        let back = backs.entry(from).or_insert_with(|| {
            let back = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
            back.connect(("127.0.0.1", to)).unwrap();
            let (reader, front) = (back.try_clone().unwrap(), front.clone());
            let mut state = state.wrapping_mul(31) | 1;
            std::thread::Builder::new().stack_size(1 << 17).spawn(move || {
                let mut buf = vec![0u8; 65536];
                loop {
                    let Ok(n) = reader.recv(&mut buf) else { continue };
                    if !drops(&mut state, loss) { let _ = front.send_to(&buf[..n], from); }
                }
            }).unwrap();
            back
        });
        if !drops(&mut state, loss) { let _ = back.send(&buf[..n]); }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "relay" {
        relay(a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap(), a[5].parse().unwrap());
        return;
    }
    if a[1] == "serve" {
        let l = TcpListener::bind(("127.0.0.1", a[2].parse::<u16>().unwrap())).unwrap();
        for c in l.incoming() {
            let mut c = c.unwrap();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0; 4096];
                let chunk = vec![b'x'; 65536];
                loop {
                    while let Some(end) = head_end(&buf) {
                        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        buf.drain(..end);
                        let body: usize = head.to_ascii_lowercase().split("content-length:").nth(1).and_then(|s| s.split("\r\n").next()).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                        let have = body.min(buf.len());
                        buf.drain(..have);
                        let mut left = body - have;
                        while left > 0 {
                            let want = left.min(tmp.len());
                            match c.read(&mut tmp[..want]) { Ok(0) | Err(_) => return, Ok(n) => left -= n }
                        }
                        let mut n: usize = head.split_whitespace().nth(1).and_then(|p| p.rsplit('/').next().unwrap_or(p).parse().ok()).unwrap_or(100);
                        // Head and first bytes at once: written apart, the body waits for the
                        // proxy's delayed ACK and each response takes two reads.
                        let mut head = format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n").into_bytes();
                        let k = n.min(chunk.len());
                        head.extend_from_slice(&chunk[..k]);
                        if c.write_all(&head).is_err() { return; }
                        n -= k;
                        while n > 0 {
                            let k = n.min(chunk.len());
                            if c.write_all(&chunk[..k]).is_err() { return; }
                            n -= k;
                        }
                    }
                    match c.read(&mut tmp) { Ok(0) | Err(_) => return, Ok(n) => buf.extend_from_slice(&tmp[..n]) }
                }
            });
        }
        return;
    }
    let port: u16 = a[2].parse().unwrap();
    let path = a[3].clone();
    let conns: usize = a[4].parse().unwrap();
    let total: usize = a[5].parse().unwrap();
    let rate: f64 = a[6].parse().unwrap();
    let start = Instant::now();
    let threads: Vec<_> = (0..conns).map(|i| {
        let path = path.clone();
        std::thread::spawn(move || {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_nodelay(true).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let close = std::env::var("CLOSE").is_ok();
            let up: usize = std::env::var("UP").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            let end = if close { "connection: close\r\n" } else { "" };
            let mut req = if up > 0 {
                format!("POST {path} HTTP/1.1\r\nhost: a.example\r\ncontent-length: {up}\r\n{end}\r\n")
            } else {
                format!("GET {path} HTTP/1.1\r\nhost: a.example\r\n{end}\r\n")
            };
            req.extend(std::iter::repeat_n('u', up));
            let n = total / conns;
            let mut lat = Vec::with_capacity(n);
            let mut buf = vec![0u8; 1 << 17];
            let (mut ok, mut bad, mut bytes) = (0u64, 0u64, 0u64);
            for k in 0..n {
                if rate > 0.0 {
                    let at = start + Duration::from_secs_f64((k * conns + i) as f64 / rate);
                    let now = Instant::now();
                    if at > now { std::thread::sleep(at - now); }
                }
                let t = Instant::now();
                if close && k > 0 { c = TcpStream::connect(("127.0.0.1", port)).unwrap(); c.set_nodelay(true).unwrap(); c.set_read_timeout(Some(Duration::from_secs(20))).unwrap(); }
                if c.write_all(req.as_bytes()).is_err() { bad += 1; break; }
                let mut got = 0;
                let end = loop {
                    match c.read(&mut buf[got..]) {
                        Ok(0) | Err(_) => break None,
                        Ok(m) => got += m,
                    }
                    if let Some(e) = head_end(&buf[..got]) { break Some(e); }
                };
                let Some(end) = end else { bad += 1; break; };
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len: usize = head.split("content-length:").nth(1).and_then(|s| s.split("\r\n").next()).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                if head.starts_with("http/1.1 200") { ok += 1 } else { bad += 1 }
                let mut rest = len.saturating_sub(got - end);
                while rest > 0 {
                    let want = rest.min(buf.len());
                    match c.read(&mut buf[..want]) {
                        Ok(0) | Err(_) => { bad += 1; rest = 0; }
                        Ok(m) => rest -= m,
                    }
                }
                if close { while matches!(c.read(&mut buf), Ok(1..)) {} }
                bytes += (len + up) as u64;
                lat.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            (ok, bad, bytes, lat)
        })
    }).collect();
    let (mut ok, mut bad, mut bytes, mut lat) = (0, 0, 0, Vec::new());
    for t in threads {
        let r = t.join().unwrap();
        ok += r.0; bad += r.1; bytes += r.2; lat.extend(r.3);
    }
    let el = start.elapsed().as_secs_f64();
    lat.sort_by(f64::total_cmp);
    let p = |q: f64| lat.get(((lat.len() as f64 - 1.0) * q) as usize).copied().unwrap_or(0.0);
    println!("{{\"ok\": {ok}, \"bad\": {bad}, \"bytes\": {bytes}, \"s\": {el:.2}, \"rps\": {:.0}, \"p50\": {:.3}, \"p99\": {:.3}, \"p999\": {:.3}, \"max\": {:.2}}}", ok as f64 / el, p(0.5), p(0.99), p(0.999), p(1.0));
}
