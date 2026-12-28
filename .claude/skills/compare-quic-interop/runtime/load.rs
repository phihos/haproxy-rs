// Load and origin for speed.py, which builds it with `rustc -O`.
// load PORT PATH CONNS REQUESTS RATE(0=closed): keep-alive HTTP/1 GETs (CLOSE=1: a connection each), one line of JSON.
// serve PORT: GET /N (or an absolute URI ending in /N) answers N bytes.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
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
            let req = format!("GET {path} HTTP/1.1\r\nhost: a.example\r\n{}\r\n", if close { "connection: close\r\n" } else { "" });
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
                bytes += len as u64;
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
    println!("{{\"ok\": {ok}, \"bad\": {bad}, \"bytes\": {bytes}, \"s\": {el:.2}, \"rps\": {:.0}, \"p50\": {:.2}, \"p99\": {:.2}, \"max\": {:.2}}}", ok as f64 / el, p(0.5), p(0.99), p(1.0));
}
