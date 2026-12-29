// Load and origin of cost.py, which builds it with `rustc -O`.
// serve PORT RESPONSE_BYTES: reads each request with its body (content-length or chunked) and answers 200.
// load PORT METHOD BODY_BYTES REQUESTS: one kept connection, one request at a time; prints the median in us.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// How long the message at the front of `b` is, once it is whole.
fn whole(b: &[u8]) -> Option<usize> {
    let end = head_end(b)?;
    let head = String::from_utf8_lossy(&b[..end]).to_ascii_lowercase();
    if head.contains("transfer-encoding: chunked") {
        let mut at = end;
        loop {
            let line = b[at..].windows(2).position(|w| w == b"\r\n")?;
            let size = usize::from_str_radix(std::str::from_utf8(&b[at..at + line]).ok()?.split(';').next()?.trim(), 16).ok()?;
            at += line + 2;
            if size == 0 {
                loop {
                    let line = b.get(at..)?.windows(2).position(|w| w == b"\r\n")?;
                    at += line + 2;
                    if line == 0 { return Some(at); }
                }
            }
            at += size + 2;
            if at > b.len() { return None; }
        }
    }
    let len: usize = head.split("content-length:").nth(1).and_then(|s| s.split("\r\n").next()).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    (b.len() >= end + len).then_some(end + len)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "serve" {
        let l = TcpListener::bind(("127.0.0.1", a[2].parse::<u16>().unwrap())).unwrap();
        let n: usize = a[3].parse().unwrap();
        for c in l.incoming() {
            let mut c = c.unwrap();
            std::thread::spawn(move || {
                let mut answer = format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {n}\r\n\r\n").into_bytes();
                answer.extend((0..n).map(|i| b'a' + (i % 23) as u8));
                let (mut buf, mut tmp) = (Vec::new(), [0; 65536]);
                loop {
                    while let Some(len) = whole(&buf) {
                        buf.drain(..len);
                        if c.write_all(&answer).is_err() { return; }
                    }
                    match c.read(&mut tmp) { Ok(0) | Err(_) => return, Ok(n) => buf.extend_from_slice(&tmp[..n]) }
                }
            });
        }
        return;
    }
    let port: u16 = a[2].parse().unwrap();
    let body: usize = a[4].parse().unwrap();
    let total: usize = a[5].parse().unwrap();
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_nodelay(true).unwrap();
    c.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
    let mut req = format!("{} /x HTTP/1.1\r\nhost: a.example\r\naccept-encoding: gzip\r\n", a[3]);
    if body > 0 { req += &format!("content-length: {body}\r\n"); }
    let mut req = (req + "\r\n").into_bytes();
    req.extend(std::iter::repeat_n(b'b', body));
    let mut lat = Vec::with_capacity(total);
    let mut buf = Vec::new();
    let mut tmp = vec![0; 1 << 17];
    for _ in 0..total {
        let at = Instant::now();
        c.write_all(&req).unwrap();
        buf.clear();
        let len = loop {
            if let Some(len) = whole(&buf) { break len; }
            let n = c.read(&mut tmp).unwrap();
            assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&buf));
            buf.extend_from_slice(&tmp[..n]);
        };
        assert!(buf.starts_with(b"HTTP/1.1 200") && len == buf.len(), "{:?}", String::from_utf8_lossy(&buf[..len.min(200)]));
        lat.push(at.elapsed().as_nanos() as f64 / 1000.0);
    }
    lat.sort_by(f64::total_cmp);
    println!("{:.1}", lat[lat.len() / 2]);
}
