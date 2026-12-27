// load <addr> <connections> <seconds> [close]: GETs one after the other on each connection; prints requests, errors, req/s.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (addr, n, secs) = (a[1].clone(), a[2].parse::<usize>().unwrap(), a[3].parse::<u64>().unwrap());
    let close = a.len() > 4;
    let done = Arc::new(AtomicU64::new(0)); let bad = Arc::new(AtomicU64::new(0)); let score = Arc::new(AtomicU64::new(0));
    let end = Instant::now() + Duration::from_secs(secs);
    let ts: Vec<_> = (0..n).map(|_| { let (addr, done, bad, score) = (addr.clone(), done.clone(), bad.clone(), score.clone()); std::thread::spawn(move || {
        let req: &[u8] = if close { b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n" } else { b"GET / HTTP/1.1\r\nhost: a\r\n\r\n" };
        let mut conn: Option<TcpStream> = None; let mut buf = [0u8; 4096];
        while Instant::now() < end {
            if conn.is_none() { conn = TcpStream::connect(&addr).ok(); if let Some(c) = &conn { c.set_read_timeout(Some(Duration::from_secs(10))).ok(); c.set_nodelay(true).ok(); } }
            let Some(c) = conn.as_mut() else { bad.fetch_add(1, Ordering::Relaxed); continue };
            let mut got = Vec::new(); let ok = c.write_all(req).is_ok() && loop {
                match c.read(&mut buf) { Ok(0) | Err(_) => break false, Ok(k) => got.extend_from_slice(&buf[..k]) }
                if got.windows(4).any(|w| w == b"\r\n\r\n") && got.ends_with(b"ok") { break true }
            };
            if ok { done.fetch_add(1, Ordering::Relaxed); if got.windows(12).any(|w| w == b"x-score: 42\r") { score.fetch_add(1, Ordering::Relaxed); } } else { bad.fetch_add(1, Ordering::Relaxed); }
            if close || !ok { conn = None }
        }
    })}).collect();
    for t in ts { t.join().unwrap() }
    println!("requests {} scored {} errors {} rps {}", done.load(Ordering::Relaxed), score.load(Ordering::Relaxed), bad.load(Ordering::Relaxed), done.load(Ordering::Relaxed) / secs);
}
