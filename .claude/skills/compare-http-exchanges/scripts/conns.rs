//! The load of short connections for `newconn.py` which `wrk` and `h2load` do not make: a connection, so many requests
//! one after another, the end, over and over. `rustc -O conns.rs`, then
//!     conns PORT h1|h2 REQUESTS CONNECTIONS SECONDS
//! HTTP/1 asks the server to close with the last request and reads to its end; HTTP/2 (without TLS, by prior
//! knowledge) sends GOAWAY and closes. Prints the connections done and those which failed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static DONE: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);

/// Reads until `end` says that the bytes so far are a whole answer.
fn answer(s: &mut TcpStream, buf: &mut Vec<u8>, end: impl Fn(&[u8]) -> Option<usize>) -> Option<()> {
    let mut chunk = [0; 4096];
    loop {
        if let Some(n) = end(buf) {
            buf.drain(..n);
            return Some(());
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn h1(s: &mut TcpStream, requests: u32) -> Option<()> {
    let mut buf = Vec::new();
    for i in 1..=requests {
        let close = if i == requests { "connection: close\r\n" } else { "" };
        s.write_all(format!("GET / HTTP/1.1\r\nhost: x\r\n{close}\r\n").as_bytes()).ok()?;
        // The body of every answer is `ok`.
        answer(s, &mut buf, |b| b.windows(6).position(|w| w == b"\r\n\r\nok").map(|at| at + 6))?;
    }
    let mut rest = [0; 64];
    while s.read(&mut rest).ok()? > 0 {}
    Some(())
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

fn h2(s: &mut TcpStream, requests: u32) -> Option<()> {
    // GET, http, /, and `:authority: x` as a literal which is not indexed.
    const REQUEST: &[u8] = &[0x82, 0x86, 0x84, 0x01, 0x01, b'x'];
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut out, 4, 0, 0, &[]);
    let mut buf = Vec::new();
    let mut chunk = [0; 4096];
    for i in 0..requests {
        let stream = 2 * i + 1;
        frame(&mut out, 1, 5, stream, REQUEST);
        s.write_all(&out).ok()?;
        out.clear();
        'answer: loop {
            while buf.len() >= 9 {
                let len = 9 + u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
                if buf.len() < len {
                    break;
                }
                let (kind, flags) = (buf[3], buf[4]);
                let of = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
                buf.drain(..len);
                match kind {
                    0 | 1 if flags & 1 != 0 && of == stream => break 'answer,
                    3 | 7 => return None,
                    4 if flags & 1 == 0 => frame(&mut out, 4, 1, 0, &[]),
                    _ => {}
                }
            }
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }
    frame(&mut out, 7, 0, 0, &[0; 8]);
    s.write_all(&out).ok()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = a[0].parse().expect("port");
    let http2 = a[1] == "h2";
    let requests: u32 = a[2].parse().expect("requests");
    let connections: u32 = a[3].parse().expect("connections");
    let end = Instant::now() + Duration::from_secs_f64(a[4].parse().expect("seconds"));
    let threads: Vec<_> = (0..connections)
        .map(|_| {
            std::thread::spawn(move || {
                while Instant::now() < end {
                    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
                        FAILED.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let done = if http2 { h2(&mut s, requests) } else { h1(&mut s, requests) };
                    let count = if done.is_some() { &DONE } else { &FAILED };
                    count.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
    println!("{} {}", DONE.load(Ordering::Relaxed), FAILED.load(Ordering::Relaxed));
}
