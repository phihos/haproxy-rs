// A SPOP agent which answers at once: one thread per connection, one write per read.
// `fastagent ADDRESS [MS]`: with MS the answer to a NOTIFY is written that much later (TCP).
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
fn varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 240 { out.push(v as u8); return }
    out.push((v as u8) | 240); v = (v - 240) >> 4;
    while v >= 128 { out.push((v as u8) | 128); v = (v - 128) >> 7 }
    out.push(v as u8)
}
fn unvarint(d: &[u8], at: &mut usize) -> u64 {
    let mut v = d[*at] as u64; *at += 1;
    if v < 240 { return v }
    let mut shift = 4;
    loop { let b = d[*at] as u64; *at += 1; v = v.wrapping_add(b << shift); shift += 7; if b < 128 { return v } }
}
fn string(o: &mut Vec<u8>, s: &[u8]) { varint(o, s.len() as u64); o.extend_from_slice(s) }
fn frame(o: &mut Vec<u8>, kind: u8, sid: u64, fid: u64, payload: &[u8]) {
    let mut b = vec![kind, 0, 0, 0, 1]; varint(&mut b, sid); varint(&mut b, fid); b.extend_from_slice(payload);
    o.extend_from_slice(&(b.len() as u32).to_be_bytes()); o.extend_from_slice(&b)
}
type Late = Option<std::sync::mpsc::Sender<(std::time::Instant, Vec<u8>)>>;
fn serve<S: Read + Write>(mut s: S, delay: u64, late: Late) {
    let mut input = Vec::new(); let mut buf = vec![0u8; 65536];
    loop {
        let n = match s.read(&mut buf) { Ok(0) | Err(_) => return, Ok(n) => n };
        input.extend_from_slice(&buf[..n]);
        let mut out = Vec::new(); let mut used = 0; let mut bye = false;
        while input.len() - used >= 4 {
            let len = u32::from_be_bytes(input[used..used + 4].try_into().unwrap()) as usize;
            if input.len() - used - 4 < len { break }
            let body = &input[used + 4..used + 4 + len]; used += 4 + len;
            let mut at = 5; let sid = unvarint(body, &mut at); let fid = unvarint(body, &mut at);
            match body[0] {
                1 => {
                    let mut p = Vec::new();
                    string(&mut p, b"version"); p.push(8); string(&mut p, b"2.0");
                    string(&mut p, b"max-frame-size"); p.push(3); varint(&mut p, 16380);
                    string(&mut p, b"capabilities"); p.push(8); string(&mut p, b"pipelining");
                    frame(&mut out, 101, 0, 0, &p)
                }
                3 => {
                    let mut p = vec![1, 3, 1]; string(&mut p, b"score"); p.push(3); varint(&mut p, 42);
                    match &late {
                        Some(late) => { let mut ack = Vec::new(); frame(&mut ack, 103, sid, fid, &p); let _ = late.send((std::time::Instant::now() + std::time::Duration::from_millis(delay), ack)); }
                        None => frame(&mut out, 103, sid, fid, &p),
                    }
                }
                2 => { let mut p = Vec::new(); string(&mut p, b"status-code"); p.push(3); p.push(0); string(&mut p, b"message"); p.push(8); string(&mut p, b"ok"); frame(&mut out, 102, 0, 0, &p); bye = true }
                _ => {}
            }
        }
        input.drain(..used);
        if s.write_all(&out).is_err() || bye { return }
    }
}
fn main() {
    let a = std::env::args().nth(1).unwrap();
    let delay: u64 = std::env::args().nth(2).map_or(0, |d| d.parse().unwrap());
    if let Ok(port) = a.parse::<u16>() {
        for c in TcpListener::bind(("127.0.0.1", port)).unwrap().incoming() {
            let c: TcpStream = c.unwrap(); c.set_nodelay(true).ok();
            let late = (delay > 0).then(|| {
                let (send, take) = std::sync::mpsc::channel::<(std::time::Instant, Vec<u8>)>();
                let mut out = c.try_clone().unwrap();
                std::thread::Builder::new().stack_size(1 << 17).spawn(move || for (at, ack) in take {
                    std::thread::sleep(at.saturating_duration_since(std::time::Instant::now()));
                    if out.write_all(&ack).is_err() { return }
                }).unwrap();
                send
            });
            std::thread::Builder::new().stack_size(1 << 18).spawn(move || serve(c, delay, late)).unwrap();
        }
    } else {
        for c in UnixListener::bind(a).unwrap().incoming() { let c = c.unwrap(); std::thread::spawn(move || serve(c, 0, None)); }
    }
}
