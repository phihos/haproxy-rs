//! A FastCGI application fast enough to measure a proxy against, std only:
//!     rustc -O fcgi_app.rs -o app && ./app PORT=BYTES [PORT=BYTES...]
//! Answers each request with BYTES of body and `Content-Length`, one thread a
//! connection, and closes the connection if the request did not ask to keep it.
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn record(out: &mut Vec<u8>, kind: u8, id: u16, data: &[u8]) {
    out.extend([1, kind]);
    out.extend(id.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend([0, 0]);
    out.extend_from_slice(data);
}

fn serve(stream: TcpStream, size: usize) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut input = BufReader::with_capacity(1 << 16, stream.try_clone()?);
    let mut output = stream;
    let mut body = format!("Content-Type: text/plain\r\nContent-Length: {size}\r\n\r\n").into_bytes();
    body.resize(body.len() + size, b'x');
    let (mut head, mut content, mut keep) = ([0u8; 8], vec![0u8; 1 << 17], false);
    let mut answer = Vec::new();
    loop {
        input.read_exact(&mut head)?;
        let id = u16::from_be_bytes([head[2], head[3]]);
        let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
        input.read_exact(&mut content[..len + usize::from(head[6])])?;
        answer.clear();
        match head[1] {
            9 => record(&mut answer, 10, 0, b"\x0f\x01FCGI_MPXS_CONNS0"),
            1 => keep = content[2] & 1 != 0,
            5 if len == 0 => {
                for part in body.chunks(32768) {
                    record(&mut answer, 6, id, part);
                }
                record(&mut answer, 6, id, b"");
                record(&mut answer, 3, id, &[0; 8]);
            }
            _ => {}
        }
        output.write_all(&answer)?;
        if head[1] == 5 && len == 0 && !keep {
            return Ok(());
        }
    }
}

fn main() {
    let mut listeners = Vec::new();
    for arg in std::env::args().skip(1) {
        let (port, size) = arg.split_once('=').expect("PORT=BYTES");
        let listener = TcpListener::bind(("127.0.0.1", port.parse::<u16>().expect("port"))).expect("bind");
        let size: usize = size.parse().expect("size");
        listeners.push(thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = thread::Builder::new().stack_size(1 << 16).spawn(move || serve(stream, size));
            }
        }));
    }
    for listener in listeners {
        let _ = listener.join();
    }
}
