//! A request body which comes in one go and is larger than what is read with the
//! head reaches the server whole, whatever filters the proxy has.
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

fn connect(port: u16) -> TcpStream {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => {
                let limit = Some(Duration::from_secs(20));
                stream.set_read_timeout(limit).unwrap();
                return stream;
            }
            Err(error) => assert!(Instant::now() < end, "{error}"),
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Uploads `body` through a proxy with `filter` and returns what the server got of it.
fn upload(filter: &str, body: &[u8]) -> Vec<u8> {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap().port();
    let port = free_port();
    let name = format!("haproxy-upload-{}-{port}.cfg", std::process::id());
    let config = std::env::temp_dir().join(name);
    let text = format!(
        "defaults\n mode http\n timeout client 20s\n timeout server 20s\n timeout connect 20s\n\
         listen l\n bind 127.0.0.1:{port}\n {filter}\n server s 127.0.0.1:{to}\n"
    );
    std::fs::write(&config, text).unwrap();
    let proxy = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-db", "-f"])
        .arg(&config)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _proxy = Proxy(proxy);
    let mut client = connect(port);
    let mut request = format!(
        "POST / HTTP/1.1\r\nhost: h\r\ncontent-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    client.write_all(&request).unwrap();
    let (mut peer, _) = server.accept().unwrap();
    let limit = Some(Duration::from_secs(2));
    peer.set_read_timeout(limit).unwrap();
    let mut got = Vec::new();
    let mut part = [0; 4096];
    loop {
        let head = got.windows(4).position(|w| w == b"\r\n\r\n");
        if head.is_some_and(|at| got.len() - at - 4 >= body.len()) {
            break;
        }
        match peer.read(&mut part) {
            Ok(count) if count > 0 => got.extend_from_slice(&part[..count]),
            _ => break,
        }
    }
    let _ = std::fs::remove_file(&config);
    let head = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    got.split_off(head + 4)
}

#[test]
fn filters_which_do_not_look_at_a_body_lose_nothing_of_it() {
    let body: Vec<u8> = (0..2000)
        .flat_map(|i| format!("{i:07},").into_bytes())
        .collect();
    for filter in [
        "filter compression\n compression algo gzip",
        "filter bwlim-in unused default-limit 100m default-period 1s",
    ] {
        let got = upload(filter, &body);
        assert_eq!(got.len(), body.len(), "{filter}");
        assert!(got == body, "{filter}");
    }
}
