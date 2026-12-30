//! A stream of the statistics page which has waited in vain for the rest of its
//! request leaves that to the connection, which has the frontend's `timeout client`:
//! a request behind it is answered.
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

#[test]
fn the_rest_of_a_request_is_read_after_the_stream_has_timed_out() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = std::env::temp_dir().join(format!(
        "haproxy-service-rest-{}-{port}.cfg",
        std::process::id()
    ));
    let text = format!(
        "defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 30s\n\
         listen l\n bind 127.0.0.1:{port}\n http-request set-timeout client 100ms\n \
         stats enable\n stats uri /u\n"
    );
    std::fs::write(&config, text).unwrap();
    let proxy = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-db", "-f"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _proxy = Proxy(proxy);
    let end = Instant::now() + Duration::from_secs(20);
    let mut client = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(error) => assert!(Instant::now() < end, "{error}"),
        }
        thread::sleep(Duration::from_millis(20));
    };
    std::fs::remove_file(&config).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    client
        .write_all(b"POST /u HTTP/1.1\r\nhost: h\r\ncontent-length: 8\r\n\r\nac")
        .unwrap();
    thread::sleep(Duration::from_millis(600));
    client
        .write_all(b"tion=xGET /u HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 303"), "{got}");
    assert!(got.contains("HTTP/1.1 200 OK"), "{got}");
}
