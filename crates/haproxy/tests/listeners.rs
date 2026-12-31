//! The process has one descriptor for each listener, whatever the number of
//! threads, so that a small `maxconn` leaves room for connections behind many
//! `bind` lines.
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

fn connect(port: u16) -> TcpStream {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => return stream,
            Err(error) => assert!(Instant::now() < end, "{error}"),
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn many_bind_lines_under_a_small_maxconn() {
    const LINES: usize = 100;
    // Not port 0: such a port is given to someone else as soon as it is let
    // go, before the proxy has it. These are below those the kernel gives out.
    let from = 10_000 + (std::process::id() % 200) as u16 * 100;
    let held: Vec<_> = (from..32_000)
        .filter_map(|port| TcpListener::bind(("127.0.0.1", port)).ok())
        .take(LINES)
        .collect();
    let ports: Vec<u16> = held
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    assert_eq!(ports.len(), LINES);
    drop(held);
    let mut text = "global\n maxconn 100\n nbthread 4\ndefaults\n mode http\n \
                    timeout client 5s\n timeout server 5s\n timeout connect 5s\n"
        .to_string();
    for (at, port) in ports.iter().enumerate() {
        text +=
            &format!("frontend f{at}\n bind 127.0.0.1:{port}\n http-request return status 200\n");
    }
    let config = std::env::temp_dir().join(format!("haproxy-listeners-{}.cfg", std::process::id()));
    std::fs::write(&config, text).unwrap();
    let proxy = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-db", "-f"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let proxy = Proxy(proxy);
    for &port in &ports {
        let mut client = connect(port);
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 200 "),
            "port {port}: {answer:?}"
        );
    }
    let descriptors = std::fs::read_dir(format!("/proc/{}/fd", proxy.0.id()))
        .unwrap()
        .count();
    // The listeners, what each thread has for its event loop, and a few more.
    assert!(descriptors < LINES + 40, "{descriptors} descriptors");
    std::fs::remove_file(&config).unwrap();
}
