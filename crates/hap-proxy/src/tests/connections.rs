//! What becomes of the connections: modes, waits, tunnels and empty replies.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::thread;
use std::time::{Duration, Instant};

use super::{DEFAULTS, Proxying, connect, exchange, free_port, read_to, server};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn start(rules: &str, server_port: u16) -> (Proxying, u16) {
    let fe = free_port();
    let proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n{rules}    server s 127.0.0.1:{server_port}\n"
    ));
    (proxy, fe)
}

#[test]
fn an_empty_error_page_closes_at_once() {
    let (_proxy, fe) = start(
        "    errorfile 403 /dev/null\n    http-after-response set-header x y\n    http-request deny\n",
        1,
    );
    let mut client = connect(fe);
    let started = Instant::now();
    let got = exchange(
        &mut client,
        "POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc",
        "",
    );
    assert_eq!(got, "");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn server_close_and_buffered_requests() {
    let (port, seen) = server(OK);
    let (_proxy, fe) = start(
        "    option http-server-close\n    option http-buffer-request\n",
        port,
    );
    let mut client = connect(fe);
    client
        .write_all(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nab")
        .expect("send");
    assert!(seen.recv_timeout(Duration::from_millis(200)).is_err());
    let got = exchange(&mut client, "cd", "ok");
    assert_eq!(got, "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    let request = seen.recv_timeout(Duration::from_secs(5)).expect("request");
    assert_eq!(
        String::from_utf8_lossy(&request),
        "POST / HTTP/1.1\r\ncontent-length: 4\r\nconnection: close\r\n\r\nabcd"
    );
}

#[test]
fn a_refused_upgrade_with_early_data_closes() {
    let (port, _seen) = server(b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n");
    let (_proxy, fe) = start("", port);
    let mut client = connect(fe);
    let got = exchange(
        &mut client,
        "GET / HTTP/1.1\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n",
        "",
    );
    assert_eq!(
        got,
        "HTTP/1.1 403 No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
}

#[test]
fn an_idle_tunnel_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    thread::spawn(move || {
        let (mut server, _) = listener.accept().expect("accept");
        let mut buffer = [0; 1024];
        let _ = server.read(&mut buffer);
        let _ = server
            .write_all(b"HTTP/1.1 101 Switching\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n");
        // Only the server talks, which keeps the tunnel open.
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(150));
            let _ = server.write_all(b".");
        }
        let _ = server.read(&mut buffer);
    });
    let (_proxy, fe) = start("    timeout tunnel 400ms\n", port);
    let mut client = connect(fe);
    let started = Instant::now();
    let got = exchange(
        &mut client,
        "GET / HTTP/1.1\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
        "",
    );
    assert!(got.ends_with("\r\n\r\n...."), "{got:?}");
    assert!(started.elapsed() >= Duration::from_millis(900));
}

#[test]
fn a_client_which_leaves_during_its_upload_is_not_answered() {
    // The server answers only once it has the whole body, so never before the client has left.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    thread::spawn(move || {
        for mut connection in listener.incoming().flatten() {
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while let Ok(n @ 1..) = connection.read(&mut buffer) {
                request.extend_from_slice(&buffer[..n]);
                if request.ends_with(b"\r\n\r\nabcdefghi") {
                    let _ = connection.write_all(OK);
                }
            }
        }
    });
    let (_proxy, fe) = start("", port);
    let mut client = connect(fe);
    client
        .write_all(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nab")
        .expect("send");
    client.shutdown(Shutdown::Write).expect("shutdown");
    assert_eq!(read_to(&mut client, ""), "");
}
