//! What the tests which run a proxy share: an address of its own for each proxy,
//! and a limit to every wait, so that a test fails where it would hang.
//!
//! A port which was free on `127.0.0.1` may be taken by the time the proxy binds
//! it, or be shared with another proxy, whose bind lines allow that. So a proxy
//! listens on an address which no other test uses ([`front`]).
#![allow(dead_code, clippy::unwrap_used)] // Each test uses a part of it.

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// The longest any one wait takes: far above what a loaded machine needs.
pub const LIMIT: Duration = Duration::from_secs(30);

/// A proxy, which ends with the test.
pub struct Proxy(pub Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An address of this machine made of the process and a count of the calls, so
/// that no two tests which run at once have the same: a process has 22 bits,
/// which leaves four addresses for each.
pub fn own_address() -> Ipv4Addr {
    static CALLS: AtomicU32 = AtomicU32::new(0);
    let id = std::process::id() << 2 | CALLS.fetch_add(1, Ordering::Relaxed) & 3;
    Ipv4Addr::from(127 << 24 | id & 0x00ff_ffff)
}

/// Held while a proxy is started and while a port is looked for. Looking takes
/// a listening socket, and a process which another test starts meanwhile holds
/// that socket until it calls `exec()`: a client would reach it before the
/// proxy, and be reset.
static STARTING: Mutex<()> = Mutex::new(());

/// `count` ports of `address` which are free.
pub fn free_ports(address: Ipv4Addr, count: usize) -> Vec<u16> {
    let _starting = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    // All held at once, so that no two are the same.
    let held: Vec<_> = (0..count)
        .map(|_| TcpListener::bind((address, 0)).unwrap())
        .collect();
    held.iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect()
}

/// Where a proxy of this test listens.
pub fn front() -> SocketAddrV4 {
    let address = own_address();
    SocketAddrV4::new(address, free_ports(address, 1)[0])
}

/// A server of this test, and its port on `127.0.0.1`.
pub fn server() -> (TcpListener, u16) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    (server, port)
}

/// A file of this test, which [`Files`] removes.
pub struct Files(Vec<PathBuf>);

impl Files {
    pub fn new() -> Files {
        Files(Vec::new())
    }

    /// Writes `text` to a file named after `name`, the process and `front`.
    pub fn write(&mut self, name: &str, front: SocketAddrV4, text: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "haproxy-{}-{}-{}-{name}",
            std::process::id(),
            front.ip(),
            front.port()
        ));
        std::fs::write(&path, text).unwrap();
        self.0.push(path.clone());
        path
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Runs the proxy with `config`, with what it says on `stdout`.
pub fn start(config: &std::path::Path, stdout: Stdio) -> Proxy {
    let _starting = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    let child = Command::new(env!("CARGO_BIN_EXE_haproxy"))
        .args(["-db", "-f"])
        .arg(config)
        .stdout(stdout)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Proxy(child)
}

fn limited_io(stream: &TcpStream) {
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    stream.set_write_timeout(Some(LIMIT)).unwrap();
}

/// A connection to a proxy, once it listens. Reads and writes have a limit.
pub fn connect(to: SocketAddrV4) -> TcpStream {
    let end = Instant::now() + LIMIT;
    loop {
        match TcpStream::connect_timeout(&SocketAddr::V4(to), LIMIT) {
            Ok(stream) => {
                limited_io(&stream);
                return stream;
            }
            Err(error) => assert!(Instant::now() < end, "{to}: {error}"),
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// The next connection to `server`. Reads and writes have a limit.
pub fn accept(server: &TcpListener) -> TcpStream {
    let end = Instant::now() + LIMIT;
    server.set_nonblocking(true).unwrap();
    loop {
        match server.accept() {
            Ok((peer, _)) => {
                peer.set_nonblocking(false).unwrap();
                limited_io(&peer);
                return peer;
            }
            Err(error) => assert!(Instant::now() < end, "no connection: {error}"),
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// What `wait` returns, which may take [`LIMIT`] at most: for a wait which has
/// no limit of its own, such as on a pipe or a thread.
pub fn within<T: Send + 'static>(wait: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, waited) = mpsc::channel();
    thread::spawn(move || done.send(wait()));
    waited.recv_timeout(LIMIT).expect("waited in vain")
}

/// The next line which the proxy says. It was started with a pipe.
pub fn line(proxy: &mut Proxy) -> String {
    let out = proxy.0.stdout.take().unwrap();
    within(move || {
        let mut line = String::new();
        BufReader::new(out).read_line(&mut line).unwrap();
        line
    })
}
