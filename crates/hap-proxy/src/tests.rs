//! The runtime on real sockets: a configuration read by the real parser, its
//! threads, and clients and servers of the standard library.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver as Channel, channel};
use std::thread;
use std::time::Duration;

use hap_config::cond::Facts;
use hap_config::diag::Diagnostics;
use hap_config::env::Environment;
use hap_config::global::System;
use hap_config::load::ConfigFile;
use hap_config::parse::Parser;
use hap_config::read;
use hap_core::addr::{Address, IpFamily, SocketInfo};
use hap_lua::api::Platform;
use hap_net::{BindOptions, Endpoint, bind_receiver};

use super::*;

mod connections;

pub(crate) struct TestSystem;

impl System for TestSystem {
    fn user_id(&self, _: &[u8]) -> Result<u32, i32> {
        Err(0)
    }
    fn group_id(&self, _: &[u8]) -> Result<u32, i32> {
        Err(0)
    }
    fn host_name(&self) -> Vec<u8> {
        b"host".to_vec()
    }
    fn resolve(&self, _: &[u8], _: Option<IpFamily>, _: bool) -> Option<IpAddr> {
        None
    }
    fn socket(&self, _: i32) -> Result<SocketInfo, String> {
        Err("none".to_string())
    }
    fn read_file(&self, path: &Path) -> io::Result<Vec<u8>> {
        match path == Path::new("/dev/null") {
            true => Ok(Vec::new()),
            false => Err(io::ErrorKind::NotFound.into()),
        }
    }
    fn current_dir(&self) -> io::Result<PathBuf> {
        Ok(PathBuf::from("/"))
    }
    fn set_current_dir(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }
    fn set_niceness(&self, _: i32) -> io::Result<()> {
        Ok(())
    }
    fn niceness(&self) -> io::Result<i32> {
        Ok(0)
    }
    fn lua_platform(&self) -> Arc<dyn Platform> {
        Arc::new(TestPlatform)
    }
}

/// Lua states which read their scripts from real files.
struct TestPlatform;

struct ScriptFile(std::fs::File);

impl hap_lua::File for ScriptFile {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, hap_lua::SysError> {
        Ok(self.0.read(buffer).unwrap_or(0))
    }
    fn write(&mut self, _: &[u8]) -> Result<(), hap_lua::SysError> {
        Err(hap_lua::SysError::unsupported())
    }
    fn seek(&mut self, _: io::SeekFrom) -> Result<u64, hap_lua::SysError> {
        Err(hap_lua::SysError::unsupported())
    }
}

struct Scripts;

impl hap_lua::System for Scripts {
    fn open(&mut self, path: &[u8], _: &[u8]) -> Result<Box<dyn hap_lua::File>, hap_lua::SysError> {
        let file = std::fs::File::open(String::from_utf8_lossy(path).as_ref());
        match file {
            Ok(file) => Ok(Box::new(ScriptFile(file))),
            Err(_) => Err(hap_lua::SysError::unsupported()),
        }
    }
}

impl Platform for TestPlatform {
    fn system(&self) -> Box<dyn hap_lua::System> {
        Box::new(Scripts)
    }
    fn print(&self, _: &[u8]) {}
    fn cpu_ms(&self) -> u64 {
        0
    }
}

pub(crate) fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("address").port()
}

/// A port that refuses connections for as long as the socket lives: bound and
/// not listening, so that no other test can be given it.
fn dead_port() -> (u16, impl Sized) {
    let port = free_port();
    let endpoint = Endpoint {
        address: Address::V4([127, 0, 0, 1].into()),
        port,
        mptcp: false,
        datagram: false,
    };
    let (status, socket) = bind_receiver(&endpoint, None, &BindOptions::default());
    (port, socket.unwrap_or_else(|| panic!("{status:?}")))
}

/// A running proxy, stopped when dropped.
pub(crate) struct Proxying {
    shared: Arc<Shared>,
    running: Option<runtime::Running>,
}

impl Proxying {
    /// Runs `config`, whose `bind` lines all have one address.
    pub(crate) fn start(config: &str) -> Proxying {
        Proxying::with(config, 1, 100)
    }

    /// What the running proxy shares between its threads.
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    pub(crate) fn with(config: &str, threads: usize, max_conn: u32) -> Proxying {
        let mut parser = Parser::new(
            Facts::of_this_build(Default::default()),
            Box::new(TestSystem),
        );
        let mut env = Environment::new(std::iter::empty());
        let (mut diag, _, errors) = Diagnostics::captured();
        let files = [ConfigFile {
            name: b"test.cfg".to_vec(),
            content: config.as_bytes().to_vec(),
        }];
        let read = read::read(&files, &mut parser, &mut env, &mut diag, false);
        assert!(read.is_ok(), "{}", errors.text());
        parser.check_validity(&mut diag);
        assert!(parser.resolve_servers(&mut diag), "{}", errors.text());

        let mut sockets = Vec::new();
        for (proxy, p) in parser.proxies.list.iter().enumerate() {
            for (bind, line) in p.binds.iter().enumerate() {
                let address = &line.listen[0].address;
                assert!(matches!(address.address, Address::V4(_)));
                let endpoint = Endpoint {
                    address: address.address.clone(),
                    port: address.port_low as u16,
                    mptcp: false,
                    datagram: false,
                };
                let options = BindOptions {
                    backlog: 64,
                    ..BindOptions::default()
                };
                let (status, receiver) = bind_receiver(&endpoint, None, &options);
                let receiver = receiver.unwrap_or_else(|| panic!("{status:?}"));
                let (status, receiver) = receiver.listen(&options);
                let receiver = receiver.unwrap_or_else(|| panic!("{status:?}"));
                sockets.push((Owner::Frontend { proxy, bind }, receiver));
            }
        }
        // The `stats socket` lines, which the tests only give paths to.
        for (bind, line) in parser.global.stats.sockets.iter().enumerate() {
            let endpoint = Endpoint {
                address: line.listen[0].address.address.clone(),
                port: 0,
                mptcp: false,
                datagram: false,
            };
            let options = BindOptions {
                backlog: 64,
                ..BindOptions::default()
            };
            let (status, receiver) = bind_receiver(&endpoint, None, &options);
            let receiver = receiver.unwrap_or_else(|| panic!("{status:?}"));
            let (status, receiver) = receiver.listen(&options);
            let receiver = receiver.unwrap_or_else(|| panic!("{status:?}"));
            sockets.push((Owner::Cli { bind }, receiver));
        }
        let lua = parser.lua.take().map_or_else(Vec::new, |states| {
            let mut patterns = Default::default();
            let mut host = hap_config::global::Loader::new(
                &mut diag,
                &TestSystem,
                &parser.global,
                &mut patterns,
            );
            states.post_init(threads, &mut host).expect("Lua post-init")
        });
        let mut setup = Setup {
            netns: Vec::new(),
            http_clients: std::mem::take(&mut parser.proxies.http_clients),
            master_id: None,
            startup_log: Default::default(),
            early_logs: Vec::new(),
            resolvers: Default::default(),
            mailers: Vec::new(),
            lua_filters: Vec::new(),
            tls: Default::default(),
            lua,
            vars: std::mem::take(&mut parser.proxies.sample.vars),
            quiet: false,
            traces: false,
            peers: Default::default(),
            old_processes: 0,
            log_sections: Default::default(),
            fcgi_apps: Default::default(),
            process: crate::ProcessInfo::default(),
            developer: crate::Developer::default(),
            global: std::mem::take(&mut parser.global),
            default_filters: Vec::new(),
            proxies: std::mem::take(&mut parser.proxies.list),
            runtime: None,
            acme: Vec::new(),
            env,
            hostname: b"host".to_vec(),
            threads: Vec::new(),
            sockets: sockets
                .into_iter()
                .map(|(o, r)| (o, Some(r), None))
                .collect(),
            max_conn,
            max_fd: None,
            local_time: utc,
            child_setup: std::sync::Arc::new(|_| Err(std::io::ErrorKind::Unsupported.into())),
            on_thread_start: Arc::new(|_| {}),
            on_threads_started: Box::new(|| {}),
            patterns: Vec::new(),
            http_errors: std::mem::take(&mut parser.sections.http_errors),
            userlists: std::mem::take(&mut parser.sections.userlists),
            hardening: std::mem::take(&mut parser.sections.hardening),
            caches: std::mem::take(&mut parser.sections.caches.list),
            seed: 1,
        };
        let threads: Vec<ThreadInfo> = (0..threads)
            .map(|index| ThreadInfo { index, group: 0 })
            .collect();
        setup.threads = threads.clone();
        let sockets = std::mem::take(&mut setup.sockets);
        let planned = crate::Planned::of(&sockets);
        let booting = crate::boot(setup, planned).expect("setup");
        let attached = booting.attach(Default::default(), sockets).expect("setup");
        let shared = attached.shared;
        let start = attached.setup.on_thread_start.clone();
        let running = runtime::start(&shared, &threads, attached.accepted, start).expect("threads");
        Proxying {
            shared,
            running: Some(running),
        }
    }
}

impl Drop for Proxying {
    fn drop(&mut self) {
        self.shared.state.send_replace(State::Stopping);
        let ended = self
            .running
            .take()
            .is_some_and(|r| r.wait(Duration::from_secs(5)));
        if !thread::panicking() {
            assert!(ended, "the threads did not stop");
        }
    }
}

/// A server that answers each request with `response`; the requests it saw
/// come back on the channel.
fn server(response: &'static [u8]) -> (u16, Channel<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (send, seen) = channel();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut connection) = connection else {
                return;
            };
            let send = send.clone();
            thread::spawn(move || {
                let mut buffer = [0; 4096];
                loop {
                    let mut request = Vec::new();
                    // Until the head and, if it is chunked, the last chunk are in.
                    loop {
                        let Ok(n @ 1..) = connection.read(&mut buffer) else {
                            return;
                        };
                        request.extend_from_slice(&buffer[..n]);
                        let text = String::from_utf8_lossy(&request).into_owned();
                        let chunked = text.contains("chunked");
                        if text.contains("\r\n\r\n") && (!chunked || text.ends_with("0\r\n\r\n")) {
                            break;
                        }
                    }
                    let _ = send.send(request);
                    let _ = connection.write_all(response);
                    if !response.starts_with(b"HTTP") {
                        thread::sleep(Duration::from_secs(1));
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

fn connect(port: u16) -> TcpStream {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let client = TcpStream::connect(address).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client
}

/// Reads until what came ends with `end`, or the proxy closes.
fn read_to(client: &mut TcpStream, end: &str) -> String {
    let mut got = Vec::new();
    let mut buffer = [0; 4096];
    while end.is_empty() || !got.ends_with(end.as_bytes()) {
        match client.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buffer[..n]),
            Err(error) => panic!("{error}: {}", String::from_utf8_lossy(&got)),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

fn exchange(client: &mut TcpStream, request: &str, end: &str) -> String {
    client.write_all(request.as_bytes()).expect("send");
    read_to(client, end)
}

const DEFAULTS: &str = "\
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 1s
";

#[test]
fn requests_are_forwarded_and_connections_kept() {
    let (port, seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let fe = free_port();
    let proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{port}\n"
    ));
    let mut client = connect(fe);
    for _ in 0..2 {
        let got = exchange(&mut client, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n", "ok");
        assert_eq!(got, "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        let request = seen.recv_timeout(Duration::from_secs(5)).expect("request");
        assert_eq!(request, b"GET /a HTTP/1.1\r\nhost: x\r\n\r\n");
    }
    let got = exchange(
        &mut client,
        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
         3\r\nabc\r\n0\r\n\r\n",
        "",
    );
    assert_eq!(
        got,
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
    );
    let request = seen.recv_timeout(Duration::from_secs(5)).expect("request");
    assert_eq!(
        String::from_utf8_lossy(&request),
        "POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    );
    drop(client);
    drop(proxy);
}

#[test]
fn rules_and_backends() {
    let (one, seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1");
    let (two, _other) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n2");
    let fe = free_port();
    let proxy = Proxying::start(&format!(
        "{DEFAULTS}frontend fe\n    bind 127.0.0.1:{fe}\n    \
         http-request deny if {{ path /no }}\n    \
         http-request return status 200 content-type text/plain lf-string %[path] \
         if {{ path /me }}\n    \
         http-request set-var(txn.p) path\n    http-response set-header x-p %[var(txn.p)]\n    \
         default_backend b\n\
         backend b\n    balance roundrobin\n    http-request add-header x-be yes\n    \
         server one 127.0.0.1:{one}\n    server two 127.0.0.1:{two}\n"
    ));
    let get = |path: &str, end: &str| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
        exchange(&mut connect(fe), &request, end)
    };
    assert!(get("/no", "</html>\n").starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(
        get("/me", "/me"),
        "HTTP/1.1 200 OK\r\ncontent-length: 3\r\ncontent-type: text/plain\r\n\r\n/me"
    );
    assert_eq!(
        get("/b", "1"),
        "HTTP/1.1 200 OK\r\ncontent-length: 1\r\nx-p: /b\r\n\r\n1"
    );
    let request = seen.recv_timeout(Duration::from_secs(5)).expect("request");
    assert_eq!(request, b"GET /b HTTP/1.1\r\nhost: x\r\nx-be: yes\r\n\r\n");
    assert!(get("/c", "2").ends_with("\r\n\r\n2"));
    assert!(get("/d", "1").ends_with("\r\n\r\n1"));
    drop(proxy);
}

#[test]
fn rules_that_wait_and_answer() {
    let (port, seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let fe = free_port();
    let proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    \
         http-request redirect location /there if {{ path /here }}\n    \
         http-request pause 50ms\n    \
         http-request wait-for-body time 2s\n    \
         http-request set-header x-len %[req.body_len]\n    \
         http-after-response set-header x-st %[status]\n    \
         server s 127.0.0.1:{port}\n"
    ));
    let mut client = connect(fe);
    let got = exchange(
        &mut client,
        "GET /here HTTP/1.1\r\nHost: x\r\n\r\n",
        "\r\n\r\n",
    );
    assert_eq!(
        got,
        "HTTP/1.1 302 Found\r\ncontent-length: 0\r\nlocation: /there\r\n\
         cache-control: no-cache\r\nx-st: 302\r\n\r\n"
    );
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nab")
        .expect("send");
    assert!(silent(&mut client), "answered before the body was in");
    let got = exchange(&mut client, "cd", "ok");
    assert_eq!(
        got,
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-st: 200\r\n\r\nok"
    );
    let request = seen.recv_timeout(Duration::from_secs(5)).expect("request");
    let request = String::from_utf8_lossy(&request);
    assert!(request.contains("x-len: 4\r\n"), "{request}");
    // A soft stop leaves a connection which becomes idle after it began.
    drop(client);
    drop(proxy);
}

#[test]
fn errors_and_timeouts() {
    let (silent, _seen) = server(b"");
    let (dead, _held) = dead_port();
    let (fe, fe_dead) = (free_port(), free_port());
    let proxy = Proxying::start(&format!(
        "{DEFAULTS}    timeout server 100ms\n    timeout http-request 100ms\n\
         listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{silent}\n\
         listen dead\n    bind 127.0.0.1:{fe_dead}\n    retries 0\n    \
         server s 127.0.0.1:{dead}\n"
    ));
    let request = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    let status = |port: u16, request: &str| {
        let got = exchange(&mut connect(port), request, "</html>\n");
        got.lines().next().unwrap_or_default().to_string()
    };
    assert_eq!(status(fe_dead, request), "HTTP/1.1 503 Service Unavailable");
    assert_eq!(status(fe, request), "HTTP/1.1 504 Gateway Time-out");
    // A server that takes no more of an upload.
    let mut client = connect(fe);
    let mut upload = client.try_clone().expect("clone");
    thread::spawn(move || {
        let head = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 30000000\r\n\r\n";
        let _ = upload.write_all(head.as_bytes());
        let _ = upload.write_all(&vec![b'y'; 30_000_000]);
    });
    assert!(read_to(&mut client, "</html>\n").starts_with("HTTP/1.1 502 "));
    assert_eq!(status(fe, "GET / HT"), "HTTP/1.1 408 Request Time-out");
    assert_eq!(
        status(fe, "G(T / HTTP/1.1\r\n\r\n"),
        "HTTP/1.1 400 Bad request"
    );
    drop(client);
    drop(proxy);
}

const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

/// Whether nothing at all comes for a while.
fn silent(client: &mut TcpStream) -> bool {
    client
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let nothing = client.read(&mut [0; 1]).is_err();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    nothing
}

/// Holds the only place with one connection, then expects a second one to be
/// served when the first ends, without anything woken before.
fn one_at_a_time(global_limit: u32, frontend: &str) {
    let (one, two) = (free_port(), free_port());
    let proxy = Proxying::with(
        &format!(
            "{DEFAULTS}frontend fe\n{frontend}    bind 127.0.0.1:{one}\n    \
             bind 127.0.0.1:{two}\n    http-request return status 200\n"
        ),
        2,
        global_limit,
    );
    // Listeners with nothing to accept take no place.
    let mut first = connect(two);
    assert!(exchange(&mut first, GET, "\r\n\r\n").starts_with("HTTP/1.1 200"));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let shared = proxy.shared.clone();
    let released = shared.released.notified();
    tokio::pin!(released);
    released.as_mut().enable();

    let mut second = connect(one);
    second.write_all(GET.as_bytes()).expect("send");
    assert!(silent(&mut second), "served beyond the limit");
    let woken = runtime.block_on(async {
        tokio::select! {
            biased;
            () = &mut released => true,
            () = std::future::ready(()) => false,
        }
    });
    assert!(!woken, "waiters woken although no connection ended");
    assert_eq!(proxy.shared.connections.load(Ordering::Relaxed), 1);

    drop(first);
    assert!(read_to(&mut second, "\r\n\r\n").starts_with("HTTP/1.1 200"));
    runtime.block_on(released);
    drop(second);
    // Every place is given back, and none twice.
    let mut third = connect(two);
    assert!(exchange(&mut third, GET, "\r\n\r\n").starts_with("HTTP/1.1 200"));
    assert_eq!(proxy.shared.connections.load(Ordering::Relaxed), 1);
    drop(third);
    drop(proxy);
}

#[test]
fn a_frontend_limit_holds_across_its_sockets() {
    one_at_a_time(100, "    maxconn 1\n");
}

#[test]
fn the_process_limit_is_reached_and_released() {
    one_at_a_time(1, "");
}

#[test]
fn streams_and_failed_sessions_are_logged() {
    let (port, _seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let syslog = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    syslog
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let log = syslog.local_addr().expect("address").port();
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{port}\n    \
         log 127.0.0.1:{log} format raw local0\n    \
         log-format \"%ST %B %U %ts %b/%s %ac/%fc/%bc/%sc/%rc %{{+Q}}r\"\n"
    ));
    let line = || {
        let mut buffer = [0; 1024];
        let read = syslog.recv(&mut buffer).expect("a line");
        String::from_utf8_lossy(&buffer[..read]).into_owned()
    };
    let mut client = connect(fe);
    client
        .write_all(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
        .expect("send");
    read_to(&mut client, "ok");
    assert_eq!(line(), "200 51 39 -- li/s 1/1/0/0/0 \"GET /a HTTP/1.1\"\n");

    let mut client = connect(fe);
    client.write_all(b"G( / HTTP/1.1\r\n\r\n").expect("send");
    read_to(&mut client, "");
    // the first connection may still be counted
    let refused = line();
    assert!(refused.starts_with("400 0 0 PR li/<NOSRV> "), "{refused}");
    assert!(refused.ends_with("/0/0/0 \"<BADREQ>\"\n"), "{refused}");
}

/// `timeout server` ends what a tunnel's client is sent, not what has already
/// been taken from the server for a client which reads it late.
#[test]
fn a_silent_server_of_a_tunnel_loses_nothing_it_sent() {
    const SENT: usize = 16 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let server = listener.local_addr().expect("address").port();
    thread::spawn(move || {
        let (mut peer, _) = listener.accept().expect("accept");
        let mut head = [0; 1024];
        assert!(peer.read(&mut head).expect("request") > 0);
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").expect("answer");
        // What the client has not made room for stays unsent.
        let _ = peer.write_all(&vec![b'x'; SENT]);
        thread::sleep(Duration::from_secs(8));
    });
    let port = free_port();
    let _proxying = Proxying::start(&format!(
        "defaults\n mode http\n timeout client 10s\n timeout server 500ms\n timeout connect 5s\n\
         listen li\n bind 127.0.0.1:{port}\n server s1 127.0.0.1:{server}\n"
    ));
    let mut client = connect(port);
    client
        .write_all(b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n")
        .expect("request");
    thread::sleep(Duration::from_millis(1500));
    let mut got = Vec::new();
    client.read_to_end(&mut got).expect("the tunnel");
    let head = got.windows(4).position(|w| w == b"\r\n\r\n").expect("head") + 4;
    assert_eq!(got.len() - head, SENT);
}

#[test]
fn a_stream_answered_early_ends_before_its_request_does() {
    let syslog = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    syslog
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let log = syslog.local_addr().expect("address").port();
    let (answering, _seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let fe = free_port();
    let _proxy = Proxying::start(&format!(
        "{DEFAULTS}listen li\n    bind 127.0.0.1:{fe}\n    server s 127.0.0.1:{answering}\n    \
         http-request deny if {{ path /deny }}\n    log 127.0.0.1:{log} format raw local0\n    \
         log-format \"%ST %ts %b/%s\"\n"
    ));
    let line = || {
        let mut buffer = [0; 1024];
        let read = syslog
            .recv(&mut buffer)
            .expect("a line while the body is outstanding");
        String::from_utf8_lossy(&buffer[..read]).into_owned()
    };
    let mut client = connect(fe);
    let head = "POST /deny HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab";
    client.write_all(head.as_bytes()).expect("send");
    assert_eq!(line(), "403 PR li/<NOSRV>\n");
    // What is left is read, and the next request then served.
    client
        .write_all(b"cdGET /a HTTP/1.1\r\nHost: a\r\n\r\n")
        .expect("send");
    assert!(read_to(&mut client, "ok").contains("200 OK"));
    assert_eq!(line(), "200 -- li/s\n");
}

/// What the command line at `path` answers to `commands`.
pub(crate) fn command(path: &Path, commands: &str) -> String {
    let mut client = std::os::unix::net::UnixStream::connect(path).expect("connect");
    client.write_all(commands.as_bytes()).expect("send");
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("half-close");
    let mut answer = String::new();
    client.read_to_string(&mut answer).expect("answer");
    answer
}

#[test]
fn the_command_line_changes_where_requests_go() {
    let (one, _first) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1");
    let (two, _second) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n2");
    let port = free_port();
    let path = std::env::temp_dir().join(format!("hap-cli-{}-{port}", std::process::id()));
    let proxy = Proxying::start(&format!(
        "global\n    stats socket {} level admin\ndefaults\n    mode http\n    \
         timeout client 5s\n    timeout server 5s\n    timeout connect 5s\nlisten l\n    \
         bind 127.0.0.1:{port}\n    balance roundrobin\n    server a 127.0.0.1:{one}\n    \
         server b 127.0.0.1:{two} disabled\n",
        path.display()
    ));
    let served = || {
        let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n")
            .expect("send");
        let mut response = String::new();
        client.read_to_string(&mut response).expect("response");
        response.chars().last()
    };
    assert_eq!([served(), served()], [Some('1'), Some('1')]);
    assert_eq!(
        command(&path, "show cli level;echo done\n"),
        "admin\n\ndone\n\n"
    );
    assert_eq!(
        command(
            &path,
            "set server l/a state maint;set server l/b state ready\n"
        ),
        "\n\n"
    );
    assert_eq!([served(), served()], [Some('2'), Some('2')]);
    let stats = command(&path, "show stat l 4 -1\n");
    assert!(stats.contains("\nl,a,0,0,0,1,,2,"), "{stats}");
    assert!(stats.contains(",MAINT,"), "{stats}");
    let unknown = command(&path, "nonsense\n");
    assert!(
        unknown.starts_with("Unknown command: 'nonsense'"),
        "{unknown}"
    );
    drop(proxy);
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_stopped_frontend_closes_the_connections_it_keeps() {
    let (backend, _seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let port = free_port();
    let path = std::env::temp_dir().join(format!("hap-stop-{}-{port}", std::process::id()));
    let proxy = Proxying::start(&format!(
        "global\n    stats socket {} level admin\ndefaults\n    mode http\n    \
         timeout client 5s\n    timeout server 5s\n    timeout connect 5s\nlisten l\n    \
         bind 127.0.0.1:{port}\n    server a 127.0.0.1:{backend}\n",
        path.display()
    ));
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut get = || {
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n")
            .expect("send");
        let mut response = Vec::new();
        let mut buffer = [0; 1024];
        while !response.ends_with(b"\r\n\r\nok") {
            let n = client.read(&mut buffer).expect("response");
            assert_ne!(n, 0, "closed early");
            response.extend_from_slice(&buffer[..n]);
        }
        String::from_utf8_lossy(&response).to_lowercase()
    };
    command(&path, "disable frontend l\n");
    assert!(!get().contains("connection: close"));
    command(&path, "enable frontend l;shutdown frontend l\n");
    assert!(get().contains("connection: close"));
    assert_eq!(client.read(&mut [0; 1]).expect("end"), 0);
    drop(proxy);
    let _ = std::fs::remove_file(path);
}

/// A request and a response rule which wait: for the client's body, and for a time.
#[test]
fn lua_actions_wait_and_go_on() {
    let script = std::env::temp_dir().join(format!("hap-proxy-wait-{}.lua", std::process::id()));
    std::fs::write(
        &script,
        "core.register_action('body', {'http-req'}, function(txn)\n\
           txn:set_var('txn.n', (txn:get_var('txn.n') or 0) + 1)\n\
           if txn:get_var('txn.n') < 2 then return act.YIELD end\n\
           -- A function which returns nothing would leave the `YIELD` of before.\n\
           return act.CONTINUE\n\
         end)\n\
         core.register_action('nap', {'http-res'}, function(txn) core.msleep(30) end)\n",
    )
    .expect("script");
    let (server_port, _seen) = server(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi");
    let port = free_port();
    let proxying = Proxying::start(&format!(
        "global\n tune.lua.bool-sample-conversion normal\n lua-load {}\n\
         defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 1s\n\
         listen l\n bind 127.0.0.1:{port}\n http-request lua.body\n http-response lua.nap\n\
         server s 127.0.0.1:{server_port}\n",
        script.display()
    ));
    let _ = std::fs::remove_file(&script);
    // The action returns `act.YIELD` until more of the body has come.
    let mut client = connect(port);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n")
        .expect("head");
    assert!(silent(&mut client));
    let started = std::time::Instant::now();
    client.write_all(b"ab").expect("body");
    let response = read_to(&mut client, "hi");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(started.elapsed() >= Duration::from_millis(30));
    // A client which leaves a waiting action ends the stream.
    let mut client = connect(port);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n")
        .expect("head");
    client
        .shutdown(std::net::Shutdown::Write)
        .expect("half-close");
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).expect("closed");
    assert!(rest.is_empty(), "{rest:?}");
    drop(proxying);
}

/// A thread may see `enable frontend` without ever having seen the frontend
/// paused, and its listener has to stand that.
#[test]
fn a_frontend_disabled_and_enabled_at_once_serves_on() {
    let (backend, _seen) = server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let port = free_port();
    let path = std::env::temp_dir().join(format!("hap-again-{}-{port}", std::process::id()));
    let proxy = Proxying::with(
        &format!(
            "global\n    stats socket {} level admin\ndefaults\n    mode http\n    \
             timeout client 5s\n    timeout server 5s\n    timeout connect 5s\nlisten l\n    \
             bind 127.0.0.1:{port}\n    server a 127.0.0.1:{backend}\n",
            path.display()
        ),
        2,
        100,
    );
    for round in 0..100 {
        assert_eq!(
            command(&path, "disable frontend l;enable frontend l\n"),
            "\n\n",
            "round {round}"
        );
        let mut client = connect(port);
        let answer = exchange(
            &mut client,
            "GET / HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n",
            "ok",
        );
        assert!(answer.starts_with("HTTP/1.1 200"), "{round}: {answer}");
    }
    drop(proxy);
    let _ = std::fs::remove_file(path);
}

#[test]
fn paused_listeners_refuse_and_resume() {
    let port = free_port();
    let proxying = Proxying::start(&format!(
        "defaults\n mode http\n timeout client 5s\n\
         frontend fe\n bind 127.0.0.1:{port}\n http-request return status 200\n"
    ));
    let mut kept = connect(port);
    let request = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    exchange(&mut kept, request, "\r\n\r\n");
    let shared = &proxying.shared;
    assert!(runtime::control::pause_all(shared));
    assert_eq!(shared.states[0].status(), runtime::Status::Paused);
    let refused = TcpStream::connect(("127.0.0.1", port));
    assert_eq!(
        refused.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::ConnectionRefused)
    );
    // What was accepted goes on.
    exchange(&mut kept, request, "\r\n\r\n");
    runtime::control::resume_all(shared);
    assert_eq!(shared.states[0].status(), runtime::Status::Open);
    exchange(&mut connect(port), request, "\r\n\r\n");
}

/// A command of a script which waits for input has the end of it after `stats timeout`, and still answers.
#[test]
fn a_command_of_a_script_stops_waiting_for_a_silent_client() {
    let port = free_port();
    let script = std::env::temp_dir().join(format!("hap-cli-lua-{}-{port}", std::process::id()));
    let path = script.with_extension("sock");
    std::fs::write(
        &script,
        "core.register_cli({'w'}, 'w: wait', function(a) a:send('got ' .. a:getline() .. '.\\n') end)\n",
    )
    .expect("script");
    let _proxy = Proxying::start(&format!(
        "global\n tune.lua.bool-sample-conversion normal\n lua-load {}\n stats timeout 300ms\n \
         stats socket {} level admin\n",
        script.display(),
        path.display()
    ));
    let _ = std::fs::remove_file(&script);
    let mut client = std::os::unix::net::UnixStream::connect(&path).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("limit");
    client.write_all(b"w\n").expect("send");
    let mut answer = String::new();
    client.read_to_string(&mut answer).expect("answer");
    assert_eq!(answer, "got .\n\n");
}
