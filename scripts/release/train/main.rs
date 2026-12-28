//! The load a release build is trained with: `scripts/release/build.sh` runs it
//! against the instrumented `haproxy`, which writes down what it does most.
//!
//!     train HAPROXY WORKDIR [--skip kind,kind] [--scale PERCENT]
//!
//! Everything is on the loopback interface. Two processes of `HAPROXY` run: the
//! "front" takes clear HTTP/1 from here and speaks HTTP/2, TLS, HTTP/3 and the
//! rest to the "back", which has the rules and serves or forwards each request,
//! so that both sides of each protocol are exercised. The origin behind the back
//! and the clients in front are this program. It needs `std` alone.
//!
//! Kinds which `--skip` can leave out, to measure what a profile does for loads
//! it has not seen: h1, h2, tls, quic, tcp, large, compression, cache, lua, rules.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, String>;

const EC_PEM: [&str; 2] = [
    include_str!("../../../crates/hap-tls/src/client/testdata/server.crt"),
    include_str!("../../../crates/hap-tls/src/client/testdata/server.key"),
];
/// A key for the loopback interface only, made for this.
const RSA_PEM: &str = include_str!("rsa.pem");

const BROWSER: &str = "sec-ch-ua: \"Chromium\";v=\"130\", \"Not?A_Brand\";v=\"99\"\r\nsec-ch-ua-mobile: ?0\r\n\
sec-ch-ua-platform: \"Linux\"\r\nupgrade-insecure-requests: 1\r\n\
user-agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\n\
accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n\
sec-fetch-site: same-origin\r\nsec-fetch-mode: navigate\r\nsec-fetch-dest: document\r\n\
referer: https://a.example/index.html\r\naccept-language: en-GB,en-US;q=0.9,en;q=0.8\r\n\
cookie: session=0123456789abcdef0123456789abcdef; theme=dark\r\n";

const LUA: &str = r#"
core.register_fetches("train_fetch", function(txn) return string.upper(txn.sf:method()) .. ":" .. txn.f:path() end)
core.register_converters("train_conv", function(s) return (s:reverse()) end)
core.register_action("train_act", { "http-req" }, function(txn)
  local n = 0
  for name, values in pairs(txn.http:req_get_headers()) do n = n + 1 end
  txn:set_var("txn.headers", n)
  txn.http:req_set_header("x-lua", string.format("%d", n))
end)
core.register_service("train_service", "http", function(applet)
  local body = "hello from lua " .. applet.path .. "\n"
  applet:set_status(200)
  applet:add_header("content-length", #body)
  applet:add_header("content-type", "text/plain")
  applet:start_response()
  applet:send(body)
end)
"#;

// ---------------------------------------------------------------- the origin

fn line(reader: &mut BufReader<TcpStream>) -> Option<String> {
    let mut s = String::new();
    (reader.read_line(&mut s).ok()? > 0).then(|| s.trim_end().to_string())
}

/// The head of a message: its first line and the headers, names in lower case.
fn head(reader: &mut BufReader<TcpStream>) -> Option<(String, Vec<(String, String)>)> {
    let first = line(reader)?;
    let mut headers = Vec::new();
    loop {
        let h = line(reader)?;
        if h.is_empty() {
            return Some((first, headers));
        }
        let (name, value) = h.split_once(':')?;
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn discard(reader: &mut BufReader<TcpStream>, mut left: u64) -> Option<()> {
    while left > 0 {
        let have = reader.fill_buf().ok()?.len().min(left as usize);
        if have == 0 {
            return None;
        }
        reader.consume(have);
        left -= have as u64;
    }
    Some(())
}

/// Reads and drops a body; the number of its bytes.
fn body(reader: &mut BufReader<TcpStream>, headers: &[(String, String)]) -> Option<u64> {
    if header(headers, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        let mut total = 0;
        loop {
            let size = line(reader)?;
            let size = u64::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            if size == 0 {
                while !line(reader)?.is_empty() {}
                return Some(total);
            }
            discard(reader, size)?;
            line(reader)?;
            total += size;
        }
    }
    let length = header(headers, "content-length").map_or(Some(0), |v| v.parse().ok())?;
    discard(reader, length)?;
    Some(length)
}

fn text(size: usize) -> Vec<u8> {
    let words = b"<p>the quick brown fox jumps over the lazy dog 0123456789</p>\n";
    words.iter().copied().cycle().take(size).collect()
}

/// `/n/SIZE` has a content length, `/c/SIZE` comes chunked, `/s/SIZE` may be
/// cached; a POST is answered with how long it was.
fn origin(stream: TcpStream) -> Option<()> {
    let mut out = stream.try_clone().ok()?;
    let mut reader = BufReader::with_capacity(32 << 10, stream);
    loop {
        let (first, headers) = head(&mut reader)?;
        let mut words = first.split(' ');
        let (method, target) = (words.next()?, words.next()?);
        if header(&headers, "expect").is_some() {
            out.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").ok()?;
        }
        let received = body(&mut reader, &headers)?;
        let path = target.split('?').next()?;
        let size: usize = path.rsplit('/').next()?.parse().unwrap_or(64);
        let close = header(&headers, "connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let kind = if path.contains("/html/") {
            "text/html"
        } else {
            "application/octet-stream"
        };
        let mut answer =
            format!("HTTP/1.1 200 OK\r\nserver: train\r\ncontent-type: {kind}\r\n").into_bytes();
        if path.contains("/s/") {
            answer.extend_from_slice(b"cache-control: max-age=60\r\netag: \"abc\"\r\n");
        }
        if method == "POST" {
            let said = format!("{received}\n");
            answer.extend(format!("content-length: {}\r\n\r\n{said}", said.len()).bytes());
        } else if path.contains("/c/") {
            answer.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
            for piece in text(size).chunks(4000) {
                answer.extend(format!("{:x}\r\n", piece.len()).bytes());
                answer.extend_from_slice(piece);
                answer.extend_from_slice(b"\r\n");
            }
            answer.extend_from_slice(b"0\r\n\r\n");
        } else {
            answer.extend(format!("content-length: {size}\r\n\r\n").bytes());
            if method != "HEAD" {
                answer.extend(text(size));
            }
        }
        out.write_all(&answer).ok()?;
        if close {
            return Some(());
        }
    }
}

// ---------------------------------------------------------------- the clients

#[derive(Clone)]
struct Case {
    name: &'static str,
    kind: &'static str,
    port: u16,
    /// Requests in all, over this many connections at a time.
    requests: usize,
    connections: usize,
    /// Requests on a connection before it is closed; 0 keeps it.
    per_connection: usize,
    method: &'static str,
    paths: &'static [&'static str],
    headers: &'static str,
    upload: usize,
    chunked_upload: bool,
    status: &'static [u16],
}

const CASE: Case = Case {
    name: "",
    kind: "h1",
    port: 0,
    requests: 1000,
    connections: 16,
    per_connection: 0,
    method: "GET",
    paths: &["/n/100"],
    headers: "",
    upload: 0,
    chunked_upload: false,
    status: &[200],
};

struct Connection {
    reader: BufReader<TcpStream>,
    out: TcpStream,
}

fn connect(port: u16) -> Result<Connection> {
    let stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect to {port}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_nodelay(true).ok();
    let out = stream.try_clone().map_err(|e| e.to_string())?;
    Ok(Connection {
        reader: BufReader::with_capacity(32 << 10, stream),
        out,
    })
}

fn request(case: &Case, n: usize, last: bool) -> Vec<u8> {
    let path = case.paths[n % case.paths.len()];
    let close = if last { "connection: close\r\n" } else { "" };
    let mut r = format!(
        "{} {path} HTTP/1.1\r\nhost: a.example\r\n{}{close}",
        case.method, case.headers
    )
    .into_bytes();
    if case.chunked_upload {
        r.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
        for piece in text(case.upload).chunks(7000) {
            r.extend(format!("{:x}\r\n", piece.len()).bytes());
            r.extend_from_slice(piece);
            r.extend_from_slice(b"\r\n");
        }
        r.extend_from_slice(b"0\r\n\r\n");
    } else if case.upload > 0 {
        r.extend(format!("content-length: {}\r\n\r\n", case.upload).bytes());
        r.extend(text(case.upload));
    } else {
        r.extend_from_slice(b"\r\n");
    }
    r
}

/// The status of the next response, its body read and dropped.
fn response(c: &mut Connection, method: &str) -> Result<u16> {
    loop {
        let (first, headers) =
            head(&mut c.reader).ok_or("the connection ended before a response")?;
        let status: u16 = first
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("status line {first:?}"))?;
        if status == 100 {
            continue;
        }
        if method != "HEAD" && status != 204 && status != 304 {
            let framed = header(&headers, "content-length").is_some()
                || header(&headers, "transfer-encoding").is_some();
            if framed {
                body(&mut c.reader, &headers).ok_or("a response body ended early")?;
            } else {
                std::io::copy(&mut c.reader, &mut std::io::sink()).map_err(|e| e.to_string())?;
            }
        }
        return Ok(status);
    }
}

fn run(case: &Case) -> Result<()> {
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..case.connections)
            .map(|_| {
                scope.spawn(|| -> Result<()> {
                    let mut open: Option<(Connection, usize)> = None;
                    loop {
                        let n = next.fetch_add(1, Ordering::Relaxed);
                        if n >= case.requests {
                            return Ok(());
                        }
                        let (mut c, served) = match open.take() {
                            Some(kept) => kept,
                            None => (connect(case.port)?, 0),
                        };
                        let last = served + 1 == case.per_connection;
                        c.out
                            .write_all(&request(case, n, last))
                            .map_err(|e| format!("write: {e}"))?;
                        let status = response(&mut c, case.method)?;
                        if !case.status.contains(&status) {
                            return Err(format!("status {status}, expected {:?}", case.status));
                        }
                        if !last {
                            open = Some((c, served + 1));
                        }
                    }
                })
            })
            .collect();
        for worker in workers {
            worker
                .join()
                .map_err(|_| "a client panicked".to_string())??;
        }
        Ok::<(), String>(())
    })
    .map_err(|e| format!("case '{}': {e}", case.name))
}

/// Requests which are refused, broken off or never finished.
fn rough(port: u16) -> Result<()> {
    for i in 0..100 {
        let mut c = connect(port)?;
        let sent: &[u8] = match i % 4 {
            0 => b"GET / HTTP/1.1\r\nbad header\r\n\r\n",
            1 => b"GET / HT",
            2 => b"POST /n/10 HTTP/1.1\r\nhost: a\r\ncontent-length: 100\r\n\r\nhalf",
            _ => b"GET /n/100000 HTTP/1.1\r\nhost: a\r\n\r\n",
        };
        c.out.write_all(sent).map_err(|e| e.to_string())?;
        if i % 4 == 0 {
            response(&mut c, "GET")?;
        }
        // Dropped here, with the request or its answer half way.
    }
    Ok(())
}

// ---------------------------------------------------------------- the proxies

struct Proxy {
    name: &'static str,
    child: Child,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proxy {
    fn start(
        haproxy: &Path,
        work: &Path,
        name: &'static str,
        config: &str,
        port: u16,
    ) -> Result<Proxy> {
        let file = work.join(format!("{name}.cfg"));
        std::fs::write(&file, config).map_err(|e| format!("{}: {e}", file.display()))?;
        let log =
            std::fs::File::create(work.join(format!("{name}.err"))).map_err(|e| e.to_string())?;
        let child = Command::new(haproxy)
            .arg("-db")
            .arg("-f")
            .arg(&file)
            .env("LLVM_PROFILE_FILE", work.join(format!("{name}-%m.profraw")))
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log)
            .spawn()
            .map_err(|e| format!("{}: {e}", haproxy.display()))?;
        let mut proxy = Proxy { name, child };
        let began = Instant::now();
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            if proxy.child.try_wait().map_err(|e| e.to_string())?.is_some()
                || began.elapsed() > Duration::from_secs(20)
            {
                let said =
                    std::fs::read_to_string(work.join(format!("{name}.err"))).unwrap_or_default();
                return Err(format!("the {name} process does not start:\n{said}"));
            }
            thread::sleep(Duration::from_millis(20));
        }
        Ok(proxy)
    }

    /// Soft-stops it, on which it writes its profile.
    fn stop(&mut self) -> Result<()> {
        let sent = Command::new("sh")
            .arg("-c")
            .arg(format!("kill -s USR1 {}", self.child.id()))
            .status()
            .map_err(|e| e.to_string())?;
        let began = Instant::now();
        while sent.success() && began.elapsed() < Duration::from_secs(60) {
            if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("the {} process ended with {status}", self.name));
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err(format!("the {} process does not stop", self.name))
    }
}

/// Ports which are free for TCP and UDP, below the range the system hands out.
fn ports(count: usize) -> Result<Vec<u16>> {
    let mut found = Vec::new();
    let mut held = Vec::new();
    let start = 20000 + (std::process::id() % 400) as u16 * 20;
    for port in (start..32000).chain(20000..start) {
        if let (Ok(t), Ok(u)) = (
            TcpListener::bind(("127.0.0.1", port)),
            UdpSocket::bind(("127.0.0.1", port)),
        ) {
            found.push(port);
            held.push((t, u));
            if found.len() == count {
                return Ok(found);
            }
        }
    }
    Err("no free ports".into())
}

#[derive(Clone, Copy)]
struct Ports {
    origin: u16,
    log: u16,
    /// The back's binds.
    h1: u16,
    h2c: u16,
    tls: u16,
    tls_rsa: u16,
    quic: u16,
    tcp: u16,
    /// The front's binds, each a way to the back.
    to_h2c: u16,
    to_tls1: u16,
    to_tls2: u16,
    to_tls_full: u16,
    to_tls_resumed: u16,
    to_rsa: u16,
    to_quic: u16,
    to_quic_new: u16,
}

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n  timeout http-request 10s\n";

fn back_config(p: Ports, work: &Path) -> String {
    let w = work.display();
    let Ports {
        origin,
        log,
        h1,
        h2c,
        tls,
        tls_rsa,
        quic,
        tcp,
        ..
    } = p;
    format!(
        "global
  chroot /
  nbthread 4
  maxconn 2000
  log 127.0.0.1:{log} local0
  stats socket {w}/back.sock level admin
  tune.lua.bool-sample-conversion normal
  lua-load {w}/train.lua
{DEFAULTS}  log global
  option httplog
cache c
  total-max-size 8
  max-object-size 65536
  max-age 60
frontend f
  bind 127.0.0.1:{h1}
  bind 127.0.0.1:{h2c} proto h2
  bind 127.0.0.1:{tls} ssl crt {w}/ec.pem alpn h2,http/1.1
  bind 127.0.0.1:{tls_rsa} ssl crt {w}/rsa.pem alpn h2,http/1.1
  bind quic4@127.0.0.1:{quic} ssl crt {w}/ec.pem alpn h3
  option forwardfor
  unique-id-format %{{+X}}o\\ %ci:%cp_%fi:%fp_%Ts_%rt:%pid
  capture request header user-agent len 64
  capture request header host len 32
  stats enable
  stats uri /stats
  acl static path_beg /n/ /s/
  acl known_host req.hdr(host),lower -m str -f {w}/hosts
  acl number path_reg ^/[a-z]+/[0-9]+$
  acl local src 127.0.0.0/8
  http-request set-var(txn.class) path,map_beg({w}/paths.map,other)
  http-request set-header x-class %[var(txn.class)] if static number local
  http-request set-header x-host known if known_host
  http-request track-sc0 src table st
  http-request deny deny_status 403 no-warn if {{ path_beg /deny }} || {{ sc_conn_cur(0) gt 10000 }}
  http-request redirect location /n/100 if {{ path /redirect }}
  http-request return status 200 content-type text/plain string aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa if {{ path_beg /ret }}
  http-request lua.train_act if {{ path_beg /lua/ }}
  http-request set-header x-fetch %[lua.train_fetch,lua.train_conv] if {{ path_beg /lua/ }}
  http-request use-service lua.train_service if {{ path_beg /lua/service }}
  http-request set-header x-len %[req.body_size] if METH_POST
  filter cache c
  filter compression
  http-request cache-use c if {{ path_beg /s/ }}
  http-response cache-store c
  compression algo gzip
  compression type text/html text/plain
  http-response set-header x-served-by train
  http-response del-header server
  default_backend o
backend st
  stick-table type ip size 1k expire 30s store conn_cur,http_req_rate(10s),gpc0
backend o
  balance roundrobin
  option httpchk GET /n/10
  cookie SRV insert indirect nocache
  server o1 127.0.0.1:{origin} cookie a check inter 100ms
  server o2 127.0.0.1:{origin} cookie b check inter 100ms
  server down 127.0.0.1:1 check inter 100ms
listen t
  mode tcp
  bind 127.0.0.1:{tcp}
  log global
  option tcplog
  tcp-request inspect-delay 2s
  tcp-request content accept if {{ req.len gt 0 }}
  option tcp-check
  server o 127.0.0.1:{origin} check inter 100ms
"
    )
}

fn front_config(p: Ports, work: &Path) -> String {
    let _ = work;
    let Ports {
        h2c,
        tls,
        tls_rsa,
        quic,
        ..
    } = p;
    let tls_server = "ssl verify none sni str(a.example)";
    let quic_server = format!("server s quic4@127.0.0.1:{quic} {tls_server} alpn h3");
    let ways: [(u16, &str, String); 8] = [
        (
            p.to_h2c,
            "safe",
            format!("server s 127.0.0.1:{h2c} proto h2"),
        ),
        (
            p.to_tls1,
            "safe",
            format!("server s 127.0.0.1:{tls} {tls_server} alpn http/1.1"),
        ),
        (
            p.to_tls2,
            "safe",
            format!("server s 127.0.0.1:{tls} {tls_server} alpn h2"),
        ),
        (
            p.to_tls_full,
            "never",
            format!("server s 127.0.0.1:{tls} {tls_server} no-ssl-reuse"),
        ),
        (
            p.to_tls_resumed,
            "never",
            format!("server s 127.0.0.1:{tls} {tls_server}"),
        ),
        (
            p.to_rsa,
            "never",
            format!("server s 127.0.0.1:{tls_rsa} {tls_server} no-ssl-reuse"),
        ),
        (p.to_quic, "safe", quic_server.clone()),
        (p.to_quic_new, "never", quic_server),
    ];
    let mut config = format!(
        "global\n  chroot /\n  nbthread 2\n  maxconn 2000\n  expose-experimental-directives\n{DEFAULTS}"
    );
    for (i, (port, reuse, server)) in ways.iter().enumerate() {
        config +=
            &format!("listen way{i}\n  bind 127.0.0.1:{port}\n  http-reuse {reuse}\n  {server}\n");
    }
    config
}

/// The loads, and about how much of the training each is. Kept connections with
/// small messages are most of what a proxy does.
fn cases(p: Ports) -> Vec<Case> {
    const SMALL: &[&str] = &["/n/100", "/n/512", "/c/1000", "/ret/100", "/n/0"];
    const MIXED: &[&str] = &["/n/100", "/ret/100", "/html/n/2000", "/s/200", "/n/1024"];
    const LARGE: &[&str] = &["/n/200000", "/c/100000", "/n/1000000", "/n/30000"];
    const RULES: &[&str] = &["/n/100", "/deny/1", "/redirect", "/ret/1", "/x/100"];
    const GZIP: &str = "accept-encoding: gzip, deflate, br\r\n";
    let c = |name, kind, port, requests| Case {
        name,
        kind,
        port,
        requests,
        ..CASE
    };
    let mut all = vec![
        Case {
            paths: SMALL,
            connections: 32,
            ..c("h1 kept", "h1", p.h1, 60_000)
        },
        Case {
            paths: SMALL,
            headers: BROWSER,
            ..c("h1 browser", "h1", p.h1, 30_000)
        },
        Case {
            per_connection: 1,
            ..c("h1 closed", "h1", p.h1, 4_000)
        },
        Case {
            paths: MIXED,
            per_connection: 20,
            ..c("h1 reconnect", "h1", p.h1, 8_000)
        },
        Case {
            connections: 1,
            ..c("h1 alone", "h1", p.h1, 3_000)
        },
        Case {
            method: "HEAD",
            ..c("h1 head", "h1", p.h1, 2_000)
        },
        Case {
            paths: RULES,
            status: &[200, 403, 302],
            ..c("rules", "rules", p.h1, 6_000)
        },
        Case {
            paths: LARGE,
            connections: 8,
            ..c("download", "large", p.h1, 800)
        },
        Case {
            method: "POST",
            upload: 200,
            ..c("small upload", "h1", p.h1, 6_000)
        },
        Case {
            method: "POST",
            upload: 300_000,
            connections: 8,
            ..c("upload", "large", p.h1, 300)
        },
        Case {
            method: "POST",
            upload: 50_000,
            chunked_upload: true,
            connections: 8,
            ..c("chunked upload", "large", p.h1, 500)
        },
        Case {
            paths: &["/html/n/8000", "/html/c/50000"],
            headers: GZIP,
            ..c("compression", "compression", p.h1, 2_000)
        },
        Case {
            paths: &["/s/100", "/s/8000", "/s/30000"],
            ..c("cache", "cache", p.h1, 8_000)
        },
        Case {
            paths: &["/lua/100", "/lua/service"],
            headers: BROWSER,
            ..c("lua", "lua", p.h1, 3_000)
        },
        Case {
            paths: MIXED,
            headers: BROWSER,
            connections: 32,
            ..c("h2", "h2", p.to_h2c, 20_000)
        },
        Case {
            paths: LARGE,
            connections: 8,
            ..c("h2 download", "h2", p.to_h2c, 400)
        },
        Case {
            method: "POST",
            upload: 100_000,
            connections: 8,
            ..c("h2 upload", "h2", p.to_h2c, 300)
        },
        Case {
            paths: MIXED,
            headers: BROWSER,
            ..c("tls h1", "tls", p.to_tls1, 15_000)
        },
        Case {
            paths: MIXED,
            headers: BROWSER,
            ..c("tls h2", "tls", p.to_tls2, 15_000)
        },
        Case {
            paths: LARGE,
            connections: 8,
            ..c("tls download", "tls", p.to_tls1, 600)
        },
        Case {
            method: "POST",
            upload: 300_000,
            connections: 8,
            ..c("tls upload", "tls", p.to_tls1, 200)
        },
        Case {
            paths: LARGE,
            connections: 8,
            ..c("tls h2 download", "tls", p.to_tls2, 300)
        },
        Case {
            per_connection: 1,
            ..c("tls handshakes", "tls", p.to_tls_full, 600)
        },
        Case {
            per_connection: 1,
            ..c("tls resumed", "tls", p.to_tls_resumed, 600)
        },
        Case {
            per_connection: 1,
            ..c("tls rsa handshakes", "tls", p.to_rsa, 200)
        },
        Case {
            paths: MIXED,
            headers: BROWSER,
            ..c("h3", "quic", p.to_quic, 10_000)
        },
        Case {
            paths: LARGE,
            connections: 4,
            ..c("h3 download", "quic", p.to_quic, 200)
        },
        Case {
            method: "POST",
            upload: 100_000,
            connections: 4,
            ..c("h3 upload", "quic", p.to_quic, 150)
        },
        Case {
            per_connection: 1,
            connections: 8,
            ..c("quic handshakes", "quic", p.to_quic_new, 300)
        },
    ];
    // TCP mode carries HTTP to the origin here; the proxy does not look.
    all.push(Case {
        paths: SMALL_TCP,
        ..c("tcp", "tcp", p.tcp, 10_000)
    });
    all.push(Case {
        per_connection: 1,
        ..c("tcp closed", "tcp", p.tcp, 1_000)
    });
    all.push(Case {
        paths: LARGE,
        connections: 8,
        ..c("tcp download", "tcp", p.tcp, 400)
    });
    all
}

const SMALL_TCP: &[&str] = &["/n/100", "/n/1000", "/c/3000"];

fn cli(work: &Path) -> Result<()> {
    for _ in 0..30 {
        for command in [
            "show info",
            "show stat",
            "show table st",
            "show servers state",
            "show activity",
            "show sess",
            "show cache",
            "show pools",
        ] {
            let mut socket = UnixStream::connect(work.join("back.sock"))
                .map_err(|e| format!("the stats socket: {e}"))?;
            socket.set_read_timeout(Some(Duration::from_secs(10))).ok();
            socket
                .write_all(format!("{command}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            let mut answer = Vec::new();
            socket
                .read_to_end(&mut answer)
                .map_err(|e| format!("{command}: {e}"))?;
        }
    }
    Ok(())
}

fn train(haproxy: &Path, work: &Path, skip: &HashSet<String>, scale: usize) -> Result<()> {
    let free = ports(17)?;
    let p = Ports {
        origin: free[0],
        log: free[1],
        h1: free[2],
        h2c: free[3],
        tls: free[4],
        tls_rsa: free[5],
        quic: free[6],
        tcp: free[7],
        to_h2c: free[8],
        to_tls1: free[9],
        to_tls2: free[10],
        to_tls_full: free[11],
        to_tls_resumed: free[12],
        to_rsa: free[13],
        to_quic: free[14],
        to_quic_new: free[15],
    };
    let write = |name: &str, data: &str| {
        std::fs::write(work.join(name), data).map_err(|e| format!("{name}: {e}"))
    };
    write("train.lua", LUA)?;
    write("hosts", "a.example\nb.example\n")?;
    write(
        "paths.map",
        "/n/ plain\n/s/ cached\n/html/ page\n/c/ chunked\n",
    )?;
    write("ec.pem", &EC_PEM.concat())?;
    write("rsa.pem", RSA_PEM)?;

    let listener =
        TcpListener::bind(("127.0.0.1", p.origin)).map_err(|e| format!("origin: {e}"))?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || origin(stream));
        }
    });
    let sink = UdpSocket::bind(("127.0.0.1", p.log)).map_err(|e| format!("log sink: {e}"))?;
    thread::spawn(move || {
        let mut datagram = [0; 4096];
        while sink.recv(&mut datagram).is_ok() {}
    });

    let mut back = Proxy::start(haproxy, work, "back", &back_config(p, work), p.h1)?;
    let mut front = Proxy::start(haproxy, work, "front", &front_config(p, work), p.to_h2c)?;
    // A first health check, so that no request finds the servers unchecked.
    thread::sleep(Duration::from_millis(300));
    for mut case in cases(p) {
        if skip.contains(case.kind) {
            continue;
        }
        case.requests = (case.requests * scale / 100).max(case.connections);
        let began = Instant::now();
        run(&case)?;
        eprintln!(
            "  {:20} {:7} requests {:6.1}s",
            case.name,
            case.requests,
            began.elapsed().as_secs_f64()
        );
    }
    if !skip.contains("h1") {
        rough(p.h1)?;
    }
    cli(work)?;
    front.stop()?;
    back.stop()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(haproxy), Some(work)) = (args.next(), args.next()) else {
        eprintln!("usage: train HAPROXY WORKDIR [--skip kind,kind] [--scale PERCENT]");
        std::process::exit(2);
    };
    let (mut skip, mut scale) = (HashSet::new(), 100);
    while let Some(option) = args.next() {
        match (option.as_str(), args.next()) {
            ("--skip", Some(kinds)) => {
                skip.extend(kinds.split(',').filter(|k| !k.is_empty()).map(String::from))
            }
            ("--scale", Some(n)) if n.parse::<usize>().is_ok() => scale = n.parse().unwrap_or(100),
            _ => {
                eprintln!("train: unknown option {option}");
                std::process::exit(2);
            }
        }
    }
    if let Err(message) = train(&PathBuf::from(haproxy), &PathBuf::from(work), &skip, scale) {
        eprintln!("training failed: {message}");
        std::process::exit(1);
    }
}
