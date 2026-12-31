//! Binding what the configuration listens on: the `stats socket` lines and the
//! `bind` lines of proxies. Accepting connections is the runtime's.
//!
//! C: `bind_listeners()`, `protocol_bind_all()`.

use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

use hap_config::bind::{Member, line_listeners};
use hap_config::diag::Diagnostics;
use hap_config::global::{BindLine, Global};
use hap_config::proxy::Proxy;
use hap_config::sections::log_forward::LogForward;
use hap_config::sections::peers::PeersSection;
use hap_core::addr::{Address, Protocol};
use hap_net::{
    BindOptions, Endpoint, ErrorFlags, InheritedFds, OldSockets, Receiver, Status, bind_receiver,
    listener_backlog, not_duplicated,
};
use hap_proxy::{Owner, Planned};
use nix::sys::socket::{SockaddrStorage, getsockname};

/// How often C tries again while old processes still hold addresses.
const RETRIES: u32 = 200;
const RETRY_PAUSE: Duration = Duration::from_millis(10);

/// The processes `-sf` and `-st` name, as start-up talks to them.
pub trait OldProcesses {
    fn any(&self) -> bool;
    /// `SIGTTOU`: stop listening for a moment. Returns how many were reached.
    fn pause(&mut self) -> usize;
    /// `SIGTTIN`: the new process failed, listen again.
    fn resume(&mut self);
}

/// One address of one port.
struct Listener {
    line: Arc<BindLine>,
    owner: Owner,
    /// How messages name the proxy: `frontend x`.
    frontend: (&'static str, Vec<u8>),
    backlog: u32,
    protocol: Protocol,
    endpoint: Endpoint,
    /// The descriptor `fd@` or `sockpair@` names.
    inherited: Option<i32>,
    bound: Option<Listening>,
    /// Its place among the listeners in the order of the configuration.
    declared: usize,
    /// Which of the listeners of its address it is, for one of streams or QUIC.
    member: Option<Member>,
    /// For a listener which shares the socket of another: where that is
    /// declared.
    shares: Option<usize>,
    /// Its address has a listener before this one.
    further: bool,
    /// C makes this many more listeners of a `rhttp@` address, for its shards
    /// and thread groups. Here one serves them.
    clones: usize,
    /// What `bind rhttp@` finds of its server.
    reverse: Option<Status>,
    /// Its proxy has been stopped, so it is never bound.
    stopped: bool,
}

/// What listening has come to.
enum Listening {
    Socket(Receiver),
    /// `bind rhttp@` has a server instead of a socket.
    Reverse,
}

/// Every listener to be, made while the sections are at hand: they are moved to the runtime before the
/// sockets are bound.
pub struct Plan(Vec<Listener>);

/// `max_conn` is what a proxy without `maxconn` gets.
pub fn plan(
    global: &Global,
    config_files: &[Vec<u8>],
    (proxies, forwards, peers): (&[Proxy], &[LogForward], &[PeersSection]),
    max_conn: u32,
) -> Plan {
    let mut all = listeners(global, proxies, forwards, peers, max_conn);
    in_binding_order(&mut all, config_files);
    for listener in all.iter_mut().filter(|l| l.protocol == Protocol::Rhttp) {
        listener.reverse = Some(reverse_status(&listener.line, proxies));
    }
    Plan(all)
}

impl Plan {
    /// The listeners in the order of the configuration.
    pub fn declared(&self) -> Vec<Planned> {
        let mut all: Vec<&Listener> = self.0.iter().collect();
        all.sort_by_key(|l| l.declared);
        let planned = all.into_iter().map(|l| Planned {
            owner: l.owner,
            endpoint: l.endpoint.clone(),
            member: l.member,
            reverse: l.protocol == Protocol::Rhttp,
        });
        planned.collect()
    }

    /// What `HAPROXY_CLI` says of the `stats socket` lines. C tells it with the
    /// checks after reading (`cli_socket_setenv`), so before anything is bound.
    pub fn command_sockets(&self) -> Vec<u8> {
        let mut all: Vec<(usize, &Listener)> = (self.0.iter())
            .filter_map(|l| match l.owner {
                Owner::Cli { bind } => Some((bind, l)),
                _ => None,
            })
            .collect();
        all.sort_by_key(|&(bind, l)| (bind, l.declared));
        let endpoints: Vec<Endpoint> = all
            .iter()
            .map(|(_, l)| match l.endpoint.address {
                // C has asked the socket for its address while reading.
                Address::Fd(fd) => socket_endpoint(fd).unwrap_or_else(|| l.endpoint.clone()),
                _ => l.endpoint.clone(),
            })
            .collect();
        environment_list(&endpoints)
    }

    /// Leaves out the listeners of the frontends `stopped` names.
    pub fn stop(&mut self, stopped: impl Fn(usize) -> bool) {
        for listener in &mut self.0 {
            if let Owner::Frontend { proxy, .. } = listener.owner {
                listener.stopped = stopped(proxy);
            }
        }
    }
}

/// The number of addresses `global` listens on.
pub fn count(global: &Global) -> usize {
    let all = listeners(global, &[], &[], &[], 0);
    all.iter().filter(|l| !l.further).count()
}

/// The listeners which shards and thread groups make beyond one an address.
pub fn further(
    global: &Global,
    proxies: &[Proxy],
    forwards: &[LogForward],
    peers: &[PeersSection],
) -> usize {
    let all = listeners(global, proxies, forwards, peers, 0);
    all.iter().map(|l| usize::from(l.further) + l.clones).sum()
}

/// The sockets of one `bind` line.
fn add(
    all: &mut Vec<Listener>,
    global: &Global,
    line: &BindLine,
    owner: Owner,
    frontend: (&'static str, &[u8]),
    backlog: u32,
) {
    // `tune.quic.listen off` leaves them unbound.
    if line.quic_transport && !global.quic.listen {
        return;
    }
    let shared = Arc::new(line.clone());
    for listen in &line.listen {
        let parsed = &listen.address;
        let Some(protocol) = parsed.protocol else {
            continue;
        };
        let low = parsed.port_low;
        for port in low..=parsed.port_high.max(low) {
            let inherited = match parsed.address {
                Address::Sockpair(fd) | Address::Fd(fd) => Some(fd),
                _ => parsed.fd,
            };
            let endpoint = Endpoint {
                address: parsed.address.clone(),
                port: port as u16,
                mptcp: matches!(protocol, Protocol::Mptcp4 | Protocol::Mptcp6),
                datagram: matches!(
                    protocol,
                    Protocol::Quic4
                        | Protocol::Quic6
                        | Protocol::Udp4
                        | Protocol::Udp6
                        | Protocol::UnixDgram
                        | Protocol::AbnsDgram
                        | Protocol::AbnszDgram
                ),
            };
            let mut members: Vec<Option<Member>> = Vec::new();
            if protocol != Protocol::Rhttp {
                let made = line_listeners(line, protocol, global);
                members = made.into_iter().map(Some).collect();
            }
            let mut clones = 0;
            if members.is_empty() {
                members.push(None);
                clones = line_listeners(line, protocol, global)
                    .len()
                    .saturating_sub(1);
            }
            // Where the listener which binds each shard will be.
            let start = all.len();
            let binds: Vec<Option<usize>> = members
                .iter()
                .map(|member| {
                    let of = member.filter(|m| !m.first)?.shard;
                    let at = members
                        .iter()
                        .position(|m| m.is_some_and(|m| m.first && m.shard == of))?;
                    Some(start + at)
                })
                .collect();
            all.extend(
                members
                    .into_iter()
                    .zip(binds)
                    .enumerate()
                    .map(|(at, (member, shares))| Listener {
                        line: shared.clone(),
                        owner,
                        frontend: (frontend.0, frontend.1.to_vec()),
                        backlog,
                        protocol,
                        endpoint: endpoint.clone(),
                        inherited,
                        bound: None,
                        declared: start + at,
                        member,
                        shares,
                        further: at > 0,
                        clones,
                        reverse: None,
                        stopped: false,
                    }),
            );
        }
    }
}

/// Every socket to bind, `max_conn` being what a proxy without `maxconn` gets.
fn listeners(
    global: &Global,
    proxies: &[Proxy],
    forwards: &[LogForward],
    peers: &[PeersSection],
    max_conn: u32,
) -> Vec<Listener> {
    let mut all = Vec::new();
    for (bind, line) in global.stats.sockets.iter().enumerate() {
        // The CLI frontend's `maxconn`.
        let backlog = global.stats.max_conn.max(0) as u32;
        let frontend = ("frontend", &b"GLOBAL"[..]);
        add(
            &mut all,
            global,
            line,
            Owner::Cli { bind },
            frontend,
            backlog,
        );
    }
    for (proxy, p) in proxies.iter().enumerate().filter(|(_, p)| !p.disabled) {
        let own = if p.max_conn == 0 {
            max_conn
        } else {
            p.max_conn
        };
        for (bind, line) in p.binds.iter().enumerate() {
            let backlog = listener_backlog(line.backlog, p.backlog, line.max_conn, own);
            let frontend = (p.type_name(), p.name.as_slice());
            add(
                &mut all,
                global,
                line,
                Owner::Frontend { proxy, bind },
                frontend,
                backlog,
            );
        }
    }
    for (section, f) in forwards.iter().enumerate() {
        let p = &f.proxy;
        for (bind, line) in p.binds.iter().enumerate() {
            let backlog = listener_backlog(line.backlog, p.backlog, line.max_conn, p.max_conn);
            let frontend = ("frontend", p.name.as_slice());
            add(
                &mut all,
                global,
                line,
                Owner::Forward { section, bind },
                frontend,
                backlog,
            );
        }
    }
    for (section, peers) in peers.iter().enumerate() {
        let Some(p) = &peers.frontend else {
            continue;
        };
        // Three connections for each peer.
        let own = 3 * peers.peers.len() as u32;
        for (bind, line) in peers.bind.iter().enumerate() {
            let backlog = listener_backlog(line.backlog, p.backlog, line.max_conn, own);
            let frontend = ("frontend", p.name.as_slice());
            let owner = Owner::Peers { section, bind };
            add(&mut all, global, line, owner, frontend, backlog);
        }
    }
    all
}

/// C binds protocol by protocol, in this order. Within one, the listeners are
/// in the order in which their lines were read, whatever kind of section they
/// are in. Those which `shards` adds come after all the others, section by
/// section as `check_config_validity` comes to them.
fn in_binding_order(all: &mut [Listener], config_files: &[Vec<u8>]) {
    all.sort_by_cached_key(|l| {
        let added = l.member.is_some_and(|m| m.shard != 0);
        let file = config_files.iter().position(|f| *f == l.line.file);
        let place = if added {
            (0, l.declared, 0)
        } else {
            (file.unwrap_or(usize::MAX), 0, l.line.line)
        };
        (rank(l.protocol).0, added, place)
    });
}

/// The place of a protocol in C's list, and its name in messages.
fn rank(protocol: Protocol) -> (u8, &'static str) {
    match protocol {
        Protocol::Quic6 => (0, "quic6"),
        Protocol::Quic4 => (1, "quic4"),
        Protocol::Rhttp => (2, "rev"),
        Protocol::Mptcp6 => (3, "mptcpv6"),
        Protocol::Mptcp4 => (4, "mptcpv4"),
        Protocol::Tcp6 => (5, "tcpv6"),
        Protocol::Tcp4 => (6, "tcpv4"),
        Protocol::AbnszStream => (7, "abnsz_stream"),
        Protocol::AbnsStream => (8, "abns_stream"),
        Protocol::UnixStream => (9, "unix_stream"),
        Protocol::Sockpair => (10, "sockpair"),
        Protocol::Udp6 => (11, "udp6"),
        Protocol::Udp4 => (12, "udp4"),
        Protocol::AbnszDgram => (13, "abnsz_dgram"),
        Protocol::AbnsDgram => (14, "abns_dgram"),
        Protocol::UnixDgram => (15, "uxdg"),
    }
}

/// What `bind rhttp@` has to say of its server, if it cannot use it
/// (`rhttp_bind_listener`).
fn reverse_status(line: &BindLine, proxies: &[Proxy]) -> Status {
    // Every listener of a line has the name of the last one.
    let name = line.listen.last().and_then(|l| l.text.get(6..));
    let found = hap_proxy::rhttp_target(proxies, name.unwrap_or_default());
    let (flags, message) = match found {
        Ok(_) => (ErrorFlags::empty(), None),
        // `report` adds a full stop to C's own.
        Err(message) => (ErrorFlags::ALERT | ErrorFlags::FATAL, Some(message)),
    };
    Status { flags, message }
}

/// The sockets of the process, listening.
pub type Bound = Vec<(Owner, Option<Receiver>, Option<Member>)>;

/// Reports a `status` which is worth it. `phase` is `Binding` or `Starting`.
fn report(
    phase: &str,
    listener: (&BindLine, Protocol, (&str, &[u8])),
    status: &Status,
    verbose: bool,
    diag: &mut Diagnostics,
) {
    if !verbose
        && !status
            .flags
            .intersects(ErrorFlags::FATAL | ErrorFlags::ABORT)
    {
        return;
    }
    let (line, protocol, (kind, name)) = listener;
    let message = [
        format!("{phase} [").as_bytes(),
        &line.file,
        format!(":{}] for {kind} ", line.line).as_bytes(),
        name,
        format!(": protocol {}: ", rank(protocol).1).as_bytes(),
        status.message.as_deref().unwrap_or_default(),
        b".",
    ]
    .concat();
    if status.flags.contains(ErrorFlags::ALERT) {
        diag.alert(message);
    } else if status.flags.contains(ErrorFlags::WARN) {
        diag.warning(message);
    }
}

/// Binds and listens on whatever is not yet, returning C's error bits.
fn bind_once(
    all: &mut [Listener],
    options: &dyn Fn(&Listener) -> BindOptions,
    (inherited, old_sockets): (&mut InheritedFds, &mut OldSockets),
    verbose: bool,
    diag: &mut Diagnostics,
) -> ErrorFlags {
    let mut flags = ErrorFlags::empty();
    for listener in all
        .iter_mut()
        .filter(|l| l.bound.is_none() && l.shares.is_none() && !l.stopped)
    {
        if let Some(status) = &listener.reverse {
            flags |= status.flags;
            let frontend = (listener.frontend.0, &listener.frontend.1[..]);
            let place = (&*listener.line, listener.protocol, frontend);
            report("Starting", place, status, verbose, diag);
            listener.bound = status.flags.is_empty().then_some(Listening::Reverse);
            continue;
        }
        let options = options(listener);
        // A second claim of a descriptor is a `dup()` of it.
        let owned: Option<OwnedFd> = match listener.inherited.map(|fd| inherited.claim(fd)) {
            Some(Err(error)) if error.raw_os_error() != Some(libc::EBADF) => {
                let status = not_duplicated(&listener.endpoint, &error);
                flags |= status.flags;
                let frontend = (listener.frontend.0, &listener.frontend.1[..]);
                let place = (&*listener.line, listener.protocol, frontend);
                report("Binding", place, &status, verbose, diag);
                continue;
            }
            claimed => claimed.and_then(Result::ok),
        };
        // A socket of the old process instead of a new one.
        let transferred = match listener.inherited {
            None => old_sockets.take(&listener.endpoint, &options),
            Some(_) => None,
        };
        let taken = transferred.is_some();
        let (status, receiver) = bind_receiver(&listener.endpoint, owned.or(transferred), &options);
        let receiver = receiver.map(|r| if taken { r.transferred() } else { r });
        flags |= status.flags;
        let frontend = (listener.frontend.0, &listener.frontend.1[..]);
        let place = (&*listener.line, listener.protocol, frontend);
        report("Binding", place, &status, verbose, diag);
        if !(status.flags & !ErrorFlags::WARN).is_empty() {
            if status.flags.contains(ErrorFlags::ABORT) {
                break;
            }
            continue;
        }
        let Some(receiver) = receiver else {
            continue;
        };
        let (status, receiver) = receiver.listen(&options);
        flags |= status.flags;
        report("Starting", place, &status, verbose, diag);
        listener.bound = receiver.map(Listening::Socket);
        if status.flags.contains(ErrorFlags::ABORT) {
            break;
        }
    }
    flags | share_sockets(all, verbose, diag)
}

/// Gives the listeners of further thread groups the sockets of those they
/// share with. C comes to them after all the others, and says nothing of
/// those whose socket was not bound.
fn share_sockets(all: &mut [Listener], verbose: bool, diag: &mut Diagnostics) -> ErrorFlags {
    let mut flags = ErrorFlags::empty();
    let mut order: Vec<usize> = (0..all.len()).collect();
    // As C comes to them: see `in_binding_order`.
    order.sort_by_key(|&at| all.get(at).map(|l| l.declared));
    for at in order {
        let Some(listener) = all.get(at) else {
            break;
        };
        let (Some(from), None, false) = (listener.shares, &listener.bound, listener.stopped) else {
            continue;
        };
        let source = all.iter().find(|l| l.declared == from);
        let Some(Listening::Socket(receiver)) = source.and_then(|l| l.bound.as_ref()) else {
            flags |= ErrorFlags::RETRYABLE;
            continue;
        };
        let receiver = receiver.duplicate();
        let Some(listener) = all.get_mut(at) else {
            break;
        };
        match receiver {
            Ok(receiver) => listener.bound = Some(Listening::Socket(receiver)),
            Err(error) => {
                let status = not_duplicated(&listener.endpoint, &error);
                flags |= status.flags;
                let frontend = (listener.frontend.0, &listener.frontend.1[..]);
                let place = (&*listener.line, listener.protocol, frontend);
                report("Binding", place, &status, verbose, diag);
            }
        }
    }
    flags
}

fn bind_options(global: &Global, listener: &Listener, max_fd: Option<i32>) -> BindOptions {
    let line = &listener.line;
    BindOptions {
        backlog: listener.backlog,
        no_reuseport: !global.reuseport,
        uid: line.uid,
        gid: line.gid,
        mode: line.mode,
        v4v6: line.v4v6,
        v6only: line.v6only,
        transparent: line.transparent,
        md5sig: line.tcp_md5sig.clone(),
        interface: line.interface.clone(),
        mss: line.mss,
        congestion: line.cc.clone(),
        save_syn: line.tcp_ss.into(),
        rcvbuf: global.tune.frontend_rcvbuf,
        sndbuf: global.tune.frontend_sndbuf,
        defer_accept: line.defer_accept,
        tfo: line.tfo,
        tcp_user_timeout: line.tcp_user_timeout,
        max_fd,
        netns: line.namespace.clone(),
        no_quickack: match listener.owner {
            Owner::Frontend { .. } => line.delayed_ack,
            // No `option tcp-smart-accept` there, and none is HTTP.
            Owner::Cli { .. } | Owner::Forward { .. } => line.tls.enabled,
            // C's frontends of `peers` sections are not among those it looks at.
            Owner::Peers { .. } => false,
        },
        ..BindOptions::default()
    }
}

/// Binds the `-S` sockets of a master, which keep in the order of the lines.
/// `None` after the alerts of a failure.
pub fn bind_master(
    lines: &[BindLine],
    global: &Global,
    diag: &mut Diagnostics,
) -> Option<Vec<Receiver>> {
    let mut all = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        // The master proxy's `maxconn`.
        let owner = Owner::Cli { bind: at };
        add(&mut all, global, line, owner, ("proxy", b"MASTER"), 10);
    }
    let options = |listener: &Listener| bind_options(global, listener, None);
    let mut inherited = InheritedFds::default();
    let mut none = OldSockets::default();
    let sources = (&mut inherited, &mut none);
    // C's `protocol_bind_all()` with no old process to wait for: every message.
    let flags = bind_once(&mut all, &options, sources, true, diag);
    if flags.intersects(ErrorFlags::all() - ErrorFlags::WARN) {
        return None;
    }
    all.sort_by_key(|l| match l.owner {
        Owner::Cli { bind } => bind,
        _ => 0,
    });
    let sockets = all.into_iter().filter_map(|l| match l.bound? {
        Listening::Socket(receiver) => Some(receiver),
        Listening::Reverse => None,
    });
    Some(sockets.collect())
}

/// The address of the socket which `fd` is, as `getsockname()` has it.
fn socket_endpoint(fd: i32) -> Option<Endpoint> {
    let name = getsockname::<SockaddrStorage>(fd).ok()?;
    let (address, port) = if let Some(ip) = name.as_sockaddr_in() {
        (Address::V4(ip.ip()), ip.port())
    } else if let Some(ip) = name.as_sockaddr_in6() {
        (Address::V6(ip.ip()), ip.port())
    } else {
        let unix = name.as_unix_addr()?;
        let address = match (unix.path(), unix.as_abstract()) {
            (Some(path), _) => Address::Unix(path.as_os_str().as_bytes().to_vec()),
            (None, Some(name)) => Address::Abns(name.to_vec()),
            (None, None) => return None,
        };
        (address, 0)
    };
    Some(Endpoint {
        address,
        port,
        mptcp: false,
        datagram: false,
    })
}

/// What `HAPROXY_CLI` and `HAPROXY_MASTER_CLI` say of the sockets at `endpoints`
/// (`listeners_setenv`): the socket pairs are left out.
pub fn environment_list<'a>(endpoints: impl IntoIterator<Item = &'a Endpoint>) -> Vec<u8> {
    let names = endpoints.into_iter().filter_map(|endpoint| {
        let port = endpoint.port;
        match &endpoint.address {
            Address::V4(ip) => Some(format!("ipv4@{ip}:{port}").into_bytes()),
            Address::V6(ip) => Some(format!("ipv6@[{ip}]:{port}").into_bytes()),
            Address::Unix(path) => Some([b"unix@", &path[..]].concat()),
            Address::Abns(name) | Address::Abnsz(name) => {
                let name = name.split(|&c| c == 0).next().unwrap_or_default();
                Some([b"abns@", name].concat())
            }
            _ => None,
        }
    });
    names.collect::<Vec<_>>().join(&b';')
}

/// Binds every listener, asking old processes to make room. `None` after the
/// alerts of a failure.
pub fn bind_all(
    global: &Global,
    Plan(mut all): Plan,
    old_sockets: &mut OldSockets,
    max_fd: i64,
    old: &mut dyn OldProcesses,
    program: &str,
    diag: &mut Diagnostics,
) -> Option<Bound> {
    let options = |listener: &Listener| bind_options(global, listener, i32::try_from(max_fd).ok());
    let mut inherited = InheritedFds::default();
    let mut retry = RETRIES;
    let flags = loop {
        let verbose = retry == 0 || !old.any();
        let sources = (&mut inherited, &mut *old_sockets);
        let flags = bind_once(&mut all, &options, sources, verbose, diag);
        let again = flags & (ErrorFlags::RETRYABLE | ErrorFlags::FATAL) == ErrorFlags::RETRYABLE;
        if !again || !old.any() || retry == 0 {
            break flags;
        }
        if old.pause() == 0 {
            // Nobody to wait for: once more, with the messages.
            retry = 0;
            continue;
        }
        sleep(RETRY_PAUSE);
        retry -= 1;
    };
    if !(flags & !ErrorFlags::WARN).is_empty() {
        diag.alert(format!(
            "[{program}.main()] Some protocols failed to start their listeners! Exiting."
        ));
        if retry != RETRIES && old.any() {
            old.resume();
        }
        return None;
    }
    // A frontend numbers and shows its listeners as its lines name them.
    all.sort_by_key(|l| l.declared);
    Some(
        all.into_iter()
            .filter_map(|l| {
                let receiver = match l.bound? {
                    Listening::Socket(receiver) => Some(receiver),
                    Listening::Reverse => None,
                };
                Some((l.owner, receiver, l.member))
            })
            .collect(),
    )
}
