//! `show fd`: the sockets of the listeners and of the connections.
//! C: cli.c: cli_parse_show_fd, show_fd_dump_group
//!
//! There is no table of descriptors to read. The listeners are known, as are
//! the connections of the streams and those the servers' lists name; every
//! other connected socket whose own end is where a listener is belongs to that
//! listener, and what the thread which serves it noted says how far it has
//! come ([`listed`]). What C keeps of the state of a descriptor is 0. The
//! pointers are those of what holds a connection here, or 0.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Mode;
use hap_config::proxy::persistence::Reuse;
use hap_core::addr::Address;
use hap_core::number::atol;
use hap_core::time::human_time;
use hap_net::{Ends, open_descriptors, socket_ends, socket_info};
use tokio::time::Instant;

use crate::Owner;
use crate::cli::command::{Answer, Args, Client, Dump, Reply, Wait, error};
use crate::cli::muxes::{self, Answers, Question, Shown};
use crate::cli::sessions::{h1_of_stream, mux_name, muxed_of_stream};
use crate::lua::STREAM_FRONTEND;
use crate::runtime::Shared;
use crate::server::idle::Waits;
use crate::session::listed::{self, Stands};
use crate::stream::registry::{Entry, Mux};

/// `CLI_SHOWFD_F_*`
mod kind {
    pub const PIPES: u32 = 0x01;
    pub const LISTENERS: u32 = 0x02;
    pub const FRONT: u32 = 0x04;
    pub const SERVER: u32 = 0x10;
    pub const CONNECTIONS: u32 = 0x14;
    pub const ANY: u32 = 0x1f;
}

/// How many numbers a part of the dump looks at, at most.
const LOOKED_AT: RawFd = 4096;
/// How many of them the kernel is asked about at once.
const ASKED: RawFd = 512;
/// Where `maxsock` is not known.
const HIGHEST: RawFd = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wanted {
    mask: u32,
    /// Only this descriptor.
    one: Option<RawFd>,
}

fn parse<'a>(word: impl Fn(usize) -> &'a [u8], groups: u32) -> Result<Wanted, &'static str> {
    let mut at = 2;
    let mut mask = 0;
    if matches!(word(at).first(), Some(b'!' | b'-')) {
        mask = kind::ANY;
    }
    while let Some(&first) = word(at).first()
        && !first.is_ascii_digit()
        && first != b'/'
    {
        let (mut flag, mut inverted) = (0, false);
        for &c in word(at) {
            match c {
                b'!' | b'-' => inverted = !inverted,
                b'p' => flag = kind::PIPES,
                b'l' => flag = kind::LISTENERS,
                b'c' => flag = kind::CONNECTIONS,
                b'f' => flag = kind::FRONT,
                b'b' | b's' => flag = kind::SERVER,
                _ => return Err("Invalid FD type\n"),
            }
            if inverted {
                mask &= !flag;
            } else {
                mask |= flag;
            }
        }
        at += 1;
    }
    if mask == 0 {
        mask = kind::ANY;
    }
    let mut one = None;
    let last = word(at);
    let number = |text: &[u8]| atol(text) as i32;
    if let Some(slash) = last.iter().position(|&c| c == b'/') {
        if slash > 0 {
            let group = number(last);
            if group <= 0 || i64::from(group) > i64::from(groups) {
                return Err("Invalid TGID.\n");
            }
        }
        let rest = &last[slash + 1..];
        if !rest.is_empty() {
            one = Some(number(rest));
        }
    } else if !last.is_empty() {
        one = Some(number(last));
    }
    Ok(Wanted { mask, one })
}

/// Whose a descriptor is.
#[derive(Debug, Clone, Copy)]
enum Holder {
    Listener(usize),
    /// A connection from a client of that listener.
    Front(usize, Option<usize>),
    /// To a server, for a stream of that thread.
    Server(usize, usize, usize),
    /// The connection of a socket of a script, for a stream of that thread; with TLS or not.
    Script(usize, bool),
    /// To a server, waiting for a stream.
    Waiting {
        backend: usize,
        server: usize,
        thread: usize,
        flags: u32,
        single: bool,
    },
    /// To the server of a stream of C's own, which is at that place among
    /// [`Known::internal`].
    Internal(usize),
}

/// What is known by its number, and where the listeners are.
struct Known {
    descriptors: HashMap<RawFd, Holder>,
    /// With whether it is one of datagrams.
    listening: Vec<(usize, (Address, u16), bool)>,
    /// The multiplexers of the connections streams hold.
    muxes: HashMap<RawFd, Mux>,
    /// An address of what holds each of these connections.
    contexts: HashMap<RawFd, usize>,
    /// The streams of HTTP/1 by the descriptor of either side.
    streams: HashMap<RawFd, Arc<Entry>>,
    /// The streams of multiplexed connections by what they are on them, and
    /// whether that is the server's side.
    carried: HashMap<(usize, u64), (Arc<Entry>, bool)>,
    /// `<proxy>/<server>`, the thread and whether TLS is spoken, of the
    /// connections of peers and rings.
    internal: Vec<(Vec<u8>, usize, bool)>,
}

impl Known {
    fn new(shared: &Shared) -> Known {
        let mut known = Known {
            descriptors: HashMap::new(),
            listening: Vec::new(),
            muxes: HashMap::new(),
            contexts: HashMap::new(),
            streams: HashMap::new(),
            carried: HashMap::new(),
            internal: Vec::new(),
        };
        for entry in shared.streams.all() {
            let identity = &entry.identity;
            let context = Arc::as_ptr(&entry).addr();
            for (of, back) in [(entry.client.load(), false), (entry.server.load(), true)] {
                if of.0 != 0 {
                    known.carried.insert(of, (entry.clone(), back));
                }
            }
            if let Some(fd) = identity.client_fd {
                known.contexts.insert(fd, context);
            }
            if let Some(fd) = entry.doing.lock().server_fd {
                known.contexts.insert(fd, context);
            }
            if let Some(internal) = &identity.internal {
                let doing = entry.doing.lock();
                let accepted = shared.listeners.get(identity.socket).is_some();
                if let Some(fd) = identity.client_fd.filter(|_| accepted) {
                    let holder = Holder::Front(identity.socket, Some(identity.thread));
                    known.descriptors.insert(fd, holder);
                    known.muxes.insert(fd, Mux::Pass);
                }
                if let (Some(fd), Some((server, _))) = (doing.server_fd, &internal.server) {
                    let name = [&internal.frontend[..], b"/", server].concat();
                    let holder = Holder::Internal(known.internal.len());
                    let tls = doing.server_tls;
                    known.internal.push((name, identity.thread, tls));
                    known.descriptors.insert(fd, holder);
                }
                continue;
            }
            if let Some(fd) = identity.client_fd {
                let holder = Holder::Front(identity.socket, Some(identity.thread));
                known.descriptors.insert(fd, holder);
            }
            let doing = entry.doing.lock();
            let front = identity.front.mux;
            if let Some(fd) = identity.client_fd.filter(|_| front != Mux::Pass) {
                known.muxes.insert(fd, front);
            }
            for fd in [identity.client_fd, doing.server_fd].into_iter().flatten() {
                known.streams.insert(fd, entry.clone());
            }
            if let Some(fd) = doing.server_fd {
                // An HTTP/1 connection is not told of by the stream.
                let mux = match doing.server_mux {
                    Mux::Pass if doing.http => Mux::H1,
                    mux => mux,
                };
                if mux != Mux::Pass {
                    known.muxes.insert(fd, mux);
                }
            }
            let backend = doing.backend.unwrap_or(identity.frontend);
            if let (false, Some(fd), Some(server)) = (identity.cli, doing.server_fd, doing.server) {
                let holder = Holder::Server(backend, server, identity.thread);
                known.descriptors.insert(fd, holder);
            }
            if let (STREAM_FRONTEND, Some(fd)) = (identity.frontend, doing.server_fd) {
                let holder = Holder::Script(identity.thread, doing.script_tls);
                known.descriptors.insert(fd, holder);
            }
        }
        for (backend, proxy) in shared.states.live() {
            for (server, state) in proxy.servers.live() {
                state.idle.waiting(|waits| {
                    let Waits {
                        fd,
                        thread,
                        flags,
                        single,
                    } = waits;
                    let holder = Holder::Waiting {
                        backend,
                        server,
                        thread,
                        flags,
                        single,
                    };
                    // One a stream has taken since is that stream's.
                    known.descriptors.entry(fd).or_insert(holder);
                });
            }
        }
        for (at, listener) in shared.listeners.iter().enumerate() {
            let socket = listener.socket.lock();
            let Some(fd) = socket.as_ref().map(|s| s.as_fd().as_raw_fd()) else {
                continue;
            };
            known.descriptors.insert(fd, Holder::Listener(at));
            if let Some(ends) = socket_ends(fd) {
                known
                    .listening
                    .push((at, ends.local, listener.endpoint.datagram));
            }
        }
        known
    }

    /// Takes up what a multiplexed connection says of its socket: a stream
    /// keeps neither that nor, where ALPN has chosen it, the protocol.
    fn adopt(&mut self, fd: RawFd, shown: &Shown) {
        if !matches!(shown.mux, Mux::H2 | Mux::Fcgi) {
            return;
        }
        self.muxes.insert(fd, shown.mux);
        let Some((entry, true)) = self.carried.get(&shown.of) else {
            return;
        };
        let identity = &entry.identity;
        self.contexts.insert(fd, Arc::as_ptr(entry).addr());
        let doing = entry.doing.lock();
        let backend = doing.backend.unwrap_or(identity.frontend);
        if let (false, Some(server)) = (identity.cli, doing.server) {
            let holder = Holder::Server(backend, server, identity.thread);
            self.descriptors.insert(fd, holder);
        }
    }

    /// The listener at whose address `local` is: a QUIC listener shares its
    /// port with a TCP one as a rule, so the kind of socket counts too.
    fn accepted_by(&self, local: &(Address, u16), datagram: bool) -> Option<usize> {
        let any = |address: &Address| match address {
            Address::V4(ip) => ip.is_unspecified(),
            Address::V6(ip) => ip.is_unspecified(),
            _ => false,
        };
        let kind = |of: bool| of == datagram;
        let exact = self
            .listening
            .iter()
            .find(|(_, at, of)| at == local && kind(*of));
        let wildcard = || {
            self.listening.iter().find(|(_, (address, port), of)| {
                kind(*of)
                    && any(address)
                    && *port == local.1
                    && std::mem::discriminant(address) == std::mem::discriminant(&local.0)
            })
        };
        exact.or_else(wildcard).map(|&(at, ..)| at)
    }

    fn holder(&self, fd: RawFd, ends: &Ends) -> Option<Holder> {
        self.descriptors.get(&fd).copied().or_else(|| {
            ends.peer.as_ref()?;
            Some(Holder::Front(
                self.accepted_by(&ends.local, is_datagram(fd))?,
                None,
            ))
        })
    }
}

fn is_datagram(fd: RawFd) -> bool {
    socket_info(fd).is_ok_and(|info| info.stream == Some(false))
}

fn family(out: &mut Vec<u8>, ends: &Ends, peer: bool) {
    let name = match ends.local.0 {
        Address::V4(_) => "ipv4",
        Address::V6(_) => "ipv6",
        Address::Unix(_) => return out.extend_from_slice(b" fam=unix"),
        _ => return,
    };
    let _ = write!(out, " fam={name} lport={}", ends.local.1);
    if let Some((_, port)) = ends.peer.as_ref().filter(|_| peer) {
        let _ = write!(out, " rport={port}");
    }
}

/// The name of the proxy of the listener at `at`, whether it passes bytes on
/// as they are, and whether it speaks TLS.
fn frontend(shared: &Shared, at: usize) -> (&[u8], bool, bool) {
    match shared.listeners[at].owner {
        Owner::Frontend { proxy, bind } => {
            let proxy = &shared.proxies[proxy];
            let tls = proxy.binds[bind].tls.enabled;
            (&proxy.name, proxy.mode != Mode::Http, tls)
        }
        Owner::Cli { .. } => (b"GLOBAL", true, false),
        Owner::Forward { section, bind } => {
            let proxy = &shared.logs.forward_sections[section].proxy;
            (&proxy.name, false, proxy.binds[bind].tls.enabled)
        }
        Owner::Peers { section, bind } => {
            let section = &shared.peers.sections[section];
            let tls = section.binds[bind].tls.enabled;
            (&section.name, false, tls)
        }
    }
}

/// A connection of the listener at `at` is one of QUIC.
fn quic_client(shared: &Shared, at: usize) -> bool {
    let listener = &shared.listeners[at];
    listener.endpoint.datagram && matches!(listener.owner, Owner::Frontend { .. })
}

const NO_STATE: &str = "0x000000(cl heopi W:sra R:sra)";

/// The line of descriptor `fd`, if it is of the kinds `mask` asks for.
fn line(shared: &Shared, known: &Known, mask: u32, fd: RawFd, out: &mut Vec<u8>) {
    let Some(ends) = socket_ends(fd) else {
        return;
    };
    let Some(holder) = known.holder(fd, &ends) else {
        return;
    };
    let asked = match holder {
        Holder::Listener(_) => kind::LISTENERS,
        Holder::Front(..) => kind::FRONT,
        Holder::Server(..) | Holder::Script(..) | Holder::Waiting { .. } | Holder::Internal(_) => {
            kind::SERVER
        }
    };
    if mask & asked == 0 {
        return;
    }
    // Of a client's connection which no stream holds.
    let noted = match holder {
        Holder::Front(at, None) => match shared.listeners[at].owner {
            Owner::Frontend { .. } => listed::noted(fd),
            _ => None,
        },
        _ => None,
    };
    let thread = match holder {
        Holder::Front(_, thread) => thread.or(noted.map(|n| n.thread)),
        Holder::Waiting { thread, .. } => Some(thread),
        Holder::Server(_, _, thread) | Holder::Script(thread, _) => Some(thread),
        Holder::Listener(_) => None,
        Holder::Internal(at) => known.internal.get(at).map(|(_, thread, _)| *thread),
    };
    let group = thread
        .and_then(|t| shared.idle.get(t))
        .map_or(0, |(g, _)| *g);
    // A thread's bit is that of its place in its group.
    let bit = thread.map_or(0u64, |t| {
        let before = shared.idle.iter().take(t).filter(|(g, _)| *g == group);
        1 << (before.count() % 64)
    });
    // A listener is polled by the threads which accept on it.
    let (group, bit, quic) = match holder {
        Holder::Listener(at) => {
            let listener = &shared.listeners[at];
            let (group, mask) = listener.polled;
            let owner = listener.owner;
            let quic = listener.endpoint.datagram && matches!(owner, Owner::Frontend { .. });
            (group, mask, quic)
        }
        _ => (group, bit, false),
    };
    let handler = match holder {
        Holder::Listener(_) if quic => "quic_lstnr_sock_fd_iocb",
        Holder::Listener(_) => "sock_accept_iocb",
        Holder::Front(at, _) if quic_client(shared, at) => "quic_conn_sock_fd_iocb",
        _ => "sock_conn_iocb",
    };
    // Of a stream's connections, and a waiting one, what `show sess all` says.
    let state = match holder {
        Holder::Front(at, _) if quic_client(shared, at) => NO_STATE.to_owned(),
        Holder::Front(at, _) => render_state(crate::cli::fd_state(false, frontend(shared, at).2, fd)),
        Holder::Server(..) | Holder::Waiting { .. } => render_state(crate::cli::fd_state(true, false, fd)),
        _ => NO_STATE.to_owned(),
    };
    let _ = write!(
        out,
        "  {fd:5} : st={state} ref=0 gid={} tmask={bit:#x} umask=0x0 \
         prmsk=0x0 pwmsk=0x0 owner=0x0 gen=0 tkov=0 iocb=0x0({handler})",
        group + 1,
    );
    let context = known.contexts.get(&fd).copied();
    match holder {
        Holder::Listener(at) => {
            let listener = &shared.listeners[at];
            let state = if listener.suspended.load(Ordering::Relaxed) {
                "PAU"
            } else if listener.max_connections != 0
                && listener.connections.load(Ordering::Relaxed) >= listener.max_connections
            {
                "FUL"
            } else if crate::listener::waits(shared, at) {
                "LIM"
            } else {
                "RDY"
            };
            let _ = write!(out, " l.st={state} fe=");
            out.extend_from_slice(frontend(shared, at).0);
            family(out, &ends, false);
        }
        Holder::Script(_, tls) => {
            out.extend_from_slice(b" back=1 cflg=0x00000300 cerr=0");
            family(out, &ends, true);
            out.extend_from_slice(b" sv=LUA-SOCKET/(null)");
            transport(out, Some("PASS"), tls, true, context);
        }
        // C: a `quic_conn` with a socket of its own, whose connection has no
        // flags and no multiplexer context.
        Holder::Front(at, _) if quic_client(shared, at) => {
            out.extend_from_slice(b" back=0 cflg=0x00000000 cerr=0");
            family(out, &ends, true);
            out.extend_from_slice(b" fe=");
            out.extend_from_slice(frontend(shared, at).0);
            let context = context.unwrap_or(0);
            let _ = write!(out, " mux=QUIC ctx=(nil) xprt=QUIC xprt_ctx={context:#x}");
        }
        Holder::Front(at, _) => {
            let (name, raw, tls) = frontend(shared, at);
            let stands = noted.map(|n| n.stands);
            // `CO_FL_ACCEPT_PROXY`, `CO_FL_ACCEPT_CIP`, `CO_FL_SSL_WAIT_HS`
            // with `CO_FL_WAIT_L6_CONN`, `CO_FL_RCVD_PROXY`.
            let flags = match stands {
                Some(Stands::Shaking { proxy, cip }) => {
                    0x300
                        | u32::from(proxy) << 25
                        | u32::from(cip) << 26
                        | u32::from(noted.is_some_and(|n| n.rcvd_proxy)) << 29
                        | if tls { 0x0880_0000 } else { 0 }
                }
                _ => 0x300 | u32::from(noted.is_some_and(|n| n.rcvd_proxy)) << 29,
            };
            // `CO_FL_XPRT_TRACKED`, once the session is complete.
            let tracked = match (stands, shared.listeners[at].owner) {
                (Some(Stands::Shaking { .. }), _) => false,
                (_, Owner::Frontend { proxy, .. }) => shared.transport_tracked(proxy),
                _ => false,
            };
            let flags = flags | u32::from(tracked) << 31;
            let _ = write!(out, " back=0 cflg=0x{flags:08x} cerr=0");
            family(out, &ends, true);
            out.extend_from_slice(b" fe=");
            out.extend_from_slice(name);
            match stands {
                Some(Stands::Shaking { proxy, cip }) => handshaking(out, tls, proxy || cip),
                Some(Stands::H1 {
                    next,
                    expires,
                    partial,
                }) => {
                    // `H1C_F_WAIT_NEXT_REQ`
                    let h1c = u32::from(next) << 15;
                    carried(out, "H1", context);
                    let part = partial.then(|| listed::part(fd)).flatten();
                    let glitches = noted.map_or(0, |n| n.glitches);
                    h1_state(out, (h1c, glitches), expires, part.map(|p| (shared, p)));
                    layers(out, "H1", tls, false, context);
                }
                Some(Stands::H2) => transport(out, Some("H2"), tls, false, context),
                None => {
                    let mux = known.muxes.get(&fd).map(|&mux| mux_name(mux));
                    let mux = mux.or(raw.then_some("PASS"));
                    of_stream(out, shared, known, fd, (mux, tls, false, context));
                }
            }
        }
        Holder::Server(backend, server, _) => {
            let proxy = &shared.proxies[backend];
            let server = &proxy.servers[server];
            // `CO_FL_PRIVATE`
            let private = proxy.mode != Mode::Http || proxy.persistence.reuse == Reuse::Never;
            let flags = 0x300 | u32::from(private) << 28;
            let _ = write!(out, " back=1 cflg=0x{flags:08x} cerr=0");
            family(out, &ends, true);
            out.extend_from_slice(b" sv=");
            out.extend_from_slice(&proxy.name);
            out.push(b'/');
            out.extend_from_slice(&server.name);
            let tls = server.settings.ssl.enabled == 1;
            let mux = known.muxes.get(&fd).map(|&mux| mux_name(mux));
            let mux = mux.or((proxy.mode != Mode::Http).then_some("PASS"));
            of_stream(out, shared, known, fd, (mux, tls, true, context));
        }
        Holder::Waiting {
            backend,
            server,
            flags,
            single,
            ..
        } => {
            let proxy = &shared.proxies[backend];
            let server = &proxy.servers[server];
            let flags = 0x300 | flags;
            let _ = write!(out, " back=1 cflg=0x{flags:08x} cerr=0");
            family(out, &ends, true);
            out.extend_from_slice(b" sv=");
            out.extend_from_slice(&proxy.name);
            out.push(b'/');
            out.extend_from_slice(&server.name);
            let tls = server.settings.ssl.enabled == 1;
            let mux = match server.settings.mux.map(|mux| mux.name) {
                _ if proxy.mode == Mode::Spop => "SPOP",
                _ if single => "H1",
                Some("fcgi") => "FCGI",
                _ => "H2",
            };
            carried(out, mux, None);
            if single {
                // `H1C_F_IS_BACK`, `H1C_F_WAIT_NEXT_REQ`,
                // `H1C_F_SILENT_SHUT`
                h1_state(out, (0x8000_8800, 0), None, None);
            }
            layers(out, mux, tls, true, None);
        }
        Holder::Internal(at) => {
            if let Some((name, _, tls)) = known.internal.get(at) {
                out.extend_from_slice(b" back=1 cflg=0x00000300 cerr=0");
                family(out, &ends, true);
                out.extend_from_slice(b" sv=");
                out.extend_from_slice(name);
                transport(out, Some("PASS"), *tls, true, context);
            }
        }
    }
    out.push(b'\n');
}

/// The multiplexer of a connection (`mux=`).
fn carried(out: &mut Vec<u8>, mux: &str, context: Option<usize>) {
    let context = context.unwrap_or(0);
    let _ = write!(out, " mux={mux} ctx={context:#x}");
}

/// [`transport`] of a connection a stream holds: that of HTTP/1 says what it and its stream do.
fn of_stream(
    out: &mut Vec<u8>,
    shared: &Shared,
    known: &Known,
    fd: RawFd,
    (mux, tls, back, context): (Option<&str>, bool, bool, Option<usize>),
) {
    let entry = known.streams.get(&fd).filter(|_| mux == Some("H1"));
    let Some((h1c, h1s)) = entry.and_then(|entry| h1_of_stream(shared, entry, back)) else {
        return transport(out, mux, tls, back, context);
    };
    carried(out, "H1", context);
    // Its address is `ctx=`.
    let h1c = h1c.split_once(' ').map_or("", |(_, rest)| rest);
    let _ = write!(out, " {h1c} {h1s}");
    layers(out, "H1", tls, back, context);
}

/// What an HTTP/1 connection which has no stream says of itself (`h1_dump_h1c_info`,
/// `h1_dump_h1s_info`): it holds a buffer only where a request head has come in part, and then
/// a stream of the multiplexer's too.
fn h1_state(
    out: &mut Vec<u8>,
    (flags, glitches): (u32, u32),
    expires: Option<Instant>,
    part: Option<(&Shared, listed::Part)>,
) {
    let held = match &part {
        Some((shared, part)) => format!(
            "{}@0x0+{}/{}",
            part.held, part.head, shared.global.tune.bufsize
        ),
        None => "0@(nil)+0/0".to_owned(),
    };
    let _ = write!(
        out,
        " h1c.flg=0x{flags:x} .sub=1 .ibuf={held} .obuf=0@(nil)+0/0 .evts= .glitches={glitches} \
         .task=0x0 .exp="
    );
    match expires.map(|at| at.saturating_duration_since(Instant::now())) {
        None => out.extend_from_slice(b"<NEVER>"),
        Some(left) if left.is_zero() => out.extend_from_slice(b"<PAST>"),
        Some(left) => {
            let left = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
            out.extend_from_slice(human_time(left, 1000).as_bytes());
        }
    }
    if let Some((_, part)) = part {
        let _ = write!(
            out,
            " h1s=0x0 h1s.flg=0x0 .req.state={} .res.state=MSG_RPBEFORE .meth=UNKNOWN status=0 \
             .sd.flg=0x00010001 .sd.evts= .sd.kip=0 sd.kop=0 .subs=(nil)",
            part.state.name()
        );
    }
}

/// The layers under the multiplexer `mux` (`xprt=`, `ssl_sock_show_fd`), of a
/// connection whose handshakes are over: it waits to read. The state of the
/// TLS layer (`xctx.st=`) is another to a server (`back`).
fn layers(out: &mut Vec<u8>, mux: &str, tls: bool, back: bool, context: Option<usize>) {
    if !tls {
        return out.extend_from_slice(b" xprt=RAW");
    }
    let context = context.unwrap_or(0);
    let task = match mux {
        "H1" => "h1_io_cb",
        "H2" => "h2_io_cb",
        "FCGI" => "fcgi_io_cb",
        "SPOP" => "spop_io_cb",
        _ => "sc_conn_io_cb",
    };
    let state = if back { 0 } else { 32 };
    let _ = write!(
        out,
        " xprt=SSL xprt_ctx={context:#x} xctx.st={state} .err=0 .xprt=RAW .wait.ev=1 \
         .subs=0x0(ev=1 tl=0x0 tl.calls=0 tl.ctx=0x0 tl.fct={task}) .sent_early=0 .early_in=0"
    );
}

/// Of a connection which has no multiplexer yet. One which waits for a PROXY
/// protocol or NetScaler header (`header`) has a layer of its own for that.
fn handshaking(out: &mut Vec<u8>, tls: bool, header: bool) {
    out.extend_from_slice(b" nomux");
    let under: &[u8] = if header { b"HS" } else { b"RAW" };
    if !tls {
        out.extend_from_slice(b" xprt=");
        out.extend_from_slice(under);
        if header {
            out.extend_from_slice(b" xprt_ctx=0x0");
        }
        return;
    }
    out.extend_from_slice(b" xprt=SSL xprt_ctx=0x0 xctx.st=0 .err=0 .xprt=");
    out.extend_from_slice(under);
    if header {
        out.extend_from_slice(b" .xctx=0x0");
    }
    out.extend_from_slice(b" .wait.ev=1 .subs=(nil) .sent_early=0 .early_in=0");
}

/// What carries a connection. Which multiplexer a connection of HTTP has is
/// known while a stream holds it, and not said otherwise.
fn transport(out: &mut Vec<u8>, mux: Option<&str>, tls: bool, back: bool, context: Option<usize>) {
    match mux {
        Some(mux) => {
            carried(out, mux, context);
            layers(out, mux, tls, back, context);
        }
        None if tls => out.extend_from_slice(b" xprt=SSL"),
        None => out.extend_from_slice(b" xprt=RAW"),
    }
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let shared: Arc<Shared> = client.shared.clone();
    let wanted = parse(|at| args.get(at), shared.thread_groups.max(1))
        .map_err(|text| -> Reply { error(text) })?;
    let highest = shared.max_fd.unwrap_or(HIGHEST).max(0);
    let (next, end) = match wanted.one {
        Some(fd) if (0..highest).contains(&fd) => (fd, fd + 1),
        Some(_) => (0, 0),
        None => (0, highest),
    };
    let at = Rc::new(RefCell::new((next, Answers::new())));
    let ask = {
        let at = at.clone();
        move || ask(&at, end)
    };
    let mut known = None;
    let part = move |out: &mut Vec<u8>| {
        let known = known.get_or_insert_with(|| Known::new(&shared));
        let room = out.len() + shared.global.tune.bufsize as usize;
        let (next, answers) = &mut *at.borrow_mut();
        let stop = end.min(next.saturating_add(LOOKED_AT));
        while *next < stop && out.len() < room {
            let asked = stop.min(next.saturating_add(ASKED));
            for fd in open_descriptors(*next..asked) {
                let start = out.len();
                let answer = usize::try_from(fd)
                    .ok()
                    .and_then(|fd| answers.get(&(fd, 0)));
                if let Some(answer) = answer {
                    known.adopt(fd, answer);
                }
                line(&shared, known, wanted.mask, fd, out);
                if let Some(answer) = answer {
                    muxed(&shared, known, answer, start, out);
                }
                *next = fd + 1;
                if out.len() >= room {
                    break;
                }
            }
            if out.len() < room {
                *next = asked;
            }
        }
        *next < end
    };
    Ok(Reply::Dump(Dump::new(part).asking(ask)))
}

/// Asks the multiplexed connections about the descriptors of the next part,
/// for the one which starts at what `at` holds.
fn ask(at: &Rc<RefCell<(RawFd, Answers)>>, end: RawFd) -> Option<Wait> {
    let next = at.borrow().0;
    let range = next..end.min(next.saturating_add(LOOKED_AT));
    let answered = muxes::ask(&Question::Descriptors(range))?;
    let at = at.clone();
    Some(Box::pin(async move {
        let answers = answered.await;
        at.borrow_mut().1 = answers;
    }))
}

/// Puts what a connection of HTTP/2 or FastCGI says of itself into its line,
/// which starts at `start`, behind `ctx=`.
fn muxed(shared: &Shared, known: &Known, shown: &Shown, start: usize, out: &mut Vec<u8>) {
    let (mux, stream, between) = match shown.mux {
        Mux::H2 => ("H2", "last_h2s", " "),
        Mux::Fcgi => ("FCGI", "last_fstrm", ""),
        _ => return,
    };
    let text = String::from_utf8_lossy(&out[start..]);
    let carried = format!(" mux={mux} ");
    let under = text.find(&carried).and_then(|found| {
        let behind = found + text[found..].find(" xprt=")?;
        Some(start + behind)
    });
    let Some(under) = under else {
        return;
    };
    let mut said = format!(" {}", shown.connection.join(between));
    if let Some(line) = &shown.stream {
        let held = known.carried.get(&shown.of);
        let at = held.map_or(shown.of.0, |(entry, _)| Arc::as_ptr(entry).addr());
        let _ = std::fmt::Write::write_fmt(
            &mut said,
            format_args!(" {stream}={:#x} {line}", at + 0x40),
        );
        if let Some((entry, back)) = held {
            said.push_str(&muxed_of_stream(shared, entry, *back, shown.mux));
        }
    }
    out.splice(under..under, said.bytes());
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_flags_of_a_state_are_spelled_out_as_c_does() {
        assert_eq!(
            super::render_state(0x121),
            "0x000121(cl heopI W:sRa R:srA)"
        );
        assert_eq!(
            super::render_state(0x10122),
            "0x010122(cL heopI W:sRa R:sRa)"
        );
        assert_eq!(
            super::render_state(0x111),
            "0x000111(cl heopI W:srA R:srA)"
        );
    }

    use super::*;

    fn wanted(words: &[&str]) -> Result<Wanted, &'static str> {
        parse(|at| words.get(at - 2).map_or(&[][..], |w| w.as_bytes()), 2)
    }

    #[test]
    fn flags_select_as_in_c() {
        let mask = |words: &[&str]| wanted(words).map(|w| w.mask);
        assert_eq!(mask(&[]), Ok(kind::ANY));
        assert_eq!(mask(&["l"]), Ok(kind::LISTENERS));
        assert_eq!(mask(&["-l"]), Ok(kind::ANY & !kind::LISTENERS));
        assert_eq!(mask(&["!c"]), Ok(kind::ANY & !kind::CONNECTIONS));
        // A later inversion takes back the flag before it.
        assert_eq!(mask(&["l!"]), Ok(kind::ANY));
        assert_eq!(mask(&["f", "s"]), Ok(kind::FRONT | kind::SERVER));
        assert_eq!(mask(&["x"]), Err("Invalid FD type\n"));
        assert_eq!(mask(&["-1"]), Err("Invalid FD type\n"));
    }

    #[test]
    fn one_descriptor_may_be_named() {
        let one = |words: &[&str]| wanted(words).map(|w| w.one);
        assert_eq!(one(&["5"]), Ok(Some(5)));
        assert_eq!(one(&["l", "2/7"]), Ok(Some(7)));
        assert_eq!(one(&["/7"]), Ok(Some(7)));
        assert_eq!(one(&["1/"]), Ok(None));
        assert_eq!(one(&["3/1"]), Err("Invalid TGID.\n"));
    }
}

/// The flags of a state as `show fd` spells them out.
fn render_state(state: u32) -> String {
    let flag = |bit: u32, set: char, clear: char| if state >> bit & 1 != 0 { set } else { clear };
    format!(
        "0x{state:06x}({}{} {}{}{}{}{} W:{}{}{} R:{}{}{})",
        flag(17, 'C', 'c'),
        flag(16, 'L', 'l'),
        flag(12, 'H', 'h'),
        flag(11, 'E', 'e'),
        flag(10, 'O', 'o'),
        flag(9, 'P', 'p'),
        flag(8, 'I', 'i'),
        flag(6, 'S', 's'),
        flag(5, 'R', 'r'),
        flag(4, 'A', 'a'),
        flag(2, 'S', 's'),
        flag(1, 'R', 'r'),
        flag(0, 'A', 'a'),
    )
}
