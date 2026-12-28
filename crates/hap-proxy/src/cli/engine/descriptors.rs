//! `show fd`: the sockets of the listeners and of the connections.
//! C: cli.c: cli_parse_show_fd, show_fd_dump_group
//!
//! There is no table of descriptors to read. The listeners are known, as are
//! the connections of the streams; every other connected socket whose own end
//! is where a listener is belongs to that listener. What C keeps of the state
//! of a descriptor is 0. Of a connection the flags say that it is set up, and
//! for one to a server whether it is private; the pointers are those of what
//! holds it here.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::proxy::Mode;
use hap_config::proxy::persistence::Reuse;
use hap_core::addr::Address;
use hap_core::number::atol;
use hap_net::{Ends, open_descriptors, socket_ends};

use crate::Owner;
use crate::cli::command::{Answer, Args, Client, Dump, Reply, error};
use crate::cli::sessions::mux_name;
use crate::lua::STREAM_FRONTEND;
use crate::runtime::Shared;
use crate::stream::registry::Mux;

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
    /// To the server of a stream of C's own, which is at that place among
    /// [`Known::internal`].
    Internal(usize),
}

/// What is known by its number, and where the listeners are.
struct Known {
    descriptors: HashMap<RawFd, Holder>,
    listening: Vec<(usize, (Address, u16))>,
    /// The multiplexers of the connections streams hold.
    muxes: HashMap<RawFd, Mux>,
    /// An address of what holds each of these connections.
    contexts: HashMap<RawFd, usize>,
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
            internal: Vec::new(),
        };
        for entry in shared.streams.all() {
            let identity = &entry.identity;
            let context = Arc::as_ptr(&entry).addr();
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
        for (at, listener) in shared.listeners.iter().enumerate() {
            let socket = listener.socket.lock();
            let Some(fd) = socket.as_ref().map(|s| s.as_fd().as_raw_fd()) else {
                continue;
            };
            known.descriptors.insert(fd, Holder::Listener(at));
            if let Some(ends) = socket_ends(fd) {
                known.listening.push((at, ends.local));
            }
        }
        known
    }

    /// The listener at whose address `local` is.
    fn accepted_by(&self, local: &(Address, u16)) -> Option<usize> {
        let any = |address: &Address| match address {
            Address::V4(ip) => ip.is_unspecified(),
            Address::V6(ip) => ip.is_unspecified(),
            _ => false,
        };
        let exact = self.listening.iter().find(|(_, at)| at == local);
        let wildcard = || {
            self.listening.iter().find(|(_, (address, port))| {
                any(address)
                    && *port == local.1
                    && std::mem::discriminant(address) == std::mem::discriminant(&local.0)
            })
        };
        exact.or_else(wildcard).map(|&(at, _)| at)
    }

    fn holder(&self, fd: RawFd, ends: &Ends) -> Option<Holder> {
        self.descriptors.get(&fd).copied().or_else(|| {
            ends.peer.as_ref()?;
            Some(Holder::Front(self.accepted_by(&ends.local)?, None))
        })
    }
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
        Holder::Server(..) | Holder::Script(..) | Holder::Internal(_) => kind::SERVER,
    };
    if mask & asked == 0 {
        return;
    }
    let thread = match holder {
        Holder::Front(_, thread) => thread,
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
        _ => "sock_conn_iocb",
    };
    let _ = write!(
        out,
        "  {fd:5} : st=0x000000(cl heopi W:sra R:sra) ref=0 gid={} tmask={bit:#x} umask=0x0 \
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
            transport(out, None, true, tls, context);
        }
        Holder::Front(at, _) => {
            let (name, raw, tls) = frontend(shared, at);
            out.extend_from_slice(b" back=0 cflg=0x00000300 cerr=0");
            family(out, &ends, true);
            out.extend_from_slice(b" fe=");
            out.extend_from_slice(name);
            transport(out, known.muxes.get(&fd), raw, tls, context);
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
            let mux = known.muxes.get(&fd);
            transport(out, mux, proxy.mode != Mode::Http, tls, context);
        }
        Holder::Internal(at) => {
            if let Some((name, _, tls)) = known.internal.get(at) {
                out.extend_from_slice(b" back=1 cflg=0x00000300 cerr=0");
                family(out, &ends, true);
                out.extend_from_slice(b" sv=");
                out.extend_from_slice(name);
                transport(out, None, true, *tls, context);
            }
        }
    }
    out.push(b'\n');
}

/// What carries a connection. Which multiplexer a connection of HTTP has is
/// known while a stream holds it, and not said otherwise.
fn transport(out: &mut Vec<u8>, mux: Option<&Mux>, raw: bool, tls: bool, context: Option<usize>) {
    let name = mux.map(|&mux| mux_name(mux)).or(raw.then_some("PASS"));
    let context = context.unwrap_or(0);
    if let Some(name) = name {
        let _ = write!(out, " mux={name} ctx={context:#x}");
    }
    out.extend_from_slice(if tls { b" xprt=SSL" } else { b" xprt=RAW" });
    // `ssl_sock_show_fd`, of a connection whose handshake is known to be
    // over. Who is subscribed is not known.
    if tls && name.is_some() {
        let _ = write!(
            out,
            " xprt_ctx={context:#x} xctx.st=32 .err=0 .xprt=RAW .wait.ev=1 .sent_early=0 .early_in=0"
        );
    }
}

pub(super) fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let shared: Arc<Shared> = client.shared.clone();
    let wanted = parse(|at| args.get(at), shared.thread_groups.max(1))
        .map_err(|text| -> Reply { error(text) })?;
    let highest = shared.max_fd.unwrap_or(HIGHEST).max(0);
    let (mut next, end) = match wanted.one {
        Some(fd) if (0..highest).contains(&fd) => (fd, fd + 1),
        Some(_) => (0, 0),
        None => (0, highest),
    };
    let mut known = None;
    Ok(Reply::Dump(Dump::new(move |out| {
        let known = known.get_or_insert_with(|| Known::new(&shared));
        let room = out.len() + shared.global.tune.bufsize as usize;
        let stop = end.min(next.saturating_add(LOOKED_AT));
        while next < stop && out.len() < room {
            let asked = stop.min(next.saturating_add(ASKED));
            for fd in open_descriptors(next..asked) {
                line(&shared, known, wanted.mask, fd, out);
                next = fd + 1;
                if out.len() >= room {
                    break;
                }
            }
            if out.len() < room {
                next = asked;
            }
        }
        next < end
    })))
}

#[cfg(test)]
mod tests {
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
