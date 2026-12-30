//! The commands of a worker, run by the master for a client which has said
//! `mcli-debug-mode on`: its own command line frontend and no proxy.
//! C: cli.c: `ACCESS_MCLI_DEBUG`

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_config::env::Environment;
use hap_config::global::Global;
use hap_core::addr::Address;
use hap_core::time::{human_time, log_date_millis};
use hap_net::{Ends, socket_ends};
use hap_sample::LocalTime;

use super::command::{self, Client, Reply};
use super::input::Command;
use super::{httpclient, message, wait};
use crate::runtime::Shared;
use crate::{ChildSetup, Developer, ProcessInfo, Setup, ThreadInfo};

/// What the master knows of itself.
pub struct Master {
    pub global: Global,
    pub env: Environment,
    pub hostname: Vec<u8>,
    pub master_id: Vec<u8>,
    pub process: ProcessInfo,
    /// The effective `global.maxconn`.
    pub max_conn: u32,
    pub local_time: fn(i64) -> LocalTime,
    pub child_setup: ChildSetup,
    pub seed: u64,
    pub quiet: bool,
    pub developer: Developer,
    /// What `add server` and `set var` read with.
    pub runtime: hap_config::dynamic::Runtime,
}

/// The process as the worker's commands see it.
pub struct State(Arc<Shared>);

impl State {
    pub fn new(master: Master) -> State {
        let mut global = master.global;
        // The master binds none of the `stats socket` lines and has no rings
        // nor loggers of the configuration.
        global.stats.sockets.clear();
        let mut setup = Setup {
            netns: Vec::new(),
            process: master.process,
            developer: master.developer,
            tls: Default::default(),
            global: global.clone(),
            proxies: Vec::new(),
            http_clients: Vec::new(),
            acme: Vec::new(),
            runtime: Some(Box::new(master.runtime)),
            env: master.env,
            hostname: master.hostname,
            threads: vec![ThreadInfo { index: 0, group: 0 }],
            sockets: Vec::new(),
            max_conn: master.max_conn,
            max_fd: i32::try_from(master.process.max_sockets).ok(),
            local_time: master.local_time,
            child_setup: master.child_setup,
            on_thread_start: Arc::new(|_| {}),
            on_threads_started: Box::new(|| {}),
            seed: master.seed,
            vars: Default::default(),
            patterns: Vec::new(),
            http_errors: Default::default(),
            userlists: Default::default(),
            hardening: Default::default(),
            caches: Vec::new(),
            fcgi_apps: Default::default(),
            lua: Vec::new(),
            mailers: Default::default(),
            lua_filters: Vec::new(),
            default_filters: Vec::new(),
            master_id: Some(master.master_id),
            startup_log: Default::default(),
            early_logs: Vec::new(),
            quiet: master.quiet,
            traces: false,
            log_sections: Default::default(),
            peers: Default::default(),
            old_processes: 0,
            resolvers: Default::default(),
        };
        let threads = std::mem::take(&mut setup.threads);
        let shared = crate::shared(&mut setup, global, &threads);
        State(Arc::new(shared))
    }
}

impl State {
    /// Sets what `show info` counts of the master's own command line: the
    /// connections, each a stream, those there are now and the requests.
    pub fn counted(&self, connections: u64, requests: u64, clients: u32) {
        let mut totals = self.0.totals.lock();
        (totals.connections, totals.streams) = (connections, connections);
        totals.current_streams = clients;
        drop(totals);
        // C's master has a task for its `MASTER` proxy, one for the stream of
        // each client and one for the applet of the one which asks.
        self.0.master_tasks.store(clients + 2, Ordering::Relaxed);
        self.0.jobs.store(1 + clients, Ordering::Relaxed);
        let requests = u32::try_from(requests).unwrap_or(u32::MAX);
        self.0.logs.requests.store(requests, Ordering::Relaxed);
    }
}

/// What `show sess`, `show sess all` and `show fd` list.
#[derive(Clone, Copy)]
pub enum Listing {
    Sessions,
    Full,
    /// `show sess <id>`.
    One(usize),
    Descriptors,
}

impl Listing {
    /// What `show sess <word>` lists, where the word is an identifier.
    pub fn one(word: &[u8]) -> Option<Listing> {
        let id = hap_core::number::strtol(word, 0).0 as usize;
        (id != 0).then_some(Listing::One(id))
    }
}

/// A client of the master's command line.
pub struct Listed {
    pub number: u64,
    /// An address of what holds it, shown where C has its pointers.
    pub address: usize,
    pub fd: i32,
    /// The `id` of the listener it came in on.
    pub listener: u32,
    /// Seconds and microseconds.
    pub accepted: (u64, u32),
    /// Its age in seconds.
    pub age: u64,
    pub read: u64,
    pub written: u64,
    /// It is the one which asks.
    pub asking: bool,
}

impl Listed {
    /// Its address and that of its listener, as `show sess` writes them.
    fn ends(&self) -> Option<(&'static str, String, String)> {
        let ends = socket_ends(self.fd)?;
        Some(match ends.local.0 {
            Address::V4(ip) => {
                let (peer, port) = ends.peer?;
                let Address::V4(peer) = peer else {
                    return None;
                };
                let local = format!("{ip}:{}", ends.local.1);
                ("tcpv4", format!("{peer}:{port}"), local)
            }
            Address::V6(ip) => {
                let (peer, port) = ends.peer?;
                let Address::V6(peer) = peer else {
                    return None;
                };
                let local = format!("{ip}:{}", ends.local.1);
                ("tcpv6", format!("{peer}:{port}"), local)
            }
            _ => {
                let unix = format!("unix:{}", self.listener);
                ("unix_stream", unix.clone(), unix)
            }
        })
    }

    /// The line of `show sess`. The one which asks is in the middle of its
    /// command; the others wait for one.
    fn line(&self, out: &mut String) {
        let Some((proto, source, _)) = self.ends() else {
            return;
        };
        let age = human_time(i32::try_from(self.age).unwrap_or(i32::MAX), 1);
        let (calls, req, res, res_an, scf, scb) = match self.asking {
            true => (
                2,
                0x848000,
                0x8000_0000_u32,
                0x800_0000,
                "8,41002h",
                "8,20401h",
            ),
            false => {
                let wrote = if self.written > 0 { 0x4_0000 } else { 0 };
                (1, 0, 0x8000_0000 | wrote, 0, "8,400h", "0,1h")
            }
        };
        let _ = writeln!(
            out,
            "{:#x}: proto={proto} src={source} fe=MASTER be=MASTER srv=<none> ts=00 epoch=0 \
             age={age} calls={calls} rate=0 cpu=0 lat=0 rq[f={req:06x}h,i=0,an=10000h,ax=] \
             rp[f={res:08x}h,i=0,an={res_an:02x}h,ax=] scf=[{scf},fd=1/{},rex=,wex=] \
             scb=[{scb},fd=1/-1,rex=,wex=] exp= rc=0 c_exp=",
            self.address, self.fd
        );
    }
}

impl State {
    /// Writes what `show sess`, `show sess all` or `show fd` say of the
    /// master, whose `-S` sockets, accepting socket pair ends and clients
    /// these are.
    pub fn list(
        &self,
        what: Listing,
        listening: &[i32],
        pairs: &[i32],
        clients: &[Listed],
        out: &mut Vec<u8>,
    ) {
        let mut text = String::new();
        match what {
            Listing::Sessions => clients.iter().for_each(|client| client.line(&mut text)),
            Listing::Full => clients.iter().for_each(|c| self.full(c, &mut text)),
            Listing::One(id) => match clients.iter().find(|client| client.address == id) {
                Some(client) => self.full(client, &mut text),
                None => text.push_str("Session not found.\n"),
            },
            Listing::Descriptors => descriptors(listening, pairs, clients, &mut text),
        }
        out.extend_from_slice(text.as_bytes());
    }

    /// The lines of `show sess all`, as `__strm_dump_to_buffer()` writes them
    /// for a stream of the master.
    fn full(&self, client: &Listed, out: &mut String) {
        let Some((proto, source, local)) = client.ends() else {
            return;
        };
        let (seconds, micros) = client.accepted;
        let time = (self.0.local_time)(seconds as i64);
        let date = log_date_millis(&time.tm, 0).unwrap_or_default();
        let date = date.strip_suffix(".000").unwrap_or(&date);
        let at = client.address;
        let age = human_time(i32::try_from(client.age).unwrap_or(i32::MAX), 1);
        let asking = client.asking;
        let written = client.written;
        let (flags, epoch, turns) = match asking {
            true => (
                0x2000_000b_u32,
                "0x1",
                "p_con=1 p_stc=3 p_req=3 p_res=3 p_prp=3",
            ),
            // One which has sent a command keeps what was made of it.
            false if written > 0 => (0x2000_0008, "0", "p_con=0 p_stc=1 p_req=3 p_res=3 p_prp=3"),
            false => (0x2000_0008, "0", "p_con=0 p_stc=1 p_req=1 p_res=1 p_prp=1"),
        };
        let calls = if asking { 2 } else { 1 };
        let _ = write!(
            out,
            "{at:#x}: [{date}.{micros:06}] id={} proto={proto} source={source}\n  \
             flags={flags:#x}, conn_retries=0, conn_exp=<NEVER> conn_et=0x000 srv_conn=(nil), \
             pend_pos=(nil) waiting=0 epoch={epoch}\n  {turns}\n  \
             frontend=MASTER (id=4294967295 mode=cli), listener=? (id={}) addr={local}\n  \
             backend=MASTER (id=4294967295 mode=cli)\n  server=<none> (id=0)\n  \
             task={:#x} (state=0x00 nice=-64 calls={calls} rate=0 exp=<NEVER> tid=0(1/0) \
             age={age})\n",
            client.number,
            client.listener,
            at + 1,
        );
        let (read, fd) = (client.read, client.fd);
        let scf = match asking {
            true => format!(
                "flags=0x00041002 ioto=0s state=EST endp=CONN,{:#x},0x5060c041 sub=0 in={read} \
                 out=0 rex=<NEVER> wex=<NEVER> rto=0s wto=<NEVER>",
                at + 3
            ),
            false => format!(
                "flags=0x00000400 ioto=0s state=EST endp=CONN,{:#x},0x50640041 sub=1 in={read} \
                 out={written} rex=<NEVER> wex=<NEVER> rto=? wto=<NEVER>",
                at + 3
            ),
        };
        let (connection, state) = match asking {
            true => (0x0004_0300_u32, 0x1122),
            false => (0x300, 0x21),
        };
        // The listener, at an address of its own.
        let target = 0x10000 * client.listener as usize + client.address;
        let _ = write!(
            out,
            "  scf={:#x} {scf}\n    iobuf.flags=0x00000000 .pipe=0 .buf=0@(nil)+0/0\n      \
             co0={:#x} ctrl={proto} xprt=RAW mux=PASS target=LISTENER:{target:#x}\n      \
             flags=0x{connection:08x} fd=1/{fd} fd.state={state:x} updt=0 fd.tmask=0x1\n",
            at + 2,
            at + 4,
        );
        if asking {
            let _ = write!(
                out,
                "  scb={:#x} flags=0x00020401 ioto=0s state=EST endp=APPCTX,{:#x},0x50000442 \
                 sub=0 in=0 out={} rex=<NEVER> wex=<NEVER> rto=0s wto=<NEVER>\n    \
                 iobuf.flags=0x00000000 .pipe=0 .buf=0@(nil)+0/0\n      app1={:#x} st0=12 \
                 st1=4 applet=<MCLI> tid=0 nice=-64 calls=2 rate=0\n",
                at + 5,
                at + 6,
                // The command goes on with ` -` behind its `on`.
                read + 2,
                at + 6,
            );
        } else {
            let _ = write!(
                out,
                "  scb={:#x} flags=0x00000001 ioto=0s state=INI endp=NONE,(nil),0x00000050 sub=0 \
                 in=0 out=0 rex=<NEVER> wex=<NEVER> rto=<NEVER> wto=<NEVER>\n    \
                 iobuf.flags=0x00000000 .pipe=0 .buf=0@(nil)+0/0\n",
                at + 5,
            );
        }
        let wrote = if !asking && written > 0 { 0x4_0000 } else { 0 };
        let (req, res_an) = match asking {
            true => (0x848000_u32, 0x800_0000_u32),
            false => (0, 0),
        };
        for (name, address, f, an) in [
            ("req", at + 7, format!("{req:06x}"), 0x10000),
            (
                "res",
                at + 8,
                format!("{:08x}", 0x8000_0000_u32 | wrote),
                res_an,
            ),
        ] {
            let _ = write!(
                out,
                "  {name}={address:#x} (f=0x{f} an={an:#x} tofwd=0)\n      an_exp=<NEVER> \
                 buf={:#x} data=(nil) o=0 p=0 i=0 size=0\n",
                address + 8
            );
        }
    }
}

/// `show fd` of the master: its `-S` sockets and its clients. The socket
/// pairs to its workers and to the program which follows are not listed.
/// What a line of the master's `show fd` is about.
#[derive(Clone, Copy)]
enum Descriptor<'a> {
    /// A `-S` socket.
    Line,
    /// An end of a socket pair.
    Pair,
    /// What wakes the loop, which in C is a pipe of each thread.
    Waker,
    Client(&'a Listed),
}

/// The descriptors which wake the loop: tokio's and the signals'. None where
/// `/proc` cannot be read.
fn wakers() -> impl Iterator<Item = i32> {
    let entries = std::fs::read_dir("/proc/self/fd").into_iter().flatten();
    entries.filter_map(|entry| {
        let entry = entry.ok()?;
        let target = std::fs::read_link(entry.path()).ok()?;
        let target = target.to_str()?;
        let wakes = target == "anon_inode:[eventfd]" || target == "anon_inode:[signalfd]";
        wakes.then(|| entry.file_name().to_str()?.parse().ok())?
    })
}

fn descriptors(listening: &[i32], pairs: &[i32], clients: &[Listed], out: &mut String) {
    let start = |out: &mut String, fd: i32, handler: &str| {
        let _ = write!(
            out,
            "  {fd:5} : st=0x000000(cl heopi W:sra R:sra) ref=0 gid=1 tmask=0x1 umask=0x0 \
             prmsk=0x0 pwmsk=0x0 owner=0x0 gen=0 tkov=0 iocb=0x0({handler})"
        );
    };
    let family = |ends: &Ends| match ends.local.0 {
        Address::V4(_) => "ipv4",
        Address::V6(_) => "ipv6",
        _ => "unix",
    };
    let lines = listening.iter().map(|&fd| (fd, Descriptor::Line));
    let pairs = pairs.iter().map(|&fd| (fd, Descriptor::Pair));
    let clients = clients.iter().map(|c| (c.fd, Descriptor::Client(c)));
    let wakers = wakers().map(|fd| (fd, Descriptor::Waker));
    let mut lines: Vec<(i32, Descriptor<'_>)> =
        lines.chain(pairs).chain(clients).chain(wakers).collect();
    lines.sort_by_key(|&(fd, _)| fd);
    for (fd, what) in lines {
        if let Descriptor::Waker = what {
            start(out, fd, "poller_pipe_io_handler");
            out.push('\n');
            continue;
        }
        let Some(ends) = socket_ends(fd) else {
            continue;
        };
        let name = family(&ends);
        let port = match name {
            "unix" => String::new(),
            _ => format!(" lport={}", ends.local.1),
        };
        match what {
            Descriptor::Client(client) => {
                start(out, fd, "sock_conn_iocb");
                let remote = match ends.peer {
                    Some((_, port)) if name != "unix" => format!(" rport={port}"),
                    _ => String::new(),
                };
                // `CO_FL_SOCK_RD_SH`, of a caller which has ended its side.
                let flags = 0x300 | u32::from(hap_net::read_ended(client.fd)) << 18;
                let _ = writeln!(
                    out,
                    " back=0 cflg=0x{flags:08x} cerr=0 fam={name}{port}{remote} fe=MASTER mux=PASS \
                     ctx={:#x} xprt=RAW",
                    client.address
                );
            }
            _ => {
                start(out, fd, "sock_accept_iocb");
                let state = match what {
                    Descriptor::Line => "LIS",
                    _ => "RDY",
                };
                let _ = writeln!(out, " l.st={state} fe=MASTER fam={name}{port}");
            }
        }
    }
}

/// Whether a command has left the messages of the thread marked `CLI : `,
/// the master's own among them.
pub fn marks_messages() -> bool {
    crate::usermsgs::marked()
}

/// Whether a worker has the command the words name.
pub fn knows(words: &[Vec<u8>]) -> bool {
    command::listed().any(|command| {
        command
            .words
            .iter()
            .enumerate()
            .all(|(at, word)| words.get(at).is_some_and(|w| w == word.as_bytes()))
    })
}

/// The settings of one client of the master for the commands of a worker.
pub struct Session(Client);

impl Session {
    /// `line` is the level of the line which accepted the client.
    pub fn new(state: &State, line: AccessLevel) -> Session {
        let mut client = Client::without_line(state.0.clone());
        client.line_level = line;
        Session(client)
    }

    /// Runs one command and appends its answer. False if no line feed ends it.
    pub async fn run(
        &mut self,
        level: AccessLevel,
        expert: bool,
        experimental: bool,
        line: &Command<'_>,
        out: &mut Vec<u8>,
    ) -> bool {
        let client = &mut self.0;
        (client.level, client.expert, client.experimental) = (level, expert, experimental);
        match client.execute(line) {
            Reply::Silent | Reply::Script(_) => {}
            // There is no listening socket to send, and nothing ends it.
            Reply::Sockets => return false,
            Reply::Message(severity, text) => out.extend(message(client, severity, &text)),
            Reply::Output(text) => out.extend(text),
            // A part fills what it is given up to a buffer: each gets its own.
            Reply::Dump(mut dump) => loop {
                let mut part = Vec::new();
                let more = dump.next(&mut part);
                out.append(&mut part);
                if !more {
                    break;
                }
            },
            // The client's side has ended with its line: what there is, once.
            Reply::Follow(mut follow) => {
                let room = client.shared.global.tune.bufsize as usize;
                while !follow.read(out, room) {}
            }
            Reply::Wait(wait) => {
                let (mut buffer, mut chunk, mut ended) = (Vec::new(), [0; 1], true);
                let input = wait::Input {
                    reader: &mut tokio::io::empty(),
                    buffer: &mut buffer,
                    chunk: &mut chunk,
                    ended: &mut ended,
                };
                if let Some(Reply::Message(severity, text)) =
                    wait::run(&client.shared, wait, input).await
                {
                    out.extend(message(client, severity, &text));
                }
            }
            Reply::Http(exchange) => {
                let (mut buffer, mut chunk, mut ended) = (Vec::new(), [0; 1], true);
                let input = wait::Input {
                    reader: &mut tokio::io::empty(),
                    buffer: &mut buffer,
                    chunk: &mut chunk,
                    ended: &mut ended,
                };
                let _ = httpclient::answer(exchange, input, out, client.timeout).await;
            }
            Reply::Quic(which, format) => {
                out.extend(client.shared.quic.listed.dump(which, format).await);
            }
        }
        !std::mem::take(&mut client.no_line_feed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<Vec<u8>> {
        line.split(' ').map(|w| w.as_bytes().to_vec()).collect()
    }

    #[test]
    fn a_command_of_a_worker_is_known_by_its_first_words() {
        assert!(knows(&words("show map x")));
        assert!(knows(&words("add backend b from d")));
        assert!(!knows(&words("show nothing")));
        assert!(!knows(&words("reload")));
    }
}
