//! `show sess` and `shutdown session`.
//! C: stream.c: cli_parse_show_sess, cli_io_handler_dump_sess,
//! strm_dump_to_buffer, cli_parse_shutdown_session
//!
//! What only C's engine has (the flags and analysers of the two channels, the
//! times of their reads and writes, buffers and multiplexer state) is zero or
//! empty in the short form and left out of the full one.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Mode};
use hap_core::addr::Address;
use hap_core::number::strtol;
use hap_core::time::{human_time, log_date_millis};
use hap_core::units::{TimeUnit, parse_time};
use tokio::time::Instant;

use super::command::{Answer, Args, Client, Command, Dump, Reply, error};
use super::proxies::find;
use crate::Owner;
use crate::lua::STREAM_FRONTEND;
use crate::runtime::Shared;
use crate::server::dynamic::find_server;
use crate::stream::registry::{Doing, Entry, ServerSide};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["show", "sess"],
        "show sess [help|<id>|all] [opts...]     : report the list of current streams or dump this \
         exact stream",
        show,
    ),
    Command::new(
        &["shutdown", "session"],
        "shutdown session [id]                   : kill a specific session",
        shutdown,
    ),
];

const HELP: &str = "Usage: show sess [<id> | all | help] [<options>*]
Dumps active streams (formerly called 'sessions'). Available selectors:
   <id>         dump only this stream identifier (0x...)
   all          dump all matching streams in large format
   help         show this message
   susp         report streams considered suspicious
Available options: 
   show-uri     also display the transaction URI, if available
   older <age>  only display streams older than <age> seconds
   server <b/s> only show streams attached to this backend+server
   backend <b>  only show streams attached to this backend
   frontend <f> only show streams attached to this frontend
Without any argument, all streams are dumped in a shorter format.";

#[derive(Debug, Clone, Copy, Default)]
enum Which {
    /// All, a line each.
    #[default]
    Lines,
    /// All that match, in full.
    All,
    One(usize),
}

#[derive(Debug, Clone, Copy)]
enum Filter {
    Server(usize, usize),
    Backend(usize),
    Frontend(usize),
}

#[derive(Debug, Default)]
struct Request {
    which: Which,
    min_age: u64,
    uri: bool,
    suspicious: bool,
    filter: Option<Filter>,
}

fn parse(shared: &Shared, args: &Args<'_>) -> Result<Request, Reply> {
    let mut request = Request::default();
    let mut at = 2;
    match args.get(at) {
        b"" => {}
        b"older" => {
            let age = args.get(at + 1);
            if age.is_empty() {
                return Err(error("Expects a minimum age (in seconds by default).\n"));
            }
            let age = parse_time(age, TimeUnit::Seconds)
                .value(|_| {})
                .map_err(|_| error("Invalid age.\n"))?;
            request.min_age = age.into();
            request.which = Which::All;
            at += 2;
        }
        b"all" => {
            request.which = Which::All;
            at += 1;
        }
        b"help" => return Err(error(HELP)),
        word => {
            let id = strtol(word, 0).0 as usize;
            if id != 0 {
                request.which = Which::One(id);
                at += 1;
            }
        }
    }
    const ONE: &str = "Only one of backend, frontend or server may be set.\n";
    while !args.get(at).is_empty() {
        let (word, value) = (args.get(at), args.get(at + 1));
        match word {
            b"show-uri" => request.uri = true,
            b"susp" => request.suspicious = true,
            b"server" | b"backend" | b"frontend" => {
                if request.filter.is_some() {
                    return Err(error(ONE));
                }
                request.filter = Some(filter(shared, word, value)?);
                at += 1;
            }
            _ => {
                let mut text = b"Unsupported option '".to_vec();
                text.extend_from_slice(word);
                text.extend_from_slice(b"', try 'help' for more info.\n");
                return Err(error(text));
            }
        }
        at += 1;
    }
    Ok(request)
}

fn filter(shared: &Shared, kind: &[u8], value: &[u8]) -> Result<Filter, Reply> {
    if value.is_empty() {
        return Err(error(match kind {
            b"server" => "Missing server name (<backend>/<server>).\n",
            b"backend" => "Missing backend name.\n",
            _ => "Missing frontend name.\n",
        }));
    }
    let backend = |name| find(shared, name, Caps::BE).ok_or_else(|| error("No such backend.\n"));
    Ok(match kind {
        b"server" => {
            let slash = value.iter().position(|&c| c == b'/');
            let (name, server) =
                slash.map_or((value, &[][..]), |at| (&value[..at], &value[at + 1..]));
            if server.is_empty() {
                return Err(error("Require 'backend/server'.\n"));
            }
            let proxy = backend(name)?;
            let server =
                find_server(shared, proxy, server).ok_or_else(|| error("No such server.\n"))?;
            Filter::Server(proxy, server)
        }
        b"backend" => Filter::Backend(backend(value)?),
        _ => Filter::Frontend(
            find(shared, value, Caps::FE).ok_or_else(|| error("No such frontend.\n"))?,
        ),
    })
}

impl Request {
    fn wants(&self, entry: &Arc<Entry>, doing: &Doing) -> bool {
        if self.min_age != 0 && entry.identity.begun.elapsed().as_secs() < self.min_age {
            return false;
        }
        let identity = &entry.identity;
        // Without a backend of its own a stream is its frontend's.
        let backend = doing
            .backend
            .or((!identity.cli).then_some(identity.frontend));
        let matches = match self.filter {
            None => true,
            Some(Filter::Server(b, s)) => backend == Some(b) && doing.server == Some(s),
            Some(Filter::Backend(b)) => backend == Some(b),
            Some(Filter::Frontend(f)) => !identity.cli && identity.frontend == f,
        };
        // None of ours is without a timer or its client.
        matches
            && !self.suspicious
            && match self.which {
                Which::One(id) => id == entry.id(),
                Which::Lines | Which::All => true,
            }
    }
}

fn show(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let shared = client.shared.clone();
    let request = parse(&shared, args)?;
    let mut listed = shared
        .streams
        .snapshot(client.stream.as_deref())
        .into_iter();
    let mut found = false;
    Ok(Reply::Dump(Dump::new(move |out| {
        let room = out.len() + shared.global.tune.bufsize as usize;
        while out.len() < room {
            let Some(listed) = listed.next() else {
                if matches!(request.which, Which::One(_)) && !found {
                    out.extend_from_slice(b"Session not found.\n");
                }
                return false;
            };
            found |= dump(&shared, &request, &listed, out);
            if found && matches!(request.which, Which::One(_)) {
                return false;
            }
        }
        true
    })))
}

/// Appends a stream which is still there and asked for.
fn dump(shared: &Shared, request: &Request, listed: &Weak<Entry>, out: &mut Vec<u8>) -> bool {
    let Some(entry) = listed.upgrade() else {
        return false;
    };
    let doing = entry.doing.lock();
    if !request.wants(&entry, &doing) {
        return false;
    }
    let described = Described::new(shared, &entry, &doing, request.uri);
    match request.which {
        Which::Lines => described.line(out),
        Which::All | Which::One(_) => described.full(out),
    }
    true
}

/// One stream, with the names of what it uses.
struct Described<'a> {
    shared: &'a Shared,
    entry: &'a Arc<Entry>,
    doing: &'a Doing,
    uri: bool,
}

impl<'a> Described<'a> {
    fn new(shared: &'a Shared, entry: &'a Arc<Entry>, doing: &'a Doing, uri: bool) -> Self {
        Described {
            shared,
            entry,
            doing,
            uri,
        }
    }

    fn proto(&self) -> &'static str {
        let listener = self.shared.listeners.get(self.entry.identity.socket);
        listener.map_or("?", |l| l.protocol())
    }

    /// The address of one end of the client's connection.
    fn address(&self, address: Option<SocketAddr>) -> Option<String> {
        let listener = self.listener();
        match address {
            Some(address) => Some(format!("{}:{}", address.ip(), address.port())),
            None => self
                .proto()
                .ends_with("stream")
                .then(|| format!("unix:{listener}")),
        }
    }

    /// The number of the listener, 0 for none.
    fn listener(&self) -> u32 {
        let listener = self.shared.listeners.get(self.entry.identity.socket);
        listener.map_or(0, |l| l.number)
    }

    /// The task's nice value: what `set-nice` set, else the `nice` of the
    /// `bind` line, which is -64 for a `stats socket` without one.
    fn nice(&self) -> i32 {
        if let Some(nice) = self.entry.kill.nice() {
            return nice;
        }
        if self.of_script() {
            return 0;
        }
        let socket = self.shared.listeners.get(self.entry.identity.socket);
        match socket.map(|listener| listener.owner) {
            Some(Owner::Frontend { proxy, bind }) => self.shared.proxies[proxy].binds[bind].nice,
            Some(Owner::Cli { bind }) => match self.shared.global.stats.sockets[bind].nice {
                0 => -64,
                nice => nice,
            },
            _ => 0,
        }
    }

    /// A connection of a script's socket, whose proxy is not one of the configuration's.
    fn of_script(&self) -> bool {
        self.entry.identity.frontend == STREAM_FRONTEND
    }

    fn frontend(&self) -> &'a [u8] {
        match self.entry.identity.cli {
            true => b"GLOBAL",
            false if self.of_script() => b"LUA-SOCKET",
            false => &self.shared.proxies[self.entry.identity.frontend].name,
        }
    }

    /// The backend, if the proxy it uses can be one.
    fn backend(&self) -> Option<usize> {
        let identity = &self.entry.identity;
        let at = self.doing.backend.unwrap_or(identity.frontend);
        (!identity.cli && !self.of_script() && self.shared.proxies[at].caps.contains(Caps::BE))
            .then_some(at)
    }

    fn server(&self) -> Option<(&'a [u8], u32)> {
        let server = &self.shared.proxies[self.backend()?].servers[self.doing.server?];
        Some((&server.name, server.id))
    }

    fn server_side(&self) -> ServerSide {
        match self.entry.identity.cli {
            true => ServerSide::Established,
            false => self.doing.server_side,
        }
    }

    /// Milliseconds left to connect, if there are any.
    fn connecting_left(&self) -> String {
        let left = self
            .doing
            .connect_by
            .map(|by| by.saturating_duration_since(Instant::now()))
            .filter(|left| !left.is_zero());
        left.map_or_else(String::new, |left| {
            human_time(i32::try_from(left.as_millis()).unwrap_or(i32::MAX), 1000)
        })
    }

    fn age(&self) -> String {
        let seconds = self.entry.identity.begun.elapsed().as_secs();
        human_time(i32::try_from(seconds).unwrap_or(i32::MAX), 1)
    }

    /// The descriptors of the two connections.
    fn descriptors(&self) -> (i32, i32) {
        let client = self.entry.identity.client_fd.unwrap_or(-1);
        (client, self.doing.server_fd.unwrap_or(-1))
    }

    fn line(&self, out: &mut Vec<u8>) {
        let identity = &self.entry.identity;
        let _ = write_to(
            out,
            format_args!("{:#x}: proto={}", self.entry.id(), self.proto()),
        );
        if let Some(source) = self.address(identity.source) {
            let _ = write_to(out, format_args!(" src={source} fe="));
            out.extend_from_slice(self.frontend());
            out.extend_from_slice(b" be=");
            let backend = self.backend().map(|at| &self.shared.proxies[at].name[..]);
            out.extend_from_slice(backend.unwrap_or(b"<NONE>"));
            out.extend_from_slice(b" srv=");
            out.extend_from_slice(self.server().map_or(b"<none>", |(name, _)| name));
        }
        let epoch = match self.entry.epoch() {
            0 => "0".to_owned(),
            epoch => format!("{epoch:#x}"),
        };
        let (client, server) = self.descriptors();
        let connecting = self.connecting_left();
        let c_exp = match self.doing.server_side {
            ServerSide::Connecting | ServerSide::TurnAround => &connecting[..],
            _ => "",
        };
        let _ = write_to(
            out,
            format_args!(
                " ts=00 epoch={epoch} age={} calls={} rate=0 cpu=0 lat=0 \
                 rq[f=000000h,i=0,an=00h,ax=] rp[f=000000h,i=0,an=00h,ax=] \
                 scf=[8,0h,fd=1/{client},rex=,wex=] scb=[{},0h,fd=1/{server},rex=,wex=] \
                 exp={connecting} rc={} c_exp={c_exp}",
                self.age(),
                self.entry.kill.calls(),
                self.server_side() as u8,
                self.doing.retries,
            ),
        );
        if self.uri && self.doing.http {
            self.quoted_uri(out);
        }
        out.push(b'\n');
    }

    fn quoted_uri(&self, out: &mut Vec<u8>) {
        if let Some(uri) = &self.doing.uri {
            out.extend_from_slice(b" uri=\"");
            out.extend_from_slice(uri);
            out.push(b'"');
        }
    }

    /// The backend and the server of a script's socket, with the two ends of its connection once it has one.
    fn script_ends(&self, out: &mut Vec<u8>) {
        let ends = self.doing.server_fd.and_then(hap_net::socket_ends);
        out.extend_from_slice(b"\n  backend=LUA-SOCKET (id=4294967295 mode=tcp)");
        let address = |out: &mut Vec<u8>, at: Option<&(Address, u16)>| match at {
            Some((Address::V4(ip), port)) => {
                let _ = write_to(out, format_args!(" addr={ip}:{port}"));
            }
            Some((Address::V6(ip), port)) => {
                let _ = write_to(out, format_args!(" addr={ip}:{port}"));
            }
            _ => {}
        };
        address(out, ends.as_ref().map(|ends| &ends.local));
        out.extend_from_slice(b"\n  server=(null) (id=0)");
        address(out, ends.as_ref().and_then(|ends| ends.peer.as_ref()));
        out.push(b'\n');
    }

    fn full(&self, out: &mut Vec<u8>) {
        let identity = &self.entry.identity;
        let id = self.entry.id();
        let (seconds, micros) = identity.accepted;
        let local = (self.shared.local_time)(seconds);
        let date = log_date_millis(&local.tm, 0).unwrap_or_default();
        let date = date.strip_suffix(".000").unwrap_or(&date);
        let _ = write_to(
            out,
            format_args!(
                "{id:#x}: [{date}.{micros:06}] id={} proto={}",
                identity.number,
                self.proto()
            ),
        );
        if let Some(source) = self.address(identity.source) {
            let _ = write_to(out, format_args!(" source={source}"));
        }
        let epoch = self.entry.epoch();
        let _ = write_to(
            out,
            format_args!(
                "\n  conn_retries={} epoch={}\n  frontend=",
                self.doing.retries,
                match epoch {
                    0 => "0".to_owned(),
                    epoch => format!("{epoch:#x}"),
                }
            ),
        );
        out.extend_from_slice(self.frontend());
        let listener = self.listener();
        let (uuid, mode) = match identity.cli {
            true => (0, Mode::Tcp),
            false if self.of_script() => (u32::MAX, Mode::Tcp),
            false => {
                let frontend = &self.shared.proxies[identity.frontend];
                (frontend.uuid, frontend.mode)
            }
        };
        let _ = write_to(
            out,
            format_args!(
                " (id={uuid} mode={}), listener=? (id={listener})",
                word(mode)
            ),
        );
        if let Some(destination) = self.address(identity.destination) {
            let _ = write_to(out, format_args!(" addr={destination}"));
        }
        match self.backend() {
            Some(at) => {
                let backend = &self.shared.proxies[at];
                out.extend_from_slice(b"\n  backend=");
                out.extend_from_slice(&backend.name);
                let _ = write_to(
                    out,
                    format_args!(
                        " (id={} mode={})\n  server=",
                        backend.uuid,
                        word(backend.mode)
                    ),
                );
                let (name, id) = self.server().unwrap_or((b"<none>", 0));
                out.extend_from_slice(name);
                let _ = write_to(out, format_args!(" (id={id})\n"));
            }
            None if self.of_script() => self.script_ends(out),
            None => out
                .extend_from_slice(b"\n  backend=<NONE> (id=-1 mode=-)\n  server=<NONE> (id=-1)\n"),
        }
        let thread = identity.thread;
        let _ = write_to(
            out,
            format_args!(
                "  task (nice={} calls={} exp={} tid={thread}(1/{thread}) age={})\n",
                self.nice(),
                self.entry.kill.calls(),
                match self.connecting_left() {
                    left if left.is_empty() => "<NEVER>".to_owned(),
                    left => left,
                },
                self.age(),
            ),
        );
        if self.doing.http {
            let (request, response, status) = match self.doing.status {
                Some(status) => ("MSG_DONE", "MSG_DATA", i32::from(status)),
                None => ("MSG_DONE", "MSG_RPBEFORE", -1),
            };
            let _ = write_to(
                out,
                format_args!(
                    "  txn meth={} status={status} req.st={request} rsp.st={response}",
                    self.doing.method
                ),
            );
            if self.uri {
                self.quoted_uri(out);
            }
            out.push(b'\n');
        }
        let (client, server) = self.descriptors();
        for (side, state, fd) in [
            ("scf", ServerSide::Established, client),
            ("scb", self.server_side(), server),
        ] {
            let _ = write_to(
                out,
                format_args!("  {side} state={} fd=1/{fd}\n", state_word(state)),
            );
        }
    }
}

fn word(mode: Mode) -> &'static str {
    match mode {
        Mode::Tcp => "tcp",
        Mode::Http => "http",
        _ => "?",
    }
}

fn state_word(state: ServerSide) -> &'static str {
    match state {
        ServerSide::Initial => "INI",
        ServerSide::Queued => "QUE",
        ServerSide::TurnAround => "TAR",
        ServerSide::Connecting => "CON",
        ServerSide::Established => "EST",
    }
}

fn write_to(out: &mut Vec<u8>, text: std::fmt::Arguments<'_>) -> std::fmt::Result {
    let mut line = String::new();
    line.write_fmt(text)?;
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn shutdown(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let id = strtol(args.get(2), 0).0 as usize;
    if id == 0 {
        return Ok(error("Session pointer expected (use 'show sess').\n"));
    }
    match client.shared.streams.find(id) {
        Some(entry) => {
            entry.kill.end(b'K');
            Ok(Reply::Silent)
        }
        None => Ok(error("No such session (use 'show sess').\n")),
    }
}
