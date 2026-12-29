//! `show sess` and `shutdown session`.
//! C: stream.c: cli_parse_show_sess, cli_io_handler_dump_sess,
//! strm_dump_to_buffer, cli_parse_shutdown_session
//!
//! What only C's engine has (the flags and analysers of the two channels, the
//! times of their reads and writes, the multiplexers' state) is derived from
//! what a stream has said it is doing: [`view`].

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Mode};
use hap_core::addr::Address;
use hap_core::anon::hash_word;
use hap_core::number::strtol;
use hap_core::time::{human_time, log_date_millis};
use hap_core::units::{TimeUnit, parse_time};
use tokio::time::Instant;

mod full;
mod live;
mod view;

pub(crate) use view::mux_name;
use view::{Channel, End, Kind, Source, Stage, View, mode_word as word, state_word, time};

use super::command::{Answer, Args, Client, Command, Dump, Reply, Wait, error};
use super::muxes::{self, Answers, Question, Shown};
use super::proxies::find;
use crate::Owner;
use crate::lua::STREAM_FRONTEND;
use crate::runtime::Shared;
use crate::server::dynamic::find_server;
use crate::stream::registry::{Doing, Entry, Internal, Mux, Role, ServerSide};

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
    /// The frontend of a `log-forward` section, which is not among the
    /// proxies here.
    Section(usize),
}

#[derive(Debug, Default)]
struct Request {
    which: Which,
    min_age: u64,
    uri: bool,
    suspicious: bool,
    /// `set anon`
    anon_key: u32,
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
        _ => find(shared, value, Caps::FE)
            .map(Filter::Frontend)
            .or_else(|| {
                let sections = &shared.logs.forward_sections;
                let at = sections.iter().position(|s| s.proxy.name == value);
                at.map(Filter::Section)
            })
            .ok_or_else(|| error("No such frontend.\n"))?,
    })
}

impl Request {
    fn wants(&self, shared: &Shared, entry: &Arc<Entry>, doing: &Doing) -> bool {
        if self.min_age != 0 && seconds_since(entry.identity.begun) < self.min_age {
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
            Some(Filter::Section(at)) => identity.internal.as_ref().is_some_and(|internal| {
                let section = shared.logs.forward_sections.get(at);
                section.is_some_and(|s| s.proxy.name == internal.frontend)
            }),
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
    let mut request = parse(&shared, args)?;
    request.anon_key = client.anon_key;
    let listed = shared.streams.snapshot(client.stream.as_deref());
    let next = Rc::new(RefCell::new(Next {
        listed: listed.into_iter(),
        asked: VecDeque::new(),
        answers: Answers::new(),
    }));
    let ask = {
        let next = next.clone();
        let which = request.which;
        move || Next::ask(&next, which)
    };
    let mut found = false;
    // What the parts before have written (the asking stream's `out=`).
    let mut written = 0;
    let part = move |out: &mut Vec<u8>| {
        let start = out.len();
        let room = out.len() + shared.global.tune.bufsize as usize;
        let next = &mut *next.borrow_mut();
        while out.len() < room {
            let Some(listed) = next.asked.pop_front() else {
                if next.listed.len() != 0 {
                    break;
                }
                if matches!(request.which, Which::One(_)) && !found {
                    out.extend_from_slice(b"Session not found.\n");
                }
                return false;
            };
            found |= dump(&shared, &request, &listed, &next.answers, out, written);
            if found && matches!(request.which, Which::One(_)) {
                return false;
            }
        }
        written += (out.len() - start) as u64;
        true
    };
    Ok(Reply::Dump(Dump::new(part).asking(ask)))
}

/// The streams `show sess` has yet to describe.
struct Next {
    listed: std::vec::IntoIter<Weak<Entry>>,
    /// Those the multiplexed connections have been asked about, and what they
    /// have said.
    asked: VecDeque<Weak<Entry>>,
    answers: Answers,
}

impl Next {
    const AT_ONCE: usize = 64;

    fn ask(next: &Rc<RefCell<Next>>, which: Which) -> Option<Wait> {
        let mut now = next.borrow_mut();
        if !now.asked.is_empty() {
            return None;
        }
        let now = &mut *now;
        now.asked.extend(now.listed.by_ref().take(Self::AT_ONCE));
        now.answers.clear();
        let carried: Vec<_> = now
            .asked
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|entry| !matches!(which, Which::One(id) if id != entry.id()))
            .flat_map(|entry| [entry.client.load(), entry.server.load()])
            .filter(|&(connection, _)| connection != 0)
            .collect();
        if carried.is_empty() {
            return None;
        }
        let answered = muxes::ask(&Question::Streams(carried))?;
        let next = next.clone();
        Some(Box::pin(async move {
            let answers = answered.await;
            next.borrow_mut().answers = answers;
        }))
    }
}

/// `enum http_meth_t`
const METHODS: [&str; 8] = [
    "OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "CONNECT",
];

/// What a dump of a thread says of the stream it is at, each line but the
/// first behind `prefix`: nothing if it cannot be asked without a wait.
/// C: ha_task_dump, strm_dump_to_buffer
pub(crate) fn of_thread(shared: &Shared, stream: usize, prefix: &str) -> Option<(u32, String)> {
    let entry = shared.streams.try_find(stream)?;
    let doing = entry.doing.try_lock()?;
    let request = Request::default();
    let mut text = Vec::new();
    let mut described = Described::new(shared, &entry, &doing, &request);
    // As C's signal handler writes it: no local time, no address which has
    // not been asked for, and the lines of the buffers go elsewhere.
    described.handler = true;
    described.full(&mut text);
    drop(doing);
    let text = String::from_utf8_lossy(&text);
    let mut out = String::new();
    for (at, line) in text.split_inclusive('\n').enumerate() {
        out.push_str(prefix);
        if at == 0 {
            out.push_str("stream=");
        }
        out.push_str(line);
    }
    Some((entry.kill.calls(), out))
}

/// What `show fd` says of the HTTP/1 connection which `entry` holds on the client's or, `back`,
/// the server's side: the connection and its stream.
pub(crate) fn h1_of_stream(
    shared: &Shared,
    entry: &Arc<Entry>,
    back: bool,
) -> Option<(String, String)> {
    let doing = entry.doing.lock();
    let request = Request::default();
    let described = Described::new(shared, entry, &doing, &request);
    let view = described.view();
    let end = if back { &view.server } else { &view.client };
    (end.kind == Kind::Connection(Mux::H1)).then(|| {
        (
            described.h1c(&view, end, back),
            described.h1s(&view, end, back, " "),
        )
    })
}

/// What `show fd` says of a stream of HTTP/2 or FastCGI behind what the
/// connection says of it, for the stream of the proxy which `entry` is.
pub(crate) fn muxed_of_stream(shared: &Shared, entry: &Arc<Entry>, back: bool, mux: Mux) -> String {
    let doing = entry.doing.lock();
    let request = Request::default();
    let described = Described::new(shared, entry, &doing, &request);
    let view = described.view();
    let end = if back { &view.server } else { &view.client };
    let subs = described.subscribed(end, back);
    match mux {
        Mux::Fcgi => format!(" {} {subs}", described.plain_endpoints(end, back)),
        _ => format!(" {} {subs}", described.endpoints(end, back)),
    }
}

/// Appends a stream which is still there and asked for.
fn dump(
    shared: &Shared,
    request: &Request,
    listed: &Weak<Entry>,
    answers: &Answers,
    out: &mut Vec<u8>,
    written: u64,
) -> bool {
    let Some(entry) = listed.upgrade() else {
        return false;
    };
    let doing = entry.doing.lock();
    if !request.wants(shared, &entry, &doing) {
        return false;
    }
    let mut described = Described::new(shared, &entry, &doing, request);
    described.written = written;
    described.carried =
        [entry.client.load(), entry.server.load()].map(|carried| answers.get(&carried));
    // One which the request has left behind, as after a retry over HTTP/1.
    let multiplexed = matches!(doing.server_mux, Mux::H2 | Mux::Quic | Mux::Fcgi);
    described.carried[1] =
        described.carried[1].filter(|shown| shown.stream.is_some() || multiplexed);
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
    anon_key: u32,
    /// The stream is described by a dump of its thread.
    handler: bool,
    /// The bytes of the dump which have left.
    written: u64,
    /// What the multiplexed connections say, of the client's side and of the
    /// server's.
    carried: [Option<&'a Shown>; 2],
}

impl<'a> Described<'a> {
    fn new(shared: &'a Shared, entry: &'a Arc<Entry>, doing: &'a Doing, request: &Request) -> Self {
        Described {
            shared,
            entry,
            doing,
            uri: request.uri,
            anon_key: request.anon_key,
            handler: false,
            written: 0,
            carried: [None; 2],
        }
    }

    /// The socket of the connection to the server: that of a multiplexed one
    /// is not the stream's to know.
    fn server_fd(&self) -> Option<std::os::fd::RawFd> {
        let known = self.doing.server_fd;
        let carried = self.carried[1].map(|shown| shown.fd).filter(|&fd| fd >= 0);
        match known {
            Some(fd) if fd > 0 => known,
            _ => carried.or(known),
        }
    }

    /// Appends a name or an address as `set anon` shows it.
    fn hidden(&self, out: &mut Vec<u8>, text: &[u8]) {
        out.extend(hash_word(self.anon_key, text, "", ""));
    }

    fn proto(&self) -> &'static str {
        let listener = self.shared.listeners.get(self.entry.identity.socket);
        listener.map_or("?", |l| l.protocol())
    }

    /// The address of one end of the client's connection.
    fn address(&self, address: Option<SocketAddr>) -> Option<String> {
        let listener = self.listener();
        match address {
            Some(address) => {
                let ip = address.ip().to_string();
                let ip = hash_word(self.anon_key, ip.as_bytes(), "", "");
                Some(format!(
                    "{}:{}",
                    String::from_utf8_lossy(&ip),
                    address.port()
                ))
            }
            None => self
                .proto()
                .ends_with("stream")
                .then(|| format!("unix:{listener}")),
        }
    }

    /// What `name` on the `bind` line calls it.
    fn listener_name(&self) -> Option<&'a [u8]> {
        let listener = self.shared.listeners.get(self.entry.identity.socket)?;
        let name = match listener.owner {
            Owner::Frontend { proxy, bind } => &self.shared.proxies[proxy].binds[bind].name,
            Owner::Cli { bind } => &self.shared.global.stats.sockets[bind].name,
            _ => return None,
        };
        name.as_deref()
    }

    /// ` addr=` of one end of a connection to a server.
    fn end(&self, out: &mut Vec<u8>, at: Option<&(Address, u16)>) {
        let (ip, port) = match at {
            Some((Address::V4(ip), port)) => (ip.to_string(), port),
            Some((Address::V6(ip), port)) => (ip.to_string(), port),
            Some((Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_), _)) => {
                return out.extend_from_slice(b" addr=unix");
            }
            _ => return,
        };
        out.extend_from_slice(b" addr=");
        self.hidden(out, ip.as_bytes());
        let _ = write_to(out, format_args!(":{port}"));
    }

    /// The number of the listener, 0 for none.
    fn listener(&self) -> u32 {
        let listener = self.shared.listeners.get(self.entry.identity.socket);
        listener.map_or(0, |l| l.number)
    }

    /// The task's nice value: what `set-nice` set, else the `nice` of the
    /// `bind` line, which is always -64 for a `stats socket`.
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
            // C: -64 is set behind the keywords, so a `nice` of the line is
            // lost.
            Some(Owner::Cli { .. }) => -64,
            _ => 0,
        }
    }

    /// A connection of a script's socket, whose proxy is not one of the configuration's.
    fn of_script(&self) -> bool {
        self.entry.identity.frontend == STREAM_FRONTEND
    }

    fn internal(&self) -> Option<&'a Internal> {
        self.entry.identity.internal.as_deref()
    }

    fn frontend(&self) -> &'a [u8] {
        if let Some(internal) = self.internal() {
            return &internal.frontend;
        }
        match self.entry.identity.cli {
            true => b"GLOBAL",
            false if self.of_script() => b"LUA-SOCKET",
            false => &self.shared.proxies[self.entry.identity.frontend].name,
        }
    }

    /// The backend, if the proxy it uses can be one.
    fn backend(&self) -> Option<usize> {
        let identity = &self.entry.identity;
        if let Some(internal) = self.internal() {
            return internal.proxy;
        }
        let at = self.doing.backend.unwrap_or(identity.frontend);
        (!identity.cli && !self.of_script() && self.shared.proxies[at].caps.contains(Caps::BE))
            .then_some(at)
    }

    fn server(&self) -> Option<(&'a [u8], u32)> {
        let server = &self.shared.proxies[self.backend()?].servers[self.doing.server?];
        Some((&server.name, server.id))
    }

    fn age(&self) -> String {
        let seconds = seconds_since(self.entry.identity.begun);
        human_time(i32::try_from(seconds).unwrap_or(i32::MAX), 1)
    }

    /// The descriptors of the two connections.
    fn descriptors(&self) -> (i32, i32) {
        let client = self.entry.identity.client_fd.unwrap_or(-1);
        (client, self.server_fd().unwrap_or(-1))
    }

    fn view(&self) -> View {
        let identity = &self.entry.identity;
        let proxy = match identity.cli || self.of_script() || identity.internal.is_some() {
            true => 0,
            false => identity.frontend,
        };
        let frontend = &self.shared.proxies[proxy];
        let backend = self
            .doing
            .backend
            .map_or(frontend, |at| &self.shared.proxies[at]);
        let mut view = Source {
            identity,
            doing: self.doing,
            frontend,
            backend,
            cli_timeout: self.shared.global.stats.client_timeout_ms,
            now: Instant::now(),
            server_h2: self.carried[1].is_some_and(|shown| shown.mux == Mux::H2),
        }
        .view();
        self.ask_sockets(&mut view);
        view
    }

    /// The bytes which wait in a channel, as `ci_data()` counts them: all of
    /// the buffer but what is to be sent, of an HTX one.
    fn input(&self, view: &View, channel: &Channel) -> u64 {
        match channel.held {
            0 => 0,
            held if view.stage == Stage::Inspect => held,
            // Nothing of it has been given to the server's side yet.
            _ if view.stage == Stage::Body => u64::from(self.shared.global.tune.bufsize),
            held => u64::from(self.shared.global.tune.bufsize).saturating_sub(held),
        }
    }

    fn line(&self, out: &mut Vec<u8>) {
        let identity = &self.entry.identity;
        let view = self.view();
        let _ = write_to(
            out,
            format_args!("{:#x}: proto={}", self.entry.id(), self.proto()),
        );
        if let Some(source) = self.address(identity.source) {
            let _ = write_to(out, format_args!(" src={source} fe="));
            self.hidden(out, self.frontend());
            out.extend_from_slice(b" be=");
            match self.backend() {
                Some(at) => self.hidden(out, &self.shared.proxies[at].name),
                None if self.internal().is_some_and(|i| i.role == Role::PeerIn) => {
                    self.hidden(out, self.frontend());
                }
                None => out.extend_from_slice(b"<NONE>"),
            }
            out.extend_from_slice(b" srv=");
            match self.server() {
                Some((name, _)) => self.hidden(out, name),
                None => out.extend_from_slice(b"<none>"),
            }
        }
        let epoch = match self.entry.epoch() {
            0 => "0".to_owned(),
            epoch => format!("{epoch:#x}"),
        };
        let _ = write_to(
            out,
            format_args!(
                " ts=00 epoch={epoch} age={} calls={} rate=0 cpu=0 lat=0",
                self.age(),
                self.entry.kill.calls(),
            ),
        );
        let left = |at: Option<i64>| at.map_or_else(String::new, time);
        for (name, channel) in [("rq", &view.request), ("rp", &view.response)] {
            let _ = write_to(
                out,
                format_args!(
                    " {name}[f={:06x}h,i={},an={:02x}h,ax={}]",
                    channel.flags,
                    self.input(&view, channel),
                    channel.analysers,
                    left(channel.expiry),
                ),
            );
        }
        let (client, server) = self.descriptors();
        for (name, end, fd) in [("scf", &view.client, client), ("scb", &view.server, server)] {
            let _ = write_to(
                out,
                format_args!(
                    " {name}=[{},{:1x}h,fd=1/{fd},rex={},wex={}]",
                    end.state,
                    end.flags,
                    left(end.rex),
                    left(end.wex),
                ),
            );
        }
        let _ = write_to(
            out,
            format_args!(
                " exp={} rc={} c_exp={}",
                left(view.task_expiry),
                self.doing.retries,
                left(view.connect_expiry),
            ),
        );
        if self.uri && self.doing.http {
            self.quoted_uri(out);
        }
        out.push(b'\n');
    }
}

/// C takes whole seconds of its clock off whole seconds.
fn seconds_since(begun: Instant) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.unwrap_or_default();
    let then = now.saturating_sub(begun.elapsed());
    now.as_secs().saturating_sub(then.as_secs())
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
