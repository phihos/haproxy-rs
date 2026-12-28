//! `show sess` and `shutdown session`.
//! C: stream.c: cli_parse_show_sess, cli_io_handler_dump_sess,
//! strm_dump_to_buffer, cli_parse_shutdown_session
//!
//! What only C's engine has (the flags and analysers of the two channels, the
//! times of their reads and writes, the multiplexers' state) is derived from
//! what a stream has said it is doing: [`view`].

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use hap_config::bind::AccessLevel;
use hap_config::proxy::{Caps, Mode};
use hap_core::addr::Address;
use hap_core::anon::hash_word;
use hap_core::number::strtol;
use hap_core::time::{human_time, log_date_millis};
use hap_core::units::{TimeUnit, parse_time};
use tokio::time::Instant;

mod view;

use view::{
    Channel, End, Kind, Source, Stage, View, mode_word as word, mux_name, state_word, time,
};

use super::command::{Answer, Args, Client, Command, Dump, Reply, error};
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

/// Appends a stream which is still there and asked for.
fn dump(shared: &Shared, request: &Request, listed: &Weak<Entry>, out: &mut Vec<u8>) -> bool {
    let Some(entry) = listed.upgrade() else {
        return false;
    };
    let doing = entry.doing.lock();
    if !request.wants(shared, &entry, &doing) {
        return false;
    }
    let described = Described::new(shared, &entry, &doing, request);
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
        let seconds = self.entry.identity.begun.elapsed().as_secs();
        human_time(i32::try_from(seconds).unwrap_or(i32::MAX), 1)
    }

    /// The descriptors of the two connections.
    fn descriptors(&self) -> (i32, i32) {
        let client = self.entry.identity.client_fd.unwrap_or(-1);
        (client, self.doing.server_fd.unwrap_or(-1))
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
        Source {
            identity,
            doing: self.doing,
            frontend,
            backend,
            cli_timeout: self.shared.global.stats.client_timeout_ms,
            now: Instant::now(),
        }
        .view()
    }

    /// The bytes which wait in a channel, as `ci_data()` counts them: all of
    /// the buffer but what is to be sent, of an HTX one.
    fn input(&self, view: &View, channel: &Channel) -> u64 {
        match channel.held {
            0 => 0,
            held if view.stage == Stage::Inspect => held,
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

    /// Something of the stream which C shows the address of.
    fn pointer(&self, which: usize) -> String {
        format!("{:#x}", self.entry.id() + 0x40 * which)
    }

    /// One side of the stream, with its multiplexer and connection.
    fn side(&self, out: &mut Vec<u8>, view: &View, back: bool) {
        let end = if back { &view.server } else { &view.client };
        let name = if back { "scb" } else { "scf" };
        let at = if back { 5 } else { 1 };
        let (endpoint, pointer) = match end.kind {
            Kind::Nothing => ("NONE", "(nil)".to_owned()),
            Kind::Connection(_) => ("CONN", self.pointer(at + 1)),
            Kind::Applet => ("APPCTX", self.pointer(at + 1)),
        };
        let left = |at: Option<i64>| at.map_or_else(|| "<NEVER>".to_owned(), time);
        // An applet which has never read has no time for it to count from.
        let unread = matches!(
            (view.stage, back),
            (Stage::Internal(Role::Syslog | Role::PeerIn), true)
                | (Stage::Internal(Role::Sink), false)
                | (Stage::Service, true)
        ) || !back && self.frontend() == b"<HTTPCLIENT>";
        let read_by = match unread {
            true => "?".to_owned(),
            false => left(end.rto),
        };
        let _ = write_to(
            out,
            format_args!(
                "  {name}={} flags=0x{:08x} ioto={} state={} endp={endpoint},{pointer},0x{:08x} \
                 sub={} in={} out={} rex={} wex={} rto={} wto={}\n{}",
                self.pointer(at),
                end.flags,
                time(end.ioto.into()),
                state_word(end.state),
                end.endpoint,
                end.sub,
                end.input,
                end.output,
                left(end.rex),
                left(end.wex),
                read_by,
                left(end.wto),
                match self.handler {
                    true => "",
                    false => "    iobuf.flags=0x00000000 .pipe=0 .buf=0@(nil)+0/0\n",
                },
            ),
        );
        match end.kind {
            Kind::Nothing => {}
            Kind::Applet => self.applet(out, view),
            Kind::Connection(mux) => {
                if mux == Mux::H1 {
                    self.h1(out, view, end, back);
                }
                self.connection(out, view, mux, back);
            }
        }
    }

    /// C: h1_dump_h1s_info, h1_dump_h1c_info
    fn h1(&self, out: &mut Vec<u8>, view: &View, end: &End, back: bool) {
        let connecting = view.stage == Stage::Connecting;
        let unfinished = view.request_state == "MSG_DATA";
        let flags: u32 = match (back, view.stage) {
            (false, Stage::Answering) => 0x0011_4010,
            (false, _) if unfinished => 0x10,
            (false, _) => 0x0010_0010,
            (true, Stage::Connecting) => 0x0010_0010,
            (true, _) if unfinished => 0x14010,
            (true, _) => 0x14110,
        } | if !back && self.entry.identity.front.later {
            // H1S_F_NOT_FIRST
            0x80
        } else {
            0
        };
        // The mux has all of a request whose processing waits.
        let tarpit = view.stage == Stage::Tarpit;
        let (request, response) = match (back && connecting, tarpit) {
            (true, _) => ("MSG_RQBEFORE", "MSG_RPBEFORE"),
            (_, true) => ("MSG_DONE", "MSG_RPBEFORE"),
            _ => (view.request_state, view.response_state),
        };
        let method = match back && connecting {
            true => &"UNKNOWN",
            false => METHODS
                .get(usize::from(self.doing.method))
                .unwrap_or(&"UNKNOWN"),
        };
        let at = if back { 9 } else { 13 };
        let _ = write_to(
            out,
            format_args!(
                "      h1s={} h1s.flg=0x{flags:x} .req.state={request} .res.state={response}\n       \
                 .meth={method} status={} .sd.flg=0x{:08x} .sd.evts= .sd.kip=0 sd.kop=0 \
                 .sc.flg=0x{:08x} .sc.app={:#x} .sc.evts=\n",
                self.pointer(at),
                if tarpit { 0 } else { view.status.max(0) },
                end.endpoint,
                end.flags,
                self.entry.id(),
            ),
        );
        if end.sub != 0 {
            let _ = write_to(
                out,
                format_args!(
                    "       .subs={}(ev={} tl={} tl.calls=0 tl.ctx={} tl.fct=sc_conn_io_cb)\n",
                    self.pointer(at + 1),
                    end.sub,
                    self.pointer(at + 2),
                    self.pointer(if back { 5 } else { 1 }),
                ),
            );
        }
        let connection: u32 = match (back, view.stage) {
            (true, _) => 0x8000_0000,
            (false, Stage::Answering) => 0x20000,
            (false, _) => 0,
        };
        let _ = write_to(
            out,
            format_args!(
                "       h1c={} h1c.flg=0x{connection:x} .sub={} .ibuf=0@(nil)+0/0 \
                 .obuf=0@(nil)+0/0 .evts= .glitches=0 .task={} .exp=<NEVER>\n",
                self.pointer(at + 3),
                end.sub,
                self.pointer(at + 2),
            ),
        );
    }

    /// The `co0` and `co1` lines.
    fn connection(&self, out: &mut Vec<u8>, view: &View, mux: Mux, back: bool) {
        let (client, server) = self.descriptors();
        let fd = if back { server } else { client };
        let (control, secure, target) = match back {
            false => (self.proto(), self.entry.identity.front.tls, {
                let listener = self.shared.listeners.get(self.entry.identity.socket);
                let at = listener.map_or(0, |l| std::ptr::from_ref(l) as usize);
                format!("LISTENER:{at:#x}")
            }),
            true => {
                let ends = self.doing.server_fd.and_then(hap_net::socket_ends);
                let control = match ends.map(|ends| ends.local.0) {
                    Some(Address::V6(_)) => "tcpv6",
                    Some(Address::Unix(_) | Address::Abns(_) | Address::Abnsz(_)) => "unix_stream",
                    _ => "tcpv4",
                };
                if self.internal().is_some() {
                    (control, false, format!("SERVER:{}", self.pointer(22)))
                } else {
                    let target = self.backend().zip(self.doing.server);
                    let target = target.map_or(0, |(proxy, server)| {
                        std::ptr::from_ref(&self.shared.proxies[proxy].servers[server]) as usize
                    });
                    (
                        control,
                        self.doing.server_tls,
                        format!("SERVER:{target:#x}"),
                    )
                }
            }
        };
        let transport = match mux {
            Mux::Quic => "QUIC",
            _ if secure => "SSL",
            _ => "RAW",
        };
        let thread = self.entry.identity.thread;
        let flags = match view.stage {
            Stage::Internal(Role::Sink) => 0x1000_0300,
            _ => 0x300,
        };
        let _ = write_to(
            out,
            format_args!(
                "      co{}={} ctrl={control} xprt={transport} mux={} target={target}\n      \
                 flags=0x{flags:08x} fd=1/{fd} fd.state={} updt={} fd.tmask=0x{:x}\n",
                u8::from(back),
                self.pointer(if back { 8 } else { 4 }),
                mux_name(mux),
                if back { "10421" } else { "21" },
                u8::from(view.stage == Stage::Cli),
                1u64 << (thread % 64),
            ),
        );
    }

    /// The `app1` line.
    fn applet(&self, out: &mut Vec<u8>, view: &View) {
        let service = self.doing.service.as_deref();
        let service = service.map_or_else(Default::default, |name| String::from_utf8_lossy(name));
        let service = service.into_owned();
        let (name, state) = match view.stage {
            Stage::Cli => ("<CLI>", "st0=12 st1=4"),
            _ if self.frontend() == b"<HTTPCLIENT>" => ("<HTTPCLIENT>", "st0=2 st1=0"),
            _ if self.doing.service.is_some() => (service.as_str(), "st0=0 st1=0"),
            Stage::Internal(Role::Syslog) => ("<SYSLOG>", "st0=0 st1=0"),
            Stage::Internal(Role::PeerIn) => ("<PEER>", "st0=7 st1=0"),
            Stage::Internal(Role::PeerOut) => ("<PEER>", "st0=6 st1=0"),
            Stage::Internal(Role::Sink) => ("<SINKFWD>", "st0=0 st1=0"),
            _ => ("<SERVICE>", "st0=0 st1=0"),
        };
        // The applet is on the side which has no connection.
        let app = u8::from(
            !matches!(view.stage, Stage::Internal(Role::PeerOut | Role::Sink))
                && self.frontend() != b"<HTTPCLIENT>",
        );
        let _ = write_to(
            out,
            format_args!(
                "      app{app}={} {state} applet={name} tid={} nice={} calls=1 rate=0\n",
                self.pointer(6),
                self.entry.identity.thread,
                self.nice(),
            ),
        );
    }

    /// The `req` and `res` lines.
    fn channel(&self, out: &mut Vec<u8>, view: &View, response: bool) {
        let (name, channel) = match response {
            false => ("req", &view.request),
            true => ("res", &view.response),
        };
        let size = self.shared.global.tune.bufsize;
        let held = channel.held;
        let raw = view.stage == Stage::Inspect;
        let sent = if raw { 0 } else { held };
        // A buffer which holds nothing has been given back.
        let used = view.stage == Stage::Cli && !response || held != 0;
        let (data, size) = match used {
            true => (self.pointer(17), size),
            false => ("(nil)".to_owned(), 0),
        };
        let _ = write_to(
            out,
            format_args!(
                "  {name}={} (f=0x{:06x} an=0x{:x} tofwd={})\n      \
                 an_exp={} buf={} data={data} o={sent} p={sent} i={} size={size}\n",
                self.pointer(15),
                channel.flags,
                channel.analysers,
                channel.forward,
                channel.expiry.map_or_else(|| "<NEVER>".to_owned(), time),
                self.pointer(16),
                self.input(view, channel),
            ),
        );
        if self.doing.http && view.stage != Stage::Cli {
            let (size, blocks) = match held {
                0 => (0, 0),
                _ => (size.saturating_sub(40), 3),
            };
            let _ = write_to(
                out,
                format_args!(
                    "      htx={} flags=0x0 size={size} data={held} used={blocks} wrap=NO\n",
                    self.pointer(17),
                ),
            );
        }
    }

    fn quoted_uri(&self, out: &mut Vec<u8>) {
        if let Some(uri) = &self.doing.uri {
            out.extend_from_slice(b" uri=\"");
            self.hidden(out, uri);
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

    /// `frontend=`, `backend=` and `server=` of a stream of C's own.
    fn internal_ends(&self, out: &mut Vec<u8>, internal: &Internal) {
        let identity = &self.entry.identity;
        self.hidden(out, &internal.frontend);
        let _ = write_to(
            out,
            format_args!(
                " (id={} mode={}), listener=",
                internal.frontend_id, internal.mode
            ),
        );
        let listener = internal.listener.as_ref();
        out.extend_from_slice(listener.map_or(b"?", |(name, _)| name));
        let _ = write_to(out, format_args!(" (id={})", listener.map_or(0, |l| l.1)));
        if let Some(destination) = self.address(identity.destination) {
            let _ = write_to(out, format_args!(" addr={destination}"));
        }
        out.extend_from_slice(b"\n  backend=");
        if internal.role == Role::Syslog {
            out.extend_from_slice(b"<NONE> (id=-1 mode=-)\n  server=<NONE> (id=-1)\n");
            return;
        }
        self.hidden(out, &internal.frontend);
        let _ = write_to(
            out,
            format_args!(" (id={} mode={})", internal.frontend_id, internal.mode),
        );
        let ends = self.doing.server_fd.and_then(hap_net::socket_ends);
        self.end(out, ends.as_ref().map(|ends| &ends.local));
        out.extend_from_slice(b"\n  server=");
        match &internal.server {
            Some((name, id)) => {
                self.hidden(out, name);
                let _ = write_to(out, format_args!(" (id={id})"));
            }
            None => out.extend_from_slice(b"<none> (id=0)"),
        }
        self.end(out, ends.as_ref().and_then(|ends| ends.peer.as_ref()));
        out.push(b'\n');
    }

    fn full(&self, out: &mut Vec<u8>) {
        let identity = &self.entry.identity;
        let view = self.view();
        let id = self.entry.id();
        let (seconds, micros) = identity.accepted;
        let local = (self.shared.local_time)(seconds);
        let date = log_date_millis(&local.tm, 0).unwrap_or_default();
        let date = date.strip_suffix(".000").unwrap_or(&date);
        let date = match self.handler {
            true => format!("{seconds}"),
            false => date.to_owned(),
        };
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
        let queued = view.stage == Stage::Queued;
        let to_server = self.internal().is_some_and(|i| i.server.is_some());
        let assigned = to_server || self.doing.server.is_some() && !queued;
        let pointer = |shown, which| match shown {
            true => self.pointer(which),
            false => "(nil)".to_owned(),
        };
        let _ = write_to(
            out,
            format_args!(
                "\n  flags=0x{:x}, conn_retries={}, conn_exp={} conn_et=0x000 srv_conn={}, \
                 pend_pos={} waiting=0 epoch={}\n  p_con=2 p_stc=2 p_req=3 p_res=3 p_prp=3\n  \
                 frontend=",
                view.flags,
                self.doing.retries,
                view.connect_expiry
                    .map_or_else(|| "<NEVER>".to_owned(), time),
                pointer(assigned, 20),
                pointer(queued, 21),
                match epoch {
                    0 => "0".to_owned(),
                    epoch => format!("{epoch:#x}"),
                }
            ),
        );
        if let Some(internal) = self.internal() {
            self.internal_ends(out, internal);
            return self.rest(out, &view);
        }
        self.hidden(out, self.frontend());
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
            format_args!(" (id={uuid} mode={}), listener=", word(mode)),
        );
        out.extend_from_slice(self.listener_name().unwrap_or(b"?"));
        let _ = write_to(out, format_args!(" (id={listener})"));
        if let Some(destination) = self.address(identity.destination).filter(|_| !self.handler) {
            let _ = write_to(out, format_args!(" addr={destination}"));
        }
        match self.backend() {
            Some(at) => {
                let backend = &self.shared.proxies[at];
                out.extend_from_slice(b"\n  backend=");
                self.hidden(out, &backend.name);
                let mode = word(backend.mode);
                let _ = write_to(out, format_args!(" (id={} mode={mode})", backend.uuid));
                // The two ends of the connection to the server.
                let ends = self.doing.server_fd.and_then(hap_net::socket_ends);
                self.end(out, ends.as_ref().map(|ends| &ends.local));
                out.extend_from_slice(b"\n  server=");
                let id = match self.server() {
                    Some((name, id)) => {
                        self.hidden(out, name);
                        id
                    }
                    None => {
                        out.extend_from_slice(b"<none>");
                        0
                    }
                };
                let _ = write_to(out, format_args!(" (id={id})"));
                // Where it connects to is known before the socket is.
                let connecting = (self.doing.server_side == ServerSide::Connecting)
                    .then_some(self.doing.server)
                    .flatten()
                    .and_then(|server| self.shared.states[at].servers.get(server))
                    .map(|server| server.settings())
                    .map(|settings| (settings.address, settings.port));
                let peer = ends.as_ref().and_then(|ends| ends.peer.as_ref());
                self.end(out, peer.or(connecting.as_ref()));
                out.push(b'\n');
            }
            None if self.of_script() => self.script_ends(out),
            None => out
                .extend_from_slice(b"\n  backend=<NONE> (id=-1 mode=-)\n  server=<NONE> (id=-1)\n"),
        }
        self.rest(out, &view);
    }

    /// What follows the server.
    fn rest(&self, out: &mut Vec<u8>, view: &View) {
        let identity = &self.entry.identity;
        let thread = identity.thread;
        let _ = write_to(
            out,
            format_args!(
                "  task={} (state=0x00 nice={} calls={} rate=0 exp={} tid={thread}(1/{thread}) \
                 age={})\n",
                self.pointer(18),
                self.nice(),
                self.entry.kill.calls(),
                view.task_expiry.map_or_else(|| "<NEVER>".to_owned(), time),
                self.age(),
            ),
        );
        if self.doing.http && !identity.cli && identity.internal.is_none() {
            let _ = write_to(
                out,
                format_args!(
                    "  txn={} flags=0x{:x} meth={} status={} req.st={} rsp.st={} \
                     req.f=0x{:02x} rsp.f=0x{:02x}",
                    self.pointer(19),
                    view.transaction_flags,
                    self.doing.method,
                    view.status,
                    view.request_state,
                    view.response_state,
                    // HTTP_MSGF_XFER_LEN, which its own requests have.
                    u16::from(identity.front.flags)
                        | if view.stage == Stage::Service {
                            // HTTP_MSGF_SOFT_RW
                            0x100
                        } else {
                            0
                        }
                        | if self.frontend() == b"<HTTPCLIENT>" {
                            0x4
                        } else {
                            0
                        },
                    self.doing.response_flags,
                ),
            );
            if self.uri {
                self.quoted_uri(out);
            }
            out.push(b'\n');
        }
        self.side(out, view, false);
        self.side(out, view, true);
        self.channel(out, view, false);
        self.channel(out, view, true);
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
