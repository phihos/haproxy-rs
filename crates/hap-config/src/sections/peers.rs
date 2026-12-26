//! `peers` sections: the peers that share stick tables, the listener of the
//! local one and the tables declared in the section.
//! C: cfgparse-peers.c: cfg_parse_peers(), and what cfgparse.c:
//! check_config_validity() does with the sections.

use hap_core::addr::ParsedAddr;
use hap_core::msg;

use crate::bind::{self, BindLine, BindShards, Listen, add_listeners};
use crate::certificates::Certificates;
use crate::diag::{Diagnostics, ErrorCode};
use crate::global::{Global, System};
use crate::parse::{Context, Section, Statement};
use crate::proxy::bind::{apply_options, indented};
use crate::proxy::logging::parse_logger;
use crate::proxy::stick::{StickTable, parse_peers_table};
use crate::proxy::{
    Caps, Mode, PeerServer, Proxy, ServerSettings, peers_default_server, peers_server,
    prepare_peer_tls,
};

const TRASH_SIZE: usize = 16384;

pub const SECTION: Section = Section {
    name: "peers",
    parse,
    post: None,
};

/// One `peer` or `server` line, or the local peer a `bind` line made.
#[derive(Debug)]
pub struct Peer {
    /// Not yet named if only a `bind` line has spoken of it.
    pub name: Vec<u8>,
    pub local: bool,
    pub file: Vec<u8>,
    pub line: u32,
    /// `None` for the local peer of a `bind` line without a `server` line.
    pub address: Option<ParsedAddr>,
    /// What the line configured.
    pub server: Option<Box<ServerSettings>>,
}

/// One `peers` section.
#[derive(Debug)]
pub struct PeersSection {
    pub name: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
    pub disabled: bool,
    /// The frontend, made by the first line that needs it. It is named after
    /// the local peer, `(null)` until a line gives the name.
    pub frontend: Option<Box<Proxy>>,
    /// The local peer has given the frontend its name.
    pub named: bool,
    /// In order of declaration.
    pub peers: Vec<Peer>,
    /// The index of the local peer in `peers`.
    pub local: Option<usize>,
    pub shards: i32,
    /// The one listening line, which `default-bind` shares.
    pub bind: Option<BindLine>,
    bind_seen: bool,
    peer_seen: bool,
    bind_address: Option<ParsedAddr>,
}

/// The `peers` sections.
#[derive(Debug, Default)]
pub struct PeersSections {
    /// In order of declaration. After the checks, those that are kept.
    pub list: Vec<PeersSection>,
    /// The `table` lines of all of them, named `<section>/<table>`.
    pub tables: Vec<StickTable>,
    /// For each of `tables`, where the last proxy declared before it began, by
    /// file and line: `show table` lists them all in the reverse order of
    /// declaration.
    pub table_places: Vec<Option<(Vec<u8>, u32)>>,
    /// The last good `shards` line of any section.
    shards: i32,
}

impl PeersSections {
    /// The last declared of the name, as C searches.
    pub fn find(&self, name: &[u8]) -> Option<&PeersSection> {
        self.list.iter().rfind(|p| p.name == name)
    }
}

impl PeersSection {
    fn new(name: &[u8], file: &[u8], line: u32) -> PeersSection {
        PeersSection {
            name: name.to_vec(),
            file: file.to_vec(),
            line,
            disabled: false,
            frontend: None,
            named: false,
            peers: Vec::new(),
            local: None,
            shards: 0,
            bind: None,
            bind_seen: false,
            peer_seen: false,
            bind_address: None,
        }
    }

    /// `init_peers_frontend()`; `line` is `None` where C passes -1.
    fn frontend(&mut self, file: &[u8], line: Option<u32>, name: Option<&[u8]>) -> &mut Proxy {
        let frontend = self.frontend.get_or_insert_with(|| {
            let mut proxy = Proxy::internal(b"(null)", Caps::LISTEN, 0);
            proxy.mode = Mode::Peers;
            proxy.timeouts.client = 5000;
            proxy.timeouts.server = 5000;
            proxy.timeouts.connect = 1000;
            Box::new(proxy)
        });
        if let Some(name) = name
            && !self.named
        {
            self.named = true;
            frontend.name = name.to_vec();
        }
        frontend.file = file.to_vec();
        if let Some(line) = line {
            frontend.line = line;
        }
        frontend
    }

    /// The shared listening line, which keeps the place of the first line and
    /// shows the address of the last.
    fn bind_line(&mut self, context: &Context, argument: &[u8]) -> BindLine {
        let mut bind = self.bind.take().unwrap_or_else(|| {
            let unix = &context.global.unix_bind;
            BindLine {
                file: context.file.to_vec(),
                line: context.line,
                mode: unix.mode,
                uid: unix.uid,
                gid: unix.gid,
                shards: BindShards::from(context.global.tune.default_shards),
                ..BindLine::default()
            }
        });
        bind.argument = argument.to_vec();
        bind
    }
}

fn fail(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT_FATAL
}

fn abort(context: &mut Context, message: &[&[u8]]) -> ErrorCode {
    context.alert(&[b" : ", &message.concat()]);
    ErrorCode::ALERT | ErrorCode::ABORT
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let keyword = statement.arg(0);
    if keyword == b"peers" {
        return header(context, statement);
    }
    // A header that was refused ends the reading.
    let Some(mut section) = context.sections.peers.list.pop() else {
        return ErrorCode::empty();
    };
    let status = match keyword {
        b"bind" | b"default-bind" => bind(context, &mut section, statement),
        b"default-server" => {
            let proxy = section.frontend(context.file, None, None);
            peers_default_server(context, proxy, statement)
        }
        b"log" => log(context, &mut section, statement),
        b"peer" | b"server" => peer(context, &mut section, statement),
        b"shards" => shards(context, &mut section, statement),
        b"table" => table(context, &mut section, statement),
        b"disabled" => {
            section.disabled = true;
            ErrorCode::empty()
        }
        b"enabled" => {
            section.disabled = false;
            ErrorCode::empty()
        }
        _ => fail(
            context,
            &[b"unknown keyword '", keyword, b"' in 'peers' section"],
        ),
    };
    context.sections.peers.list.push(section);
    status
}

fn header(context: &mut Context, statement: &Statement) -> ErrorCode {
    let name = statement.arg(1);
    if name.is_empty() {
        return abort(context, &[b"missing name for peers section."]);
    }
    if let Some(status) = super::too_many_args(context, statement, 1, 0) {
        return status | ErrorCode::ABORT;
    }
    if let Some(bad) = hap_core::text::invalid_name_char(name) {
        return abort(
            context,
            &[
                b"character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in 'peers' name '",
                name,
                b"'.",
            ],
        );
    }
    let mut status = ErrorCode::empty();
    // Each section of the name, the last declared first.
    let others = context.sections.peers.list.iter().rev();
    let others: Vec<(Vec<u8>, u32)> = others
        .filter(|p| p.name == name)
        .map(|p| (p.file.clone(), p.line))
        .collect();
    for (file, line) in others {
        let at = msg!("Parsing [{}", "");
        let here = msg!(":{}]: peers section '", context.line);
        let there = msg!(":{}.", line);
        let message = [
            at.as_slice(),
            context.file,
            here.as_slice(),
            name,
            b"' has the same name as another peers section declared at ",
            &file,
            there.as_slice(),
        ]
        .concat();
        context.diag.alert(message);
        status = ErrorCode::ALERT_FATAL;
    }
    let section = PeersSection::new(name, context.file, context.line);
    context.sections.peers.list.push(section);
    status
}

/// `bind <address> [options]` and `default-bind [options]`
fn bind(context: &mut Context, section: &mut PeersSection, statement: &Statement) -> ErrorCode {
    let (keyword, argument) = (statement.arg(0), statement.arg(1));
    let listens = keyword == b"bind";
    let line = context.line;
    section.frontend(context.file, Some(line), None);
    let mut bind = section.bind_line(context, argument);
    let status = bind_options(context, section, statement, &mut bind, listens);
    section.bind = Some(bind);
    status
}

fn bind_options(
    context: &mut Context,
    section: &mut PeersSection,
    statement: &Statement,
    bind: &mut BindLine,
    listens: bool,
) -> ErrorCode {
    let (keyword, argument) = (statement.arg(0), statement.arg(1));
    let mut status = ErrorCode::empty();
    let mut first = 1;
    if listens {
        if section.peer_seen {
            return fail(
                context,
                &[b"mixing \"peer\" and \"bind\" line is forbidden"],
            );
        }
        let (listened, read) = listen(context, bind, keyword, argument, argument);
        status |= listened;
        if !read {
            return status;
        }
        if count(&bind.listen) > 1 {
            context.alert(&[b" : ", ONLY_ONE]);
            return status | ErrorCode::ALERT_FATAL;
        }
        section.bind_address = bind.listen.last().map(|l| l.address.clone());
        section.bind_seen = true;
        let address = section.bind_address.clone();
        match section.local.and_then(|at| section.peers.get_mut(at)) {
            // Its `server` line has named no address.
            Some(local) => local.address = address,
            None => {
                section.local = Some(section.peers.len());
                section.peers.push(Peer {
                    name: Vec::new(),
                    local: true,
                    file: context.file.to_vec(),
                    line: context.line,
                    address: None,
                    server: None,
                });
            }
        }
        first = 2;
    }
    let about = [
        b"'",
        keyword,
        b" ",
        argument,
        b"' in section 'peers'".as_slice(),
    ]
    .concat();
    if apply_options(context, statement, first, &about, bind, &[])
        || !bind::finish_line(bind, context, &about)
    {
        status |= ErrorCode::ALERT_FATAL;
    }
    status
}

const ONLY_ONE: &[u8] = b"Only one listener per \"peers\" section is authorized. Multiple \
    listening addresses or port range are not supported.";

fn count(listen: &[Listen]) -> u64 {
    listen.iter().map(|l| u64::from(l.count())).sum()
}

/// Adds the addresses of `argument` to the shared line, as `str2listener()`
/// does; messages call the line `'<keyword> <subject>'`. False if they could
/// not be read.
fn listen(
    context: &mut Context,
    bind: &mut BindLine,
    keyword: &[u8],
    subject: &[u8],
    argument: &[u8],
) -> (ErrorCode, bool) {
    let mut status = ErrorCode::empty();
    if !bind.listen.is_empty() {
        let place = msg!(":{}].", bind.line);
        context.alert(&[
            b" : One listener per \"peers\" section is authorized but another is already \
              configured at [",
            &bind.file,
            place.as_slice(),
        ]);
        status = ErrorCode::ALERT_FATAL;
    }
    // `str2listener()` of an empty string adds nothing.
    if argument.is_empty() {
        return (status, true);
    }
    let prefix = context.global.unix_bind.prefix.clone();
    if let Err(why) = add_listeners(context, argument, prefix.as_deref(), &mut bind.listen) {
        let why = why.strip_suffix(b"\n").unwrap_or(&why);
        let why = indented(why);
        context.alert(&[b" : '", keyword, b" ", subject, b"' : ", &why]);
        return (ErrorCode::ALERT_FATAL, false);
    }
    (status, true)
}

fn log(context: &mut Context, section: &mut PeersSection, statement: &Statement) -> ErrorCode {
    let words: Vec<&[u8]> = statement.args_from(0).collect();
    let delete = statement.modifier == crate::parse::Modifier::No;
    let global = context.global.loggers.clone();
    let line = context.line;
    let proxy = section.frontend(context.file, Some(line), None);
    let loggers = &mut proxy.logging.loggers;
    match parse_logger(context, &words, loggers, delete, Some(&global)) {
        Ok(()) => ErrorCode::empty(),
        Err(why) => fail(context, &[statement.arg(0), b" : ", &why]),
    }
}

/// `peer <name> <address>[:<port>] [options]` and the same with `server`,
/// whose local one may leave the address to the `bind` line.
fn peer(context: &mut Context, section: &mut PeersSection, statement: &Statement) -> ErrorCode {
    let (keyword, name) = (statement.arg(0), statement.arg(1));
    let is_peer = keyword == b"peer";
    let local = name == context.global.local_peer;
    if is_peer {
        if section.bind_seen {
            return fail(
                context,
                &[b"mixing \"peer\" and \"bind\" line is forbidden"],
            );
        }
        section.peer_seen = true;
    }
    // The local peer a `bind` line made still waits for its name.
    let unnamed = section
        .local
        .filter(|&at| section.peers.get(at).is_some_and(|p| p.name.is_empty()));
    let at = match unnamed.filter(|_| local) {
        Some(at) => {
            if let Some(peer) = section.peers.get_mut(at) {
                peer.name = name.to_vec();
            }
            at
        }
        None => {
            if let Some(other) = section.local.filter(|_| local) {
                let frontend = section.frontend.as_deref();
                let file = frontend.map_or(&[][..], |f| &f.file);
                let place = msg!(":{}. ", frontend.map_or(0, |f| f.line));
                let other = section.peers.get(other).map_or(&[][..], |p| &p.name);
                return fail(
                    context,
                    &[
                        b"'",
                        keyword,
                        b" ",
                        name,
                        b"' : local peer name already referenced at ",
                        file,
                        place.as_slice(),
                        other,
                    ],
                );
            }
            let at = section.peers.len();
            if local {
                section.local = Some(at);
            }
            section.peers.push(Peer {
                name: name.to_vec(),
                local,
                file: context.file.to_vec(),
                line: context.line,
                address: None,
                server: None,
            });
            at
        }
    };
    let is_local = section.peers.get(at).is_some_and(|p| p.local);
    let line = is_local.then_some(context.line);
    let proxy = section.frontend(context.file, line, is_local.then_some(name));
    let parse_address = is_peer || !local;
    let before = proxy.servers.len();
    // A line which should have an address and has none is not looked at.
    let (mut status, made) = if parse_address && statement.arg(2).is_empty() {
        let made = PeerServer {
            added: false,
            settings: None,
        };
        (ErrorCode::empty(), made)
    } else {
        peers_server(context, proxy, statement, parse_address)
    };
    let address = proxy.servers.get(before).map(|s| s.address.clone());
    if !made.added {
        if is_peer {
            context.warning(&[
                b" : '",
                keyword,
                b" ",
                name,
                b"' : ignoring invalid peer definition (missing address:port)",
            ]);
            status |= ErrorCode::WARN;
        } else {
            let message = context.located(&[
                b" : '",
                keyword,
                b" ",
                name,
                b"' : ignoring server (not a local peer, valid address:port is expected)",
            ]);
            context.diag.diag_warning(message);
        }
        // C removes the newest peer, which is not this one if the line
        // named the peer a `bind` line had made.
        section.peers.pop();
        if section.local == Some(section.peers.len()) {
            section.local = None;
        }
        if local {
            section.local = None;
            section.named = false;
            if let Some(frontend) = &mut section.frontend {
                frontend.name = b"(null)".to_vec();
            }
        }
        return status;
    }

    let mut settings = made.settings.unwrap_or_default();
    let address = if parse_address {
        address
    } else {
        section.bind_address.clone().or(address)
    };
    let shards = context.sections.peers.shards;
    if shards != 0 && settings.shard > shards {
        let tail = msg!(
            "' : {} peer shard greater value than {} shards value is ignored.",
            settings.shard,
            shards
        );
        context.warning(&[b" : '", keyword, b" ", name, tail.as_slice()]);
        settings.shard = 0;
        status |= ErrorCode::WARN;
    }
    if !settings.init_addr.is_empty()
        || settings.resolvers.is_some()
        || settings.check.enabled
        || settings.agent.enabled
    {
        context.warning(&[
            b" : '",
            keyword,
            b" ",
            name,
            b"' : init_addr, resolvers, check and agent are ignored for peers.",
        ]);
        status |= ErrorCode::WARN;
    }
    if let Some(peer) = section.peers.get_mut(at) {
        peer.address = address;
        peer.server = Some(settings);
    }
    if !is_local || !is_peer {
        return status;
    }

    // The local peer's `peer` line says where to listen.
    let argument = statement.arg(2);
    let mut bind = section.bind_line(context, argument);
    status |= listen(context, &mut bind, keyword, name, argument).0;
    section.bind = Some(bind);
    status
}

/// `shards <number>`
fn shards(context: &mut Context, section: &mut PeersSection, statement: &Statement) -> ErrorCode {
    let (keyword, value) = (statement.arg(0), statement.arg(1));
    if value.is_empty() {
        return fail(context, &[b"'", keyword, b"' : missing value"]);
    }
    let (number, read) = hap_core::number::strtol(value, 10);
    section.shards = number as i32;
    if read < value.len() {
        return fail(
            context,
            &[
                b"'",
                keyword,
                b"' : expects an integer argument, found '",
                value,
                b"'",
            ],
        );
    }
    if section.shards == 0 {
        return fail(
            context,
            &[
                b"'",
                keyword,
                b"' : expects a strictly positive integer argument",
            ],
        );
    }
    context.sections.peers.shards = section.shards;
    ErrorCode::empty()
}

/// `table <name> type ...`
fn table(context: &mut Context, section: &mut PeersSection, statement: &Statement) -> ErrorCode {
    section.frontend(context.file, None, None);
    let name = [&section.name[..], b"/", statement.arg(1)].concat();
    // C: the name is put together in a trash buffer, which still has its
    // default size while the configuration is read, whatever `tune.bufsize` says.
    if name.len() >= TRASH_SIZE {
        context.alert(&[
            b": '",
            statement.arg(0),
            b" ",
            statement.arg(1),
            b"' : stick-table name too long.",
        ]);
        return ErrorCode::ALERT_FATAL;
    }
    let tables = &context.sections.peers.tables;
    if let Some(other) = tables.iter().find(|t| t.name == name) {
        let holder = other.name.split(|&c| c == b'/').next().unwrap_or_default();
        let place = msg!(":{}.", other.line);
        let message = [
            b"stick-table name '",
            statement.arg(1),
            b"' conflicts with table declared in peers '",
            holder,
            b"' at ",
            &other.file,
            place.as_slice(),
        ]
        .concat();
        return fail(context, &[&message]);
    }
    match parse_peers_table(context, statement, &name) {
        Ok(table) => {
            let before = context.proxies.list.last();
            let place = before.map(|p| (p.file.clone(), p.line));
            context.sections.peers.table_places.push(place);
            context.sections.peers.tables.push(table);
            ErrorCode::empty()
        }
        Err(()) => ErrorCode::ALERT_FATAL,
    }
}

/// What the checks of the sections need.
pub(crate) struct Surroundings<'a> {
    pub global: &'a Global,
    pub system: &'a dyn System,
    pub certificates: &'a mut Certificates,
    pub diag: &'a mut Diagnostics,
}

/// What C does with the listening line: the threads are those of a proxy's
/// line, and the certificates are loaded.
fn check_bind(
    frontend: &Proxy,
    line: &BindLine,
    global: &Global,
    system: &dyn System,
    certificates: &mut Certificates,
    diag: &mut Diagnostics,
) -> ErrorCode {
    let front = bind::Frontend {
        kind: frontend.type_name(),
        name: &frontend.name,
        mode: Mode::Peers,
        cli: false,
    };
    // The multiplexer and the GUIDs are looked at for proxies only.
    let line = BindLine {
        mux: None,
        guid_prefix: None,
        ..line.clone()
    };
    let found = bind::finalize(front, &line, global, &mut Vec::new(), false, diag);
    let mut status = ErrorCode::empty();
    let mut versions = Default::default();
    if found.errors > 0
        || bind::prepare(
            front,
            &line,
            system,
            certificates,
            &mut versions,
            global.ssl.mode_async,
            diag,
        )
    {
        status |= ErrorCode::ALERT_FATAL;
    }
    status
}

impl PeersSections {
    /// Removes the sections of no use and checks those kept, the last
    /// declared first.
    pub(crate) fn check(&mut self, around: Surroundings) -> ErrorCode {
        let local_name = around.global.local_peer.clone();
        let mut status = ErrorCode::empty();
        let mut kept = Vec::new();
        let Surroundings {
            global,
            system,
            certificates,
            diag,
        } = around;
        for mut section in std::mem::take(&mut self.list).into_iter().rev() {
            if section.disabled {
                continue;
            }
            let Some(frontend) = section.frontend.take().filter(|_| section.named) else {
                diag.warning(
                    [
                        b"Removing incomplete section 'peers ",
                        &section.name[..],
                        b"' (no peer named '",
                        &local_name,
                        b"').",
                    ]
                    .concat(),
                );
                status |= ErrorCode::WARN;
                continue;
            };
            if section.bind.as_ref().is_none_or(|b| b.listen.is_empty()) {
                diag.alert(
                    [
                        b"Incomplete section 'peers ",
                        &section.name[..],
                        b"' (missing listen/bind information for local peer named '",
                        &local_name,
                        b"').",
                    ]
                    .concat(),
                );
                status |= ErrorCode::ALERT_FATAL;
                continue;
            }
            status |= section.check_peers(&frontend, global, system, certificates, diag);
            section.check_shards(diag);
            section.frontend = Some(frontend);
            kept.push(section);
        }
        kept.reverse();
        self.list = kept;
        status
    }
}

impl PeersSection {
    fn check_peers(
        &mut self,
        frontend: &Proxy,
        global: &Global,
        system: &dyn System,
        certificates: &mut Certificates,
        diag: &mut Diagnostics,
    ) -> ErrorCode {
        let mut status = ErrorCode::empty();
        for (at, peer) in self.peers.iter().enumerate().rev() {
            // The nearest of the newer lines of the same name.
            let other = self
                .peers
                .iter()
                .skip(at + 1)
                .rfind(|p| p.name == peer.name);
            if let Some(other) = other {
                let here = msg!(":{}]: another peer named '", peer.line);
                let there = msg!(":{}, please use distinct names.", other.line);
                diag.alert(
                    [
                        b"Peer section '",
                        &frontend.name[..],
                        b"' [",
                        &peer.file,
                        here.as_slice(),
                        &other.name,
                        b"' was already defined at line ",
                        &other.file,
                        there.as_slice(),
                    ]
                    .concat(),
                );
                status |= ErrorCode::ALERT_FATAL;
            }
            if let Some(server) = peer.server.as_ref().filter(|s| s.ssl.enabled == 1) {
                let errors = prepare_peer_tls(
                    frontend,
                    &peer.name,
                    server,
                    global,
                    system,
                    certificates,
                    diag,
                );
                if errors > 0 {
                    status |= ErrorCode::ALERT_FATAL;
                }
            }
        }
        let Some(bind) = &self.bind else {
            return status;
        };
        let local = self.local.and_then(|at| self.peers.get(at));
        if let Some((local, server)) = local.and_then(|l| Some((l, l.server.as_ref()?))) {
            let secured = server.ssl.enabled == 1;
            if secured != bind.tls.enabled {
                let what = if secured {
                    "local peer have a non-SSL listener and a SSL server"
                } else {
                    "local peer have a SSL listener and a non-SSL server"
                };
                let middle = msg!("': {} configured at line ", what);
                let place = msg!(":{}.", local.line);
                diag.warning(
                    [
                        b"Peers section '",
                        &frontend.name[..],
                        middle.as_slice(),
                        &local.file,
                        place.as_slice(),
                    ]
                    .concat(),
                );
                status |= ErrorCode::WARN;
            }
        }
        status | check_bind(frontend, bind, global, system, certificates, diag)
    }

    /// Shards that no peer may have.
    fn check_shards(&mut self, diag: &mut Diagnostics) {
        for (at, peer) in self.peers.iter_mut().enumerate().rev() {
            let Some(server) = &mut peer.server else {
                continue;
            };
            let why = if self.local == Some(at) {
                if server.shard == 0 {
                    continue;
                }
                Vec::new()
            } else {
                if server.shard <= self.shards {
                    continue;
                }
                msg!(
                    " because {} shard value is greater than the section number of shards ({})",
                    server.shard,
                    self.shards
                )
            };
            diag.warning(
                [
                    b"Peers section '",
                    &self.name[..],
                    b"': shard ignored for '",
                    &peer.name,
                    b"' local peer",
                    &why,
                ]
                .concat(),
            );
            server.shard = 0;
        }
    }
}
