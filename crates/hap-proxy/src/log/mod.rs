//! Logs: the `log` lines of a proxy, the syslog formats and when a stream is
//! logged. C: log.c
//!
//! [`Logs`] is the state the threads share, [`stream`] what a stream and a
//! session report, [`record::Record`] what a stream notes on its way,
//! [`backend`] the `mode log` backends and [`profile`] what a `log-profile`
//! changes of a line.

mod backend;
pub(crate) mod forward;
mod header;
mod needs;
mod profile;
pub(crate) mod receive;
mod record;
mod sink;
mod stream;
mod syslog;
mod target;
mod trash;
pub(crate) use target::set_send_buffer;

use hap_core::slots::Slots;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use hap_config::filters::FilterConfig;
use hap_config::global::Global;
use hap_config::proxy::Proxy;
use hap_config::proxy::logging::{LogTarget, Logger, WireFormat, copy_loggers};
use hap_config::sections::log_profile::LogProfile;
use hap_config::sections::loggers::LoggerSection;
use hap_sample::LocalTime;
use hap_sample::logformat::{listen, overwrite};
use parking_lot::{Mutex, RwLock};

pub(crate) use needs::Needs;
pub(crate) use record::{Counted, Record, payload};
pub(crate) use stream::{
    accepted, address, captures_headers, compiled, connect_step, connection_error, forward_line,
    handshake_error, keeps_request_line, mux_error, proxy_event, proxy_line, request_processed,
    request_read, response_read, rule_log, server_connected, session_error, session_rule_log,
    stream_ended, unique_id, unmade_stream,
};

use backend::{LogBackend, Read};
pub(crate) use header::{Clock, Metadata};
use profile::{Event, Outcome};
pub(crate) use sink::{Header, Sinks};
pub(crate) use stream::UNIQUE_ID_SIZE;
use target::Destination;
use trash::Received;

use crate::LogSections;
use crate::runtime::Shared;

/// The levels of syslog the proxy uses.
pub(crate) const EMERG: u8 = 0;
pub(crate) const ERR: u8 = 3;
pub(crate) const WARNING: u8 = 4;
pub(crate) const NOTICE: u8 = 5;
pub(crate) const INFO: u8 = 6;

/// `MAX_SYSLOG_LEN`
const DEFAULT_LENGTH: usize = 1024;

/// The id of the process, which the system is asked for once: C keeps `pid` in
/// a global. 0 until it is asked.
static PID: AtomicU32 = AtomicU32::new(0);

/// The process is a new one: a `fork()` has returned in the child.
pub fn forked() {
    PID.store(0, Ordering::Relaxed);
}

fn process_id() -> u32 {
    match PID.load(Ordering::Relaxed) {
        0 => {
            let pid = std::process::id();
            PID.store(pid, Ordering::Relaxed);
            pid
        }
        pid => pid,
    }
}

/// A buffer which one line after the other is built in on this thread, so
/// that a line allocates none.
pub(super) struct Scratch(Cell<Vec<u8>>);

impl Scratch {
    pub const fn new() -> Scratch {
        Scratch(Cell::new(Vec::new()))
    }

    /// The buffer, which is a new one while another has it.
    pub fn take(&self) -> Vec<u8> {
        self.0.take()
    }

    pub fn put(&self, buffer: Vec<u8>) {
        // Not the room of a line far longer than usual, and not nothing in
        // place of some.
        if (1..=16 * DEFAULT_LENGTH).contains(&buffer.capacity()) {
            self.0.set(buffer);
        }
    }
}

thread_local! {
    /// The line as it goes to a target.
    static EMITTED: Scratch = const { Scratch::new() };
}

/// `number` in decimal, in `room`.
fn decimal(mut number: u32, room: &mut [u8; 10]) -> &[u8] {
    let mut at = room.len();
    loop {
        at -= 1;
        room[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            return &room[at..];
        }
    }
}

/// Which of the lines that pass the level are sent (`sample`).
#[derive(Debug, Default)]
struct Turn {
    range: usize,
    index: u32,
}

/// Trailing spaces of the structured data are dropped.
fn trimmed_data(structured: &[u8]) -> &[u8] {
    let end = structured.iter().rposition(|&c| c != b' ');
    &structured[..end.map_or(0, |at| at + 1)]
}

/// What a line is before the `log` lines see it.
struct Line<'a> {
    level: u8,
    /// The proxy's `log-tag`.
    tag: Option<&'a [u8]>,
    message: &'a [u8],
    structured: &'a [u8],
}

/// What a line comes from besides its text.
enum Source<'a, 'b, 'c> {
    /// The process itself, with the stream or session it is about.
    Own(Option<&'a mut Event<'b>>),
    /// A message received in a buffer, from which its parts are read.
    Received(&'a mut Received<'c>),
}

/// One `log` line at work.
struct Target {
    logger: Logger,
    destination: Destination,
    profile: Option<Arc<LogProfile>>,
    turn: Mutex<Turn>,
}

/// What the `log` lines are resolved against.
#[derive(Clone, Copy)]
struct Named<'a> {
    sinks: &'a Sinks,
    backends: &'a [LogBackend],
    profiles: &'a [Arc<LogProfile>],
}

impl Named<'_> {
    fn profile(&self, name: &[u8]) -> Option<&Arc<LogProfile>> {
        self.profiles.iter().find(|p| p.name == name)
    }

    fn targets(&self, loggers: &[Logger]) -> Vec<Target> {
        loggers.iter().map(|l| Target::new(l, *self)).collect()
    }
}

impl Target {
    fn new(logger: &Logger, named: Named<'_>) -> Target {
        let profile = logger.profile.as_deref();
        Target {
            destination: Destination::new(logger, named.sinks, named.backends),
            profile: profile.and_then(|name| named.profile(name)).cloned(),
            logger: logger.clone(),
            turn: Mutex::default(),
        }
    }

    /// Whether the line at hand is one of those `sample` asks for.
    fn takes(&self) -> bool {
        let Some(sampling) = &self.logger.sampling else {
            return true;
        };
        let mut turn = self.turn.lock();
        let next = turn.index + 1;
        let (low, high) = sampling.ranges[turn.range];
        let taken = (low..=high).contains(&next);
        if taken && next == high {
            turn.range = (turn.range + 1) % sampling.ranges.len();
        }
        turn.index = next % sampling.size;
        taken
    }
}

/// Makes the rings of the `log` lines to stream servers.
fn implicit_rings<'a>(sinks: &mut Sinks, loggers: impl IntoIterator<Item = &'a Logger>) {
    for logger in loggers {
        if matches!(logger.target, LogTarget::Stream(_)) {
            sinks.implicit(&target::implicit_name(logger), &logger.file, logger.line);
        }
    }
}

/// The servers of the rings made for them, one for each ring.
fn implicit_servers<'a>(
    sinks: &Sinks,
    loggers: impl IntoIterator<Item = &'a Logger>,
) -> Vec<forward::Forwarder> {
    let mut named = Vec::new();
    loggers
        .into_iter()
        .filter_map(|logger| {
            let LogTarget::Stream(parsed) = &logger.target else {
                return None;
            };
            let name = target::implicit_name(logger);
            if named.contains(&name) {
                return None;
            }
            named.push(name.clone());
            forward::implicit(sinks, &name, &parsed.address, parsed.port as u16)
        })
        .collect()
}

/// The logging of one proxy.
pub(crate) struct ProxyLog {
    targets: Vec<Target>,
    /// What its formats wait for.
    pub needs: Needs,
    /// [`Proxy::log_steps`], see [`needs::of`].
    pub steps: Option<u64>,
    /// Its streams have an HTTP transaction (`px->http_needed`).
    pub transaction: bool,
    /// `%lc`
    pub count: AtomicU32,
}

impl ProxyLog {
    /// A proxy added at run time, which has no `log` lines of its own to
    /// resolve against anything but the sinks.
    pub fn new(proxy: &Proxy, sinks: &Sinks) -> ProxyLog {
        let named = Named {
            sinks,
            backends: &[],
            profiles: &[],
        };
        ProxyLog::resolved(proxy, named)
    }

    fn resolved(proxy: &Proxy, named: Named<'_>) -> ProxyLog {
        let (needs, steps, transaction) = needs::of(proxy, named.profiles);
        ProxyLog {
            targets: named.targets(&proxy.logging.loggers),
            needs,
            steps,
            transaction,
            count: AtomicU32::new(0),
        }
    }
}

/// The `log` lines of something which is no proxy.
pub(crate) struct OwnLog(Vec<Target>);

/// What a `do-log` rule says of itself.
pub(crate) struct DoLog<'a> {
    /// The rule set, as `%OG` shows it.
    pub origin: &'static str,
    pub profile: Option<&'a [u8]>,
    /// `to`: names of `loggers` sections, separated by commas.
    pub loggers: Option<&'a [u8]>,
    pub place: (&'a [u8], u32),
}

/// The lines a `do-log ... to` rule writes to, by its file, line and names: one
/// entry for each such rule of the configuration.
type Rules = HashMap<(Vec<u8>, u32, Vec<u8>), Arc<[Target]>>;

pub(crate) struct Logs {
    pub proxies: Slots<ProxyLog>,
    /// The `log` lines of `global`, for what belongs to no proxy.
    global: Vec<Target>,
    /// The longest line (`global.max_syslog_len`).
    pub size: usize,
    /// `log-tag`, or the name of the program.
    tag: Vec<u8>,
    /// `log-send-hostname`
    host: Option<Vec<u8>>,
    /// The event sinks `debug` writes to and `show events` reads.
    pub sinks: Sinks,
    /// The traces, which write to those.
    pub trace: crate::trace::Tracer,
    /// The servers of the rings.
    pub forwarders: Vec<forward::Forwarder>,
    /// The `log-forward` sections.
    pub forward_sections: Vec<receive::Section>,
    backends: Vec<LogBackend>,
    profiles: Vec<Arc<LogProfile>>,
    loggers: Vec<LoggerSection>,
    rules: RwLock<Rules>,
    /// For the servers of the log backends.
    shared: OnceLock<Weak<Shared>>,
    /// The messages they have received.
    pub received: AtomicU64,
    /// Numbers of streams and of sessions that fail without one
    /// (`global.req_count`).
    pub requests: AtomicU32,
    /// Lines the system had no room for.
    pub dropped: AtomicU64,
    complained: AtomicBool,
    /// The same of the socket which could not be made, told apart by C.
    without_socket: AtomicBool,
    /// C has not made what a line is written into: what is logged now is lost.
    not_yet: AtomicBool,
}

fn program_name() -> Vec<u8> {
    use std::os::unix::ffi::OsStringExt as _;
    let path = std::env::args_os().next().unwrap_or_default().into_vec();
    let start = path.iter().rposition(|&c| c == b'/').map_or(0, |at| at + 1);
    path[start..].to_vec()
}

impl Logs {
    /// How many rings have a server: C has one task for each.
    pub(crate) fn forward_tasks(&self) -> u64 {
        let mut rings: Vec<_> = self
            .forwarders
            .iter()
            .map(forward::Forwarder::ring)
            .collect();
        rings.sort_unstable();
        rings.dedup();
        rings.len() as u64
    }

    pub fn new(global: &Global, proxies: &Slots<Proxy>, sections: &mut LogSections) -> Logs {
        let mut sinks = Sinks::new(&sections.sinks, &sections.rings);
        let forwards = std::mem::take(&mut sections.forwards);
        let loggers = std::mem::take(&mut sections.loggers);
        let profiles = std::mem::take(&mut sections.profiles);
        let profiles: Vec<_> = profiles.into_iter().map(Arc::new).collect();
        // The order in which `show events` lists the sinks.
        let backends = backend::all(proxies, &mut sinks);
        let of_proxies = || proxies.iter().flat_map(|p| &p.logging.loggers);
        // Those of the `log-forward` sections come last first.
        let of_forwards = || forwards.iter().rev().flat_map(|f| &f.proxy.logging.loggers);
        let all = || {
            global
                .loggers
                .iter()
                .chain(of_proxies())
                .chain(of_forwards())
                .chain(loggers.iter().flat_map(|s| &s.loggers))
                .chain(&sections.applications)
        };
        // The `log` lines of the SPOE agents.
        let of_agents = || {
            let filters = proxies.iter().flat_map(|p| &p.filters.all);
            filters.flat_map(|f| match &f.config {
                FilterConfig::Spoe(spoe) => spoe.loggers.as_slice(),
                _ => &[],
            })
        };
        let all = || all().chain(of_agents());
        // `global.max_syslog_len`
        let longest = all()
            .map(|l| l.max_len as usize)
            .fold(DEFAULT_LENGTH, usize::max);
        implicit_rings(&mut sinks, all());
        let forwarders = implicit_servers(&sinks, all());
        let named = Named {
            sinks: &sinks,
            backends: &backends,
            profiles: &profiles,
        };
        let forward_sections = forwards
            .into_iter()
            .map(|f| receive::Section::new(f, |loggers| named.targets(loggers)))
            .collect();
        let proxy_logs = proxies.iter().map(|p| ProxyLog::resolved(p, named));
        Logs {
            forwarders,
            forward_sections,
            received: AtomicU64::new(0),
            proxies: proxy_logs.collect(),
            global: named.targets(&global.loggers),
            backends,
            profiles,
            loggers,
            rules: RwLock::default(),
            shared: OnceLock::new(),
            sinks,
            trace: crate::trace::Tracer::new(std::mem::take(&mut sections.traces)),
            size: longest,
            tag: global.log_tag.clone().unwrap_or_else(program_name),
            host: global.log_send_hostname.clone(),
            requests: AtomicU32::new(global.formatted_sets),
            dropped: AtomicU64::new(0),
            complained: AtomicBool::new(false),
            without_socket: AtomicBool::new(false),
            not_yet: AtomicBool::new(false),
        }
    }

    /// Whether what is logged goes nowhere, as while C checks the configuration.
    pub fn discard(&self, discard: bool) {
        self.not_yet.store(discard, Ordering::Relaxed);
    }

    /// Forgets what [`Logs::attach`] was told: the state moves once `register_init` has run.
    pub fn detach(&mut self) {
        self.shared = Default::default();
    }

    /// Lets the log backends find their servers.
    pub fn attach(&self, shared: &Arc<Shared>) {
        // Set once, before anything runs.
        let _ = self.shared.set(Arc::downgrade(shared));
    }

    /// The lines a `do-log ... to` rule writes to, made when it runs first.
    fn rule_targets(&self, rule: &DoLog<'_>, names: &[u8]) -> Arc<[Target]> {
        let key = (rule.place.0.to_vec(), rule.place.1, names.to_vec());
        if let Some(found) = self.rules.read().get(&key) {
            return found.clone();
        }
        let mut lines = Vec::new();
        for name in names.split(|&c| c == b',') {
            if let Some(section) = self.loggers.iter().find(|s| s.name == name) {
                copy_loggers(&mut lines, &section.loggers, rule.place.0, rule.place.1);
            }
        }
        let named = Named {
            sinks: &self.sinks,
            backends: &self.backends,
            profiles: &self.profiles,
        };
        let made: Arc<[Target]> = named.targets(&lines).into();
        self.rules.write().entry(key).or_insert(made).clone()
    }

    fn profile(&self, name: &[u8]) -> Option<&LogProfile> {
        self.profiles
            .iter()
            .find(|p| p.name == name)
            .map(Arc::as_ref)
    }

    pub fn has_targets(&self, proxy: usize) -> bool {
        !self.proxies[proxy].targets.is_empty()
    }

    /// Sends `message` to the `log` lines of `proxy` that want `level`
    /// (`process_send_log`). `tag` is the proxy's `log-tag`.
    pub fn send(
        &self,
        proxy: usize,
        level: u8,
        tag: Option<&[u8]>,
        message: &[u8],
        structured: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let targets = &self.proxies[proxy].targets;
        let line = Line {
            level,
            tag,
            message,
            structured,
        };
        self.send_to(targets, line, local_time, None);
    }

    /// [`Logs::send`] to the `log` lines of the `log-forward` section at
    /// `section`.
    pub fn send_forward(
        &self,
        section: usize,
        level: u8,
        message: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let section = &self.forward_sections[section];
        let tag = section.proxy.logging.tag.as_deref();
        let cut = &message[..message.len().min(self.size.saturating_sub(1))];
        let line = Line {
            level,
            tag,
            message: cut,
            structured: b"- ",
        };
        self.send_to(section.targets(), line, local_time, None);
    }

    /// A line for the sink `name`, without any metadata (`LOG_HEADER_NONE`).
    pub fn event(&self, name: &[u8], message: &[u8], local_time: fn(i64) -> LocalTime) {
        let Some(sink) = self.sinks.find(name) else {
            return;
        };
        let header = Header {
            format: WireFormat::Unset,
            facility: 0,
            level: 0,
            meta: Metadata::default(),
            clock: Clock::now(local_time),
        };
        sink.write(&header, usize::MAX, message);
    }

    /// The `log` lines `loggers`, of no proxy.
    pub fn own(&self, loggers: &[Logger]) -> OwnLog {
        let named = Named {
            sinks: &self.sinks,
            backends: &self.backends,
            profiles: &self.profiles,
        };
        OwnLog(named.targets(loggers))
    }

    /// What an application wrote to its STDERR, to the lines of `own`, which
    /// its name tags (`app_log`).
    pub fn send_app(
        &self,
        own: &OwnLog,
        tag: &[u8],
        level: u8,
        message: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let line = Line {
            level,
            tag: Some(tag),
            message: &message[..message.len().min(self.size.saturating_sub(1))],
            structured: b"- ",
        };
        self.send_to(&own.0, line, local_time, None);
    }

    /// [`Logs::send`] to the lines of `own`.
    pub fn send_own(
        &self,
        own: &OwnLog,
        level: u8,
        message: &[u8],
        local_time: fn(i64) -> LocalTime,
    ) {
        let line = Line {
            level,
            tag: None,
            message: &message[..message.len().min(self.size.saturating_sub(1))],
            structured: b"- ",
        };
        self.send_to(&own.0, line, local_time, None);
    }

    /// [`Logs::send`] to the `log` lines of `global`.
    pub fn send_global(&self, level: u8, message: &[u8], local_time: fn(i64) -> LocalTime) {
        let line = Line {
            level,
            tag: None,
            message,
            structured: b"- ",
        };
        self.send_to(&self.global, line, local_time, None);
    }

    /// `__send_log()`: a line of the proxy's own, or of a stream or session
    /// with its `event`.
    fn send_to(
        &self,
        targets: &[Target],
        line: Line<'_>,
        local_time: fn(i64) -> LocalTime,
        event: Option<&mut Event<'_>>,
    ) {
        let mut room = [0; 10];
        let meta = Metadata {
            host: self.host.as_deref().unwrap_or_default(),
            tag: line.tag.unwrap_or(&self.tag),
            pid: decimal(process_id(), &mut room),
            structured: trimmed_data(line.structured),
            ..Metadata::default()
        };
        let clock = Clock::now(local_time);
        let level = (Some(line.level), None);
        self.deliver(
            targets,
            level,
            &meta,
            clock,
            line.message,
            Source::Own(event),
        );
    }

    /// Whether one of `targets` leads to a `log-hash` backend, whose
    /// converters write into a received message.
    fn writes_into(&self, targets: &[Target]) -> bool {
        let Some(shared) = self.shared.get().and_then(Weak::upgrade) else {
            return false;
        };
        targets.iter().any(|target| match target.destination {
            Destination::Backend(at) => self.backends.get(at).is_some_and(|b| b.hashes(&shared)),
            _ => false,
        })
    }

    /// Sends a message to those of `targets` which want its level. One
    /// without a level passes all of them, and one without a facility has that
    /// of the `log` line.
    fn deliver(
        &self,
        targets: &[Target],
        (level, facility): (Option<u8>, Option<u8>),
        meta: &Metadata<'_>,
        clock: Clock,
        message: &[u8],
        source: Source<'_, '_, '_>,
    ) {
        let (mut event, mut received) = match source {
            Source::Own(event) => (event, None),
            Source::Received(received) => (None, Some(received)),
        };
        if self.not_yet.load(Ordering::Relaxed) {
            return;
        }
        let mut number = 0;
        let mut line = Cow::Borrowed(message);
        for target in targets {
            let logger = &target.logger;
            if level.is_some_and(|level| level > logger.level) || !target.takes() {
                continue;
            }
            number += 1;
            let profile = event
                .as_ref()
                .and_then(|e| e.profile)
                .or(target.profile.as_deref());
            let mut structured = None;
            let mut own_line = None;
            if let (Some(profile), Some(event)) = (profile, event.as_deref_mut()) {
                // What a script says while the profile's formats are made
                // lies over the line itself, for this logger and later ones.
                let (applied, said) = listen(|| profile::apply(profile, event));
                if !said.is_empty() {
                    overwrite(line.to_mut(), &said);
                }
                match applied {
                    Outcome::Dropped => continue,
                    Outcome::Line(own, data) => {
                        own_line = own;
                        structured = data;
                    }
                }
            }
            let message = own_line.map_or_else(|| Cow::Borrowed(line.as_ref()), Cow::Owned);
            if received
                .as_ref()
                .map_or(message.as_ref(), |r| r.message())
                .is_empty()
            {
                continue;
            }
            let tag = profile.and_then(|p| p.tag.as_deref());
            let meta = Metadata {
                tag: tag.unwrap_or(meta.tag),
                structured: structured.as_deref().map_or(meta.structured, trimmed_data),
                ..*meta
            };
            let priority = (
                facility.unwrap_or(logger.facility),
                level.map_or(logger.min_level, |level| level.max(logger.min_level)),
            );
            let chosen;
            let destination = match target.destination {
                Destination::Backend(at) => {
                    let shared = self.shared.get().and_then(Weak::upgrade);
                    // `log-hash` reads the message with its line feeds.
                    let server = shared.and_then(|s| {
                        let read = match received.as_deref_mut() {
                            Some(received) => Read::Received(received),
                            None => Read::Line(&message),
                        };
                        self.backends.get(at)?.destination(&s, read)
                    });
                    let Some(server) = server else {
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    chosen = server;
                    &chosen
                }
                _ => &target.destination,
            };
            // The header and the message are read after the converters have
            // run.
            match received.as_deref() {
                Some(received) => {
                    let meta = received.meta(&meta);
                    let out = (destination, number);
                    self.emit(target, out, priority, &meta, clock, received.message());
                }
                None => {
                    let out = (destination, number);
                    self.emit(target, out, priority, &meta, clock, &message);
                }
            }
        }
    }

    /// One line to one target (`__do_send_log`).
    fn emit(
        &self,
        target: &Target,
        (destination, number): (&Destination, usize),
        priority: (u8, u8),
        meta: &Metadata<'_>,
        clock: Clock,
        message: &[u8],
    ) {
        let logger = &target.logger;
        // historically some messages end with newlines or zeros
        let end = message.iter().rposition(|&c| c != b'\n' && c != 0);
        let message = &message[..end.map_or(0, |at| at + 1)];
        if let Destination::Ring(at) = *destination {
            if let Some(sink) = self.sinks.get(at) {
                let header = Header {
                    format: logger.format,
                    facility: priority.0,
                    level: priority.1,
                    meta: *meta,
                    clock,
                };
                // Room is left for the line feed a forwarder may add.
                let longest = (logger.max_len as usize).saturating_sub(1);
                sink.write(&header, longest, message);
            }
            return;
        }
        let mut line = EMITTED.with(Scratch::take);
        line.clear();
        // Room for the header too.
        line.reserve(message.len() + 128);
        header::build(&mut line, logger.format, priority, meta, &clock);
        let limit = (logger.max_len as usize).saturating_sub(1);
        // A descriptor gets the first bytes; a datagram loses the whole of a
        // part of the header.
        if line.len() >= limit && !matches!(destination, Destination::Fd(_)) {
            header::cut(&mut line, logger.format, priority, meta, &clock, limit);
        } else {
            line.extend_from_slice(message);
            line.truncate(limit);
        }
        line.push(b'\n');
        if let Err(error) = target::send(destination, &line) {
            self.failed(number, &error);
        }
        EMITTED.with(|room| room.put(line));
    }

    fn failed(&self, number: usize, error: &target::SendError) {
        let (call, said, error) = match error {
            target::SendError::Socket(error) => ("socket()", &self.without_socket, error),
            target::SendError::Send(error) => ("sendmsg()/writev()", &self.complained, error),
        };
        if error.kind() == std::io::ErrorKind::WouldBlock {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        } else if !said.swap(true, Ordering::Relaxed) {
            let message = format!(
                "{call} failed in logger #{number}: {} (errno={})",
                hap_net::error_text(error),
                error.raw_os_error().unwrap_or_default()
            );
            crate::usermsgs::say("ALERT", b"", message.as_bytes(), false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_config::proxy::logging::Sampling;

    #[test]
    fn sampled_lines() {
        let logger = Logger {
            target: LogTarget::Ring(Vec::new()),
            max_len: 1024,
            format: WireFormat::Unset,
            sampling: Some(Sampling {
                ranges: vec![(1, 1), (3, 3)],
                size: 5,
            }),
            profile: None,
            facility: 16,
            level: 7,
            min_level: 0,
            file: Vec::new(),
            line: 0,
            origin: Default::default(),
            ring_number: None,
        };
        let sinks = Sinks::default();
        let named = Named {
            sinks: &sinks,
            backends: &[],
            profiles: &[],
        };
        let target = Target::new(&logger, named);
        let taken: Vec<bool> = (0..10).map(|_| target.takes()).collect();
        let expected = [true, false, true, false, false];
        assert_eq!(taken, [expected, expected].concat());
    }
}
