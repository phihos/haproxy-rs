//! `traces` sections. The statements are checked and remembered; no traces
//! are produced yet, so a source that would be started is not served.
//! C: trace.c: cfg_parse_traces(), _trace_parse_statement()

use hap_core::msg;
mod sources;

use hap_core::fingerprint::best_match;

use super::too_many_args;
use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};
use crate::sections::ring::Sinks;
use crate::unserved::Unserved;

pub const SECTION: Section = Section {
    name: "traces",
    parse,
    post: None,
};

/// The keywords of the section, as `-dKcfg` lists them.
pub const KEYWORDS: &[&str] = &["trace"];

/// What a source can be locked on besides nothing, the thread and its own
/// arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    Backend,
    Check,
    Connection,
    Frontend,
    Listener,
    Server,
    Qconn,
    Session,
    Stream,
    Appctx,
}

impl Lock {
    /// The word that selects it, the one listing it and what it locks on.
    fn words(self) -> (&'static str, &'static str, &'static str) {
        let what = match self {
            Lock::Backend => "the backend",
            Lock::Check => "the check",
            Lock::Connection => "the connection",
            Lock::Frontend => "the frontend",
            Lock::Listener => "the listener",
            Lock::Server => "the server",
            Lock::Qconn => "the QUIC connection",
            Lock::Session => "the session",
            Lock::Stream => "the stream",
            Lock::Appctx => "the applet",
        };
        let (word, shown) = match self {
            Lock::Backend => ("backend", "backend"),
            Lock::Check => ("check", "check"),
            Lock::Connection => ("connection", "connection"),
            Lock::Frontend => ("frontend", "frontend"),
            Lock::Listener => ("listener", "listener"),
            Lock::Server => ("server", "server"),
            Lock::Qconn => ("qconn", "qconn"),
            Lock::Session => ("session", "session"),
            Lock::Stream => ("stream", "stream"),
            // Listed under one name and selected with another.
            Lock::Appctx => ("appctx", "applet"),
        };
        (word, shown, what)
    }
}

/// A part of the program that can be traced.
pub struct Source {
    pub name: &'static str,
    pub alias: &'static str,
    pub desc: &'static str,
    /// In the order they are listed in.
    pub locks: &'static [Lock],
    pub args: &'static [(&'static str, &'static str)],
    /// Besides `quiet`; a source without any has `default`.
    pub verbosities: &'static [(&'static str, &'static str)],
    pub events: &'static [(&'static str, &'static str)],
}

const LEVELS: [(&str, &str); 6] = [
    ("error", "report errors"),
    ("user", "also information useful to the end user"),
    ("proto", "also protocol-level updates"),
    ("state", "also report internal state changes"),
    ("data", "also report data transfers"),
    (
        "developer",
        "also report information useful only to the developer",
    ),
];

/// Which events a source reports, or waits for to change its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Events {
    Report,
    Start,
    Pause,
    Stop,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Run {
    #[default]
    Stopped,
    Waiting,
    Running,
}

/// How a source is set up.
#[derive(Debug, Clone)]
pub struct Settings {
    pub run: Run,
    /// Position in the list of levels, `user` being 1.
    pub level: usize,
    pub verbosity: usize,
    /// Position in [`Sinks::list`].
    pub sink: Option<usize>,
    /// The word of the lock criterion; `None` locks on nothing.
    pub lock: Option<&'static str>,
    pub follow: Option<usize>,
    /// The events of [`Events`], one bit per event.
    pub events: [u64; 4],
    /// The line that started it.
    started: Option<(Vec<u8>, u32)>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            run: Run::Stopped,
            level: 1,
            verbosity: 1,
            sink: None,
            lock: None,
            follow: None,
            events: [u64::MAX, 0, 0, 0],
            started: None,
        }
    }
}

/// The trace settings of a configuration.
#[derive(Debug)]
pub struct Traces {
    /// In the order of [`Traces::sources`].
    pub settings: Vec<Settings>,
}

impl Default for Traces {
    fn default() -> Self {
        Self {
            settings: sources::SOURCES
                .iter()
                .map(|_| Settings::default())
                .collect(),
        }
    }
}

/// What a statement says, if anything.
enum Said {
    Notice(Vec<u8>),
    Warning(Vec<u8>),
    Error(Vec<u8>),
}

fn warning(text: Vec<u8>) -> Option<Said> {
    Some(Said::Warning(text))
}

fn error(parts: &[&[u8]]) -> Option<Said> {
    Some(Said::Error(parts.concat()))
}

fn mark(current: bool) -> &'static str {
    if current { "*" } else { " " }
}

fn find_source(name: &[u8]) -> Option<usize> {
    sources::SOURCES
        .iter()
        .position(|s| s.name.as_bytes() == name || (!name.is_empty() && s.alias.as_bytes() == name))
}

impl Traces {
    pub fn sources() -> &'static [Source] {
        sources::SOURCES
    }

    pub(crate) fn report_unserved(&self, unserved: &mut Unserved) {
        for settings in &self.settings {
            if let Some((file, line)) = &settings.started
                && settings.run != Run::Stopped
            {
                unserved.add(b"trace", file, *line);
            }
        }
    }

    /// Lists the sources with their states.
    fn list_sources(&self, out: &mut Vec<u8>) {
        for (source, settings) in sources::SOURCES.iter().zip(&self.settings) {
            let state = match settings.run {
                Run::Running => 'R',
                Run::Waiting => 'w',
                Run::Stopped => '.',
            };
            out.extend_from_slice(
                format!(" [{state}] {:<10} : {}\n", source.name, source.desc).as_bytes(),
            );
        }
    }

    /// One `trace` statement; `args` are the words from `trace` on.
    fn statement(
        &mut self,
        args: &Statement,
        place: (&[u8], u32),
        sinks: &mut Sinks,
    ) -> Option<Said> {
        let name = args.arg(1);
        if name.is_empty() {
            let mut out =
                "Supported trace sources and states (.=stopped, w=waiting, R=running) :\n\
                 \x20[.] 0          : not a source, will immediately stop all traces\n\
                 \x20[.] all        : all sources below, only for 'sink', 'level' and 'follow'\n"
                    .as_bytes()
                    .to_vec();
            self.list_sources(&mut out);
            return warning(out);
        }
        if name == b"0" {
            for settings in &mut self.settings {
                settings.run = Run::Stopped;
            }
            return Some(Said::Notice(b"All traces now stopped".to_vec()));
        }
        let source = match name {
            b"all" => None,
            _ => match find_source(name) {
                Some(source) => Some(source),
                None => return error(&[b"No such trace source '", name, b"'"]),
            },
        };
        if args.arg(2).is_empty() {
            return warning(
                b"Supported commands:\n\
                 \x20 event     : list/enable/disable source-specific event reporting\n\
                 \x20 level     : list/set trace reporting level\n\
                 \x20 lock      : automatic lock on thread/connection/stream/...\n\
                 \x20 follow    : passively follow another source's locked pointer (e.g. session)\n\
                 \x20 pause     : pause and automatically restart after a specific event\n\
                 \x20 sink      : list/set event sinks\n\
                 \x20 start     : start immediately or after a specific event\n\
                 \x20 stop      : stop immediately or after a specific event\n\
                 \x20 verbosity : list/set trace output verbosity\n"
                    .to_vec(),
            );
        }
        for at in (2..).step_by(2) {
            let command = args.arg(at);
            if command.is_empty() {
                break;
            }
            let value = args.arg(at + 1);
            let said = match command {
                b"follow" => self.follow(source, value),
                b"sink" => self.sink(source, value, place, sinks),
                b"level" => self.level(source, value),
                _ => match source {
                    None => error(&[b"'", command, b"' not applicable to meta-source 'all'"]),
                    Some(source) => match command {
                        b"event" => self.events(source, Events::Report, value, place),
                        b"pause" => self.events(source, Events::Pause, value, place),
                        b"start" => self.events(source, Events::Start, value, place),
                        b"stop" => self.events(source, Events::Stop, value, place),
                        b"lock" => self.lock(source, value),
                        b"verbosity" => self.verbosity(source, value),
                        _ => error(&[b"Unknown trace keyword '", command, b"'"]),
                    },
                },
            };
            if said.is_some() {
                return said;
            }
        }
        None
    }

    fn follow(&mut self, source: Option<usize>, value: &[u8]) -> Option<Said> {
        if value.is_empty() {
            let mut out = match source.map(|s| self.settings[s].follow) {
                Some(Some(origin)) => msg!(
                    "Currently following source '{}'.\n",
                    sources::SOURCES[origin].name
                ),
                Some(None) => "Not currently following any other source.\n".into(),
                None => Vec::new(),
            };
            out.extend_from_slice(
                b"Please specify another source to follow, among the following ones:\n\
                 \x20[.] none       : follow no other source\n",
            );
            self.list_sources(&mut out);
            return warning(out);
        }
        let origin = match value {
            b"none" => None,
            _ => match find_source(value) {
                Some(origin) => Some(origin),
                None => return error(&[b"No such trace source '", value, b"'"]),
            },
        };
        match source {
            Some(source) => self.settings[source].follow = origin,
            None => {
                for (at, settings) in self.settings.iter_mut().enumerate() {
                    if Some(at) != origin {
                        settings.follow = origin;
                    }
                }
            }
        }
        None
    }

    fn events(
        &mut self,
        source: usize,
        kind: Events,
        value: &[u8],
        place: (&[u8], u32),
    ) -> Option<Said> {
        let described = &sources::SOURCES[source];
        let prefix = value.iter().take_while(|c| b"!-+".contains(c)).count();
        // The last prefix decides.
        let negated = value[..prefix].last().is_some_and(|&c| c != b'+');
        let name = &value[prefix..];
        let settings = &mut self.settings[source];
        let index = kind as usize;
        if name.is_empty() {
            let mut out = msg!(
                "Supported events for source {} (+=enabled, -=disabled):\n",
                described.name
            );
            if kind != Events::Report {
                out.extend_from_slice(
                    b"  - now          : don't wait for events, immediately change the state\n",
                );
            }
            out.extend_from_slice(
                b"  - none         : disable all event types\n\
                 \x20 - any          : enable all event types\n",
            );
            for (bit, (event, desc)) in described.events.iter().enumerate() {
                let on = if settings.events[index] & 1 << bit != 0 {
                    '+'
                } else {
                    '-'
                };
                out.extend_from_slice(format!("  {on} {event:<12} : {desc}\n").as_bytes());
            }
            return warning(out);
        }
        // Waiting and running sources remember the line that woke them up.
        let was_stopped = settings.run == Run::Stopped;
        match name {
            b"now" if kind != Events::Report => {
                settings.events[index] = 0;
                settings.run = match kind {
                    Events::Pause => Run::Waiting,
                    Events::Start => Run::Running,
                    _ => Run::Stopped,
                };
            }
            b"none" => settings.events[index] = 0,
            b"any" => {
                settings.events[index] = u64::MAX;
                if kind == Events::Start && was_stopped {
                    settings.run = Run::Waiting;
                }
            }
            _ => {
                let Some(bit) = described
                    .events
                    .iter()
                    .position(|(event, _)| event.as_bytes() == name)
                else {
                    return error(&[b"No such trace event '", name, b"'"]);
                };
                if negated {
                    settings.events[index] &= !(1 << bit);
                } else {
                    settings.events[index] |= 1 << bit;
                }
                if kind == Events::Start && settings.events[index] != 0 && was_stopped {
                    settings.run = Run::Waiting;
                }
            }
        }
        if was_stopped && settings.run != Run::Stopped {
            settings.started = Some((place.0.to_vec(), place.1));
        }
        None
    }

    fn sink(
        &mut self,
        source: Option<usize>,
        value: &[u8],
        place: (&[u8], u32),
        sinks: &mut Sinks,
    ) -> Option<Said> {
        let current = source.and_then(|s| self.settings[s].sink);
        if value.is_empty() {
            let name = source.map_or("all", |s| sources::SOURCES[s].name);
            let mut out = msg!("Supported sinks for source {} (*=current):\n", name);
            out.extend(msg!("  {} none       : no sink\n", mark(current.is_none())));
            for (at, sink) in sinks.list().iter().enumerate() {
                let (name, desc) = (&sink.name[..], &sink.description[..]);
                out.extend(msg!("  {} ", mark(current == Some(at))));
                out.extend_from_slice(name);
                out.resize(out.len() + 10usize.saturating_sub(name.len()), b' ');
                out.extend_from_slice(b" : ");
                out.extend_from_slice(desc);
                out.push(b'\n');
            }
            out.extend_from_slice(b"(forward-declared sinks are not displayed here!)\n");
            return Some(Said::Warning(out));
        }
        let sink = if value == b"none" {
            None
        } else {
            Some(sinks.find_or_declare(value, b"traces", place))
        };
        match source {
            Some(source) => self.settings[source].sink = sink,
            None => self.settings.iter_mut().for_each(|s| s.sink = sink),
        }
        None
    }

    fn level(&mut self, source: Option<usize>, value: &[u8]) -> Option<Said> {
        let level = LEVELS.iter().position(|(name, _)| name.as_bytes() == value);
        let Some(level) = level else {
            let mut out = Vec::new();
            if !value.is_empty() {
                out = [b"No such trace level '", value, b"'. "].concat();
            }
            let name = source.map_or("all", |s| sources::SOURCES[s].name);
            out.extend(msg!("Supported trace levels for source {}:\n", name));
            let current = source.map(|s| self.settings[s].level);
            for (at, (level, desc)) in LEVELS.iter().enumerate() {
                out.extend(
                    format!("  {} {level:<10} : {desc}\n", mark(current == Some(at))).bytes(),
                );
            }
            return Some(match value {
                [] => Said::Warning(out),
                _ => Said::Error(out),
            });
        };
        match source {
            Some(source) => self.settings[source].level = level,
            None => self.settings.iter_mut().for_each(|s| s.level = level),
        }
        None
    }

    fn lock(&mut self, source: usize, value: &[u8]) -> Option<Said> {
        let described = &sources::SOURCES[source];
        let settings = &mut self.settings[source];
        if value.is_empty() {
            let mut out = msg!(
                "Supported lock-on criteria for source {}:\n",
                described.name
            );
            let current = settings.lock;
            let mut line = |word: &str, shown: &str, desc: &str| {
                let current = current.unwrap_or("nothing") == word;
                out.extend_from_slice(
                    format!("  {} {shown:<10} : {desc}\n", mark(current)).as_bytes(),
                );
            };
            // "nothing" is listed after the listener, the thread after all locks.
            let mut nothing_listed = false;
            for lock in described.locks {
                let (word, shown, what) = lock.words();
                if !nothing_listed
                    && !matches!(
                        lock,
                        Lock::Backend
                            | Lock::Check
                            | Lock::Connection
                            | Lock::Frontend
                            | Lock::Listener
                    )
                {
                    line("nothing", "nothing", "do not lock on anything");
                    nothing_listed = true;
                }
                let desc = msg!("lock on {} that started the trace", what);
                line(word, shown, std::str::from_utf8(&desc).unwrap_or_default());
            }
            if !nothing_listed {
                line("nothing", "nothing", "do not lock on anything");
            }
            line(
                "thread",
                "thread",
                "lock on the thread that started the trace",
            );
            for (word, desc) in described.args {
                line(word, word, desc);
            }
            return warning(out);
        }
        let locks = described.locks.iter().map(|l| l.words().0);
        let args = described.args.iter().map(|(word, _)| *word);
        let mut words = locks.chain(["nothing", "thread"]).chain(args);
        let Some(word) = words.find(|w| w.as_bytes() == value) else {
            return error(&[b"Unsupported lock-on criterion '", value, b"'"]);
        };
        settings.lock = (word != "nothing").then_some(word);
        None
    }

    fn verbosity(&mut self, source: usize, value: &[u8]) -> Option<Said> {
        let described = &sources::SOURCES[source];
        let settings = &mut self.settings[source];
        let named = described
            .verbosities
            .iter()
            .position(|(name, _)| name.as_bytes() == value);
        let verbosity = match value {
            b"quiet" => Some(0),
            b"default" if described.verbosities.is_empty() => Some(1),
            _ => named.map(|at| at + 1),
        };
        if let Some(verbosity) = verbosity {
            settings.verbosity = verbosity;
            return None;
        }
        let mut out = Vec::new();
        if !value.is_empty() {
            out = [b"No such verbosity level '", value, b"'. "].concat();
        }
        let current = settings.verbosity;
        out.extend(msg!(
            "Supported trace verbosities for source {}:\n  {} quiet      : only report basic \
                 information with no decoding\n",
            described.name,
            mark(current == 0)
        ));
        if described.verbosities.is_empty() {
            out.extend(msg!(
                "  {} default    : report extra information when available\n",
                mark(current > 0)
            ));
        }
        for (at, (name, desc)) in described.verbosities.iter().enumerate() {
            out.extend(format!("  {} {name:<10} : {desc}\n", mark(current == at + 1)).bytes());
        }
        Some(match value {
            [] => Said::Warning(out),
            _ => Said::Error(out),
        })
    }
}

/// What the argument of `-dt` which is not taken gets.
#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    /// `help`: to standard output, and the process ends well.
    Help(&'static str),
    Unknown(Vec<u8>),
}

const COMMAND_HELP: &str = concat!(
    "-dt activates traces on stderr output via the command-line.\n",
    "Without argument, all registered trace sources are activated with error level as filter.\n",
    "A list can be specified as argument to configure several trace sources with comma as separator.\n",
    "Each entry can contains the trace name, a log level and a verbosity using colon as separator.\n",
    "Every fields are optional and can be left empty, or with a colon to specify the next one.\n\n",
    "An empty name or the alias 'all' will activate all registered sources.\n",
    "Verbosity cannot be configured in this case except 'quiet' as their values are specific to each source.\n\n",
    "Examples:\n",
    "-dt           activate every sources on error level\n",
    "-dt all:user  activate every sources on user level\n",
    "-dt h1        activate HTTP/1 traces on error level\n",
    "-dt h2:data   activate HTTP/2 traces on data level\n",
    "-dt quic::clean,qmux::minimal\n    activate both QUIC transport and MUX traces on error level with their custom verbosity\n",
);

/// Whether `-dt <spec>` is taken: a list of `source:level:verbosity`, where
/// each part may be empty. C: trace.c: trace_parse_cmd()
pub fn check_command(spec: &[u8]) -> Result<(), CommandError> {
    if spec == b"help" {
        return Err(CommandError::Help(COMMAND_HELP));
    }
    let unknown = |parts: &[&[u8]]| Err(CommandError::Unknown(parts.concat()));
    for entry in spec.split(|&c| c == b',').filter(|e| !e.is_empty()) {
        let mut fields = entry.splitn(3, |&c| c == b':');
        let name = fields.next().unwrap_or_default();
        let source = match name {
            b"" | b"all" => None,
            _ => match find_source(name) {
                Some(source) => Some(&sources::SOURCES[source]),
                None => return unknown(&[b"unknown trace source '", name, b"'"]),
            },
        };
        let level = fields.next().unwrap_or_default();
        if !level.is_empty() && !LEVELS.iter().any(|(name, _)| name.as_bytes() == level) {
            return unknown(&[
                b"no such trace level '",
                level,
                b"', available levels are 'error', 'user', 'proto', 'state', 'data', and \
                  'developer'",
            ]);
        }
        let Some(verbosity) = fields.next().filter(|v| !v.is_empty()) else {
            continue;
        };
        if verbosity.contains(&b':') {
            return unknown(&[b"too many colon separators in trace definition"]);
        }
        if verbosity == b"quiet" {
            continue;
        }
        let Some(source) = source else {
            return unknown(&[b"trace source must be specified for verbosity other than 'quiet'"]);
        };
        let names = source.verbosities;
        let found = match names.is_empty() {
            true => verbosity == b"default",
            false => names.iter().any(|(n, _)| n.as_bytes() == verbosity),
        };
        if !found {
            let mut list = String::new();
            for (at, (known, _)) in names.iter().enumerate() {
                let and = if at + 1 == names.len() { "and " } else { "" };
                list.push_str(&format!(", {and}'{known}'"));
            }
            return unknown(&[
                b"no such trace verbosity '",
                verbosity,
                b"' for source '",
                name,
                b"', available verbosities for this source are: 'quiet'",
                list.as_bytes(),
            ]);
        }
    }
    Ok(())
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    let keyword = statement.arg(0);
    if keyword == b"traces" {
        return too_many_args(context, statement, 0, 0).unwrap_or(ErrorCode::empty());
    }
    if keyword != b"trace" {
        return unknown(context, keyword);
    }
    let place = (context.file, context.line);
    let sinks = &mut context.proxies.sample.sinks;
    match context.sections.traces.statement(statement, place, sinks) {
        None => {}
        // Notices and warnings do not count as warnings of the section.
        Some(Said::Notice(text)) => {
            let message = context.located(&[b" : 'trace': ", &text]);
            context.diag.notice(message);
        }
        Some(Said::Warning(text)) => context.warning(&[b" : 'trace': ", &text]),
        Some(Said::Error(text)) => {
            context.alert(&[b" : ", &text]);
            return ErrorCode::ALERT_FATAL;
        }
    }
    ErrorCode::empty()
}

/// The names of all sections of the reference count as keywords here.
fn unknown(context: &mut Context, keyword: &[u8]) -> ErrorCode {
    let known = KEYWORDS
        .iter()
        .chain(crate::proxy::SECTION_NAMES)
        .map(|k| k.as_bytes());
    // A word we do not know is not suggested for itself.
    match best_match(keyword, known.filter(|&k| k != keyword)) {
        Some(best) => context.alert(&[
            b" : unknown keyword '",
            keyword,
            b"' in 'traces' section; did you mean '",
            best,
            b"' maybe ?",
        ]),
        // C names the wrong section here.
        None => context.alert(&[b" : unknown keyword '", keyword, b"' in 'global' section"]),
    }
    ErrorCode::ALERT_FATAL
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(spec: &str) -> String {
        match check_command(spec.as_bytes()) {
            Ok(()) => String::new(),
            Err(CommandError::Unknown(text)) => String::from_utf8_lossy(&text).into_owned(),
            Err(CommandError::Help(_)) => "help".into(),
        }
    }

    #[test]
    fn command_line_specifications() {
        for spec in [
            "",
            ",,",
            "h1",
            "all:user",
            ":data:quiet",
            "h1::clean",
            "h1:",
        ] {
            assert_eq!(said(spec), "", "{spec}");
        }
        assert_eq!(said("help"), "help");
        assert_eq!(said("h1,zz"), "unknown trace source 'zz'");
        assert_eq!(
            said("all::clean"),
            "trace source must be specified for verbosity other than 'quiet'"
        );
        assert_eq!(
            said("h1:user:a:b"),
            "too many colon separators in trace definition"
        );
        assert!(said("h1:user:zz").ends_with(", 'advanced', and 'complete'"));
    }
}
