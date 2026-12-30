//! A command line client, the commands it may run and the usage message.
//! C: cli.c: cli_process_cmdline, cli_gen_usage_msg

use hap_core::msg;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hap_config::bind::{AccessLevel, SeverityOutput};
use hap_core::fingerprint::Fingerprint;

use super::input::{self, Command as Line};
use super::{
    acme, backends, cache, debug, dynamic, engine, errors,
    events::{self, Follow},
    filters, general, hardening, httpclient, order, patterns, peers, persistence, proxies, quic,
    resolvers, servers, sessions, ssl, stats, tables, trace, vars, wait,
};
use crate::runtime::Shared;
use crate::stream::registry::Entry;

/// The levels of syslog messages have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Severity {
    Err = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
}

/// What a command answers.
#[derive(Debug, PartialEq)]
pub(super) enum Reply {
    /// Nothing but what ends every answer.
    Silent,
    /// A message, which may get a severity in front.
    Message(Severity, Vec<u8>),
    /// A dump, sent as it is.
    Output(Vec<u8>),
    /// A dump which is made as it is sent.
    Dump(Dump),
    /// The messages of a ring, followed if asked.
    Follow(Follow),
    /// What answers once a condition holds.
    Wait(wait::Wait),
    /// The listening sockets, sent to the client as descriptors, after which
    /// the connection ends.
    Sockets,
    /// What the QUIC connections say of themselves.
    Quic(crate::quic::show::Which, crate::quic::show::Format),
    /// What a server answers to a request of the command line.
    Http(crate::httpclient::Exchange),
    /// A command a script has registered, which runs with the connection.
    Script(crate::lua::command::Found),
}

/// What makes a long answer a part at a time.
pub(super) struct Dump {
    part: Box<Part>,
    ask: Option<Box<Ask>>,
}

type Part = dyn FnMut(&mut Vec<u8>) -> bool;
type Ask = dyn FnMut() -> Option<Wait>;
/// What one part of a long list is filled to before others get their turn, as
/// C gives way whenever its buffer is full.
pub(super) const PART: usize = 16384;

/// Appends a number in decimal, without the cost of a format: the long
/// answers are mostly numbers.
pub(super) fn decimal(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// The same of one which may be negative.
pub(super) fn signed(out: &mut Vec<u8>, value: i64) {
    if value < 0 {
        out.push(b'-');
    }
    decimal(out, value.unsigned_abs());
}

/// What is waited for before a part can be made.
pub(super) type Wait = std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>;

impl Dump {
    /// `part` appends the next part and says whether more follows.
    pub fn new(part: impl FnMut(&mut Vec<u8>) -> bool + 'static) -> Dump {
        Dump {
            part: Box::new(part),
            ask: None,
        }
    }

    /// `ask` is called before each part, and says what to wait for.
    pub fn asking(mut self, ask: impl FnMut() -> Option<Wait> + 'static) -> Dump {
        self.ask = Some(Box::new(ask));
        self
    }

    pub fn wait(&mut self) -> Option<Wait> {
        self.ask.as_mut().and_then(|ask| ask())
    }

    pub fn next(&mut self, out: &mut Vec<u8>) -> bool {
        (self.part)(out)
    }
}

impl std::fmt::Debug for Dump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dump")
    }
}

impl PartialEq for Dump {
    fn eq(&self, _: &Dump) -> bool {
        false
    }
}

/// The answer of a command, `Err` where it stops early.
pub(super) type Answer = Result<Reply, Reply>;

pub(super) fn error(text: impl Into<Vec<u8>>) -> Reply {
    Reply::Message(Severity::Err, text.into())
}

pub(super) fn info(text: impl Into<Vec<u8>>) -> Reply {
    Reply::Message(Severity::Info, text.into())
}

/// The words of a command and its payload.
pub(super) struct Args<'a> {
    words: Vec<Vec<u8>>,
    pub payload: Option<&'a [u8]>,
}

impl Args<'_> {
    /// The word at `at`, empty past the last.
    pub fn get(&self, at: usize) -> &[u8] {
        self.words.get(at).map_or(&[], Vec::as_slice)
    }
}

/// What a command asks of its client's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Restriction {
    None,
    Expert,
    Experimental,
}

pub(super) struct Command {
    /// The words which name it.
    pub words: &'static [&'static str],
    /// Its line in `help`, empty for one that is not listed.
    pub usage: &'static str,
    pub restriction: Restriction,
    pub run: fn(&mut Client, &Args<'_>) -> Answer,
}

impl Command {
    /// An entry of a table.
    pub const fn new(
        words: &'static [&'static str],
        usage: &'static str,
        run: fn(&mut Client, &Args<'_>) -> Answer,
    ) -> Command {
        Command {
            words,
            usage,
            restriction: Restriction::None,
            run,
        }
    }
}

/// Every command, in the order C registers them in.
pub(super) const TABLES: &[&[Command]] = &[
    general::COMMANDS,
    acme::COMMANDS,
    stats::COMMANDS,
    proxies::COMMANDS,
    servers::COMMANDS,
    backends::COMMANDS,
    dynamic::COMMANDS,
    patterns::COMMANDS,
    cache::COMMANDS,
    filters::COMMANDS,
    persistence::COMMANDS,
    tables::COMMANDS,
    peers::COMMANDS,
    resolvers::COMMANDS,
    events::COMMANDS,
    trace::COMMANDS,
    quic::COMMANDS,
    ssl::COMMANDS,
    wait::COMMANDS,
    vars::COMMANDS,
    debug::COMMANDS,
    hardening::COMMANDS,
    errors::COMMANDS,
    engine::COMMANDS,
    sessions::COMMANDS,
    httpclient::COMMANDS,
];

fn all() -> impl Iterator<Item = &'static Command> + Clone {
    TABLES.iter().copied().flatten()
}

/// A command of the worker, as `-dK` lists it.
pub struct Listed {
    pub words: &'static [&'static str],
    pub usage: &'static str,
    pub expert: bool,
    pub experimental: bool,
}

/// Every command of the worker.
pub fn listed() -> impl Iterator<Item = Listed> {
    all().map(|command| Listed {
        words: command.words,
        usage: command.usage,
        expert: command.restriction == Restriction::Expert,
        experimental: command.restriction == Restriction::Experimental,
    })
}

/// The state of one command line connection.
pub(super) struct Client {
    pub shared: Arc<Shared>,
    /// The level of its `stats socket` line, whatever the client has lowered its own to.
    pub line_level: AccessLevel,
    pub level: AccessLevel,
    pub expert: bool,
    pub experimental: bool,
    pub severity: SeverityOutput,
    /// Show a prompt, and keep the connection after a line.
    pub show_prompt: bool,
    pub interactive: bool,
    pub timed: bool,
    /// The next answer ends without a line feed.
    pub no_line_feed: bool,
    pub quit: bool,
    /// How long it may be idle.
    pub timeout: Option<Duration>,
    /// `set anon on`, 0 for off.
    pub anon_key: u32,
    /// The connection among the streams.
    pub stream: Option<Arc<Entry>>,
}

impl Client {
    pub fn new(shared: Arc<Shared>, bind: usize) -> Client {
        let line = &shared.global.stats.sockets[bind];
        let (level, severity) = (line.level, line.severity_output);
        Client {
            level,
            line_level: level,
            severity,
            ..Client::without_line(shared)
        }
    }

    /// One which no `stats socket` line has accepted.
    pub fn without_line(shared: Arc<Shared>) -> Client {
        Client {
            line_level: AccessLevel::Admin,
            level: AccessLevel::Admin,
            severity: SeverityOutput::None,
            expert: false,
            experimental: false,
            show_prompt: false,
            interactive: false,
            timed: false,
            no_line_feed: false,
            quit: false,
            timeout: super::client_timeout(&shared),
            anon_key: 0,
            stream: None,
            shared,
        }
    }

    pub fn prompted(&self) -> bool {
        self.show_prompt
    }

    /// The warning a time of a command leaves, which `parse_time_err()`
    /// prints itself.
    pub fn time_warning(&self, warning: &[u8]) {
        crate::usermsgs::say("WARNING", b"", warning, self.shared.quiet);
    }

    /// Whether the client has `level` at least (`cli_has_level`).
    pub fn require(&self, level: AccessLevel) -> Result<(), Reply> {
        let rank = |level| match level {
            AccessLevel::User => 1,
            AccessLevel::Operator => 2,
            AccessLevel::Admin => 3,
        };
        if rank(self.level) < rank(level) {
            return Err(error("Permission denied\n"));
        }
        Ok(())
    }

    pub fn severity_prefix(&self, severity: Severity) -> Vec<u8> {
        let name = match severity {
            Severity::Err => "err",
            Severity::Warning => "warning",
            Severity::Notice => "notice",
            Severity::Info => "info",
        };
        match self.severity {
            SeverityOutput::None => Vec::new(),
            SeverityOutput::Number => format!("[{}]: ", severity as u8).into_bytes(),
            SeverityOutput::String => format!("[{name}]: ").into_bytes(),
        }
    }

    /// What follows the answer to a command; `last` if it ended its line.
    pub fn prompt(&mut self, last: bool) -> Vec<u8> {
        let no_line_feed = std::mem::take(&mut self.no_line_feed);
        if !self.show_prompt {
            return if no_line_feed {
                Vec::new()
            } else {
                b"\n".to_vec()
            };
        }
        if !last {
            b"\n".to_vec()
        } else if self.timed {
            let up = self.shared.started.elapsed().as_secs();
            let (days, hours) = (up / 86400, up / 3600 % 24);
            format!("\n[{days}:{hours:02}:{:02}:{:02}]> ", up / 60 % 60, up % 60).into_bytes()
        } else {
            b"\n> ".to_vec()
        }
    }

    /// Runs one command.
    pub fn execute(&mut self, line: &Line<'_>) -> Reply {
        let Some(words) = input::words(line.text) else {
            return error(format!(
                "Too many arguments. Commands must have at most {} arguments.\n",
                input::MAX_ARGS
            ));
        };
        let args = Args {
            words,
            payload: line.payload,
        };
        if args.get(0).is_empty() {
            return Reply::Silent;
        }
        let found = all().find(|command| {
            command
                .words
                .iter()
                .enumerate()
                .all(|(at, word)| args.get(at) == word.as_bytes())
        });
        let Some(command) = found else {
            let thread = crate::runtime::current_thread().index;
            if let Some(script) = self.shared.lua.command(thread, &args.words) {
                return Reply::Script(script);
            }
            return info(self.usage(&args));
        };
        // C marks the process when such a command runs (`mark_tainted`).
        let mark = match command.restriction {
            Restriction::None => 0,
            Restriction::Expert => 0x4,
            Restriction::Experimental => 0x8,
        };
        match command.restriction {
            Restriction::Expert if !self.expert => {
                return error("This command is restricted to expert mode only.\n");
            }
            Restriction::Experimental if !self.experimental => {
                return error("This command is restricted to experimental mode only.\n");
            }
            _ => {}
        }
        self.shared.tainted.fetch_or(mark, Ordering::Relaxed);
        let _warned = crate::watchdog::Command::new(command.words);
        let _pieces = made_in_pieces(command.words).then(crate::watchdog::InPieces::new);
        (command.run)(self, &args).unwrap_or_else(|stop| stop)
    }

    fn sees(&self, command: &Command) -> bool {
        match command.restriction {
            Restriction::None => true,
            Restriction::Expert => self.expert,
            Restriction::Experimental => self.experimental,
        }
    }

    /// The list of commands for `help`, or for a command that does not exist.
    pub fn usage(&self, args: &Args<'_>) -> Vec<u8> {
        let visible = all().filter(|c| self.sees(c));
        let built_in: Vec<Owned> = visible
            .map(|c| (as_bytes(c.words), listed_line(c.usage).map(str::as_bytes)))
            .collect();
        let thread = crate::runtime::current_thread().index;
        let scripts: Vec<(Vec<&[u8]>, &[u8])> = self
            .shared
            .lua
            .commands(thread)
            .map(|(words, usage)| (words.iter().map(Vec::as_slice).collect(), &usage[..]))
            .collect();
        let built_in = built_in.iter().map(|(words, line)| (&words[..], *line));
        // A script's line is listed also when it is empty.
        let scripts = scripts
            .iter()
            .map(|(words, line)| (&words[..], Some(*line)));
        let mut known: Vec<Shown> = built_in.chain(scripts).collect();
        known.sort_by_key(|(words, _)| order::rank(words));
        usage_of(known.into_iter(), &args.words)
    }
}

/// The commands which C answers from an `io_handler` that gives the scheduler
/// its turn as it goes: by the words they begin with. Every other one C does in
/// one piece, so that the watchdog warns of it when it takes long. So it does
/// of `get map`, whose handler looks up in one call, and `clear` and
/// `commit map`, during which the reference is warned of too.
const IN_PIECES: &[&[&str]] = &[
    &["acme", "status"],
    &["add", "server"],
    &["commit", "ssl"],
    &["debug", "counters"],
    &["debug", "dev", "fd"],
    &["debug", "dev", "memstats"],
    &["dump", "ssl"],
    &["dump", "stats-file"],
    &["help"],
    &["httpclient"],
    &["purge", "all", "servers"],
    &["set", "table"],
    &["show", "acl"],
    &["show", "activity"],
    &["show", "backend"],
    &["show", "cache"],
    &["show", "cli", "sockets"],
    &["show", "default-server"],
    &["show", "defaults"],
    &["show", "env"],
    &["show", "errors"],
    &["show", "events"],
    &["show", "fd"],
    &["show", "http-hardening"],
    &["show", "info"],
    &["show", "map"],
    &["show", "peers"],
    &["show", "pools"],
    &["show", "proc"],
    &["show", "profiling"],
    &["show", "quic"],
    &["show", "resolvers"],
    &["show", "schema"],
    &["show", "servers"],
    &["show", "sess"],
    &["show", "ssl"],
    &["show", "startup-logs"],
    &["show", "stat"],
    &["show", "table"],
    &["show", "tasks"],
    &["show", "threads"],
    &["show", "tls-keys"],
    &["wait"],
];

fn made_in_pieces(words: &[&str]) -> bool {
    IN_PIECES.iter().any(|first| words.starts_with(first))
}

/// `CLI_MAX_MATCHES`
const MAX_MATCHES: usize = 5;

/// The words which name a command, and its line in `help` if it has one.
type Shown<'c> = (&'c [&'c [u8]], Option<&'c [u8]>);

/// A [`Shown`] whose words are gathered here.
type Owned<'c> = (Vec<&'c [u8]>, Option<&'c [u8]>);

fn as_bytes(words: &[&'static str]) -> Vec<&'static [u8]> {
    words.iter().map(|w| w.as_bytes()).collect()
}

/// `cli_gen_usage_msg()` over the commands `visible` to whom `words` come from.
pub fn usage<'c>(
    visible: impl Iterator<Item = (&'c [&'c str], &'c str)> + Clone,
    words: &[Vec<u8>],
) -> Vec<u8> {
    let mut visible: Vec<Owned> = visible
        .map(|(w, text)| {
            let words = w.iter().map(|w| w.as_bytes()).collect();
            (words, listed_line(text).map(str::as_bytes))
        })
        .collect();
    visible.sort_by_key(|(words, _)| order::rank(words));
    usage_of(visible.iter().map(|(w, line)| (&w[..], *line)), words)
}

/// The line of a command of the proxy's own, which is not listed without one.
fn listed_line(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

fn usage_of<'c>(visible: impl Iterator<Item = Shown<'c>> + Clone, words: &[Vec<u8>]) -> Vec<u8> {
    let given = |at: usize| words.get(at).map_or(&[][..], Vec::as_slice);
    let help = given(0) == b"help";
    let word = |at: usize| given(at + usize::from(help));
    // How many words of the command line some command begins with.
    let matching = |command: &[&[u8]]| {
        command
            .iter()
            .enumerate()
            .take_while(|&(at, &w)| !word(at).is_empty() && word(at) == w)
            .count()
    };
    let length = visible.clone().map(|(w, _)| matching(w)).max().unwrap_or(0);
    let mut out = Vec::new();
    if help {
        out.extend_from_slice(b"The following commands are valid at this level:\n");
    } else {
        out.extend_from_slice(b"Unknown command: '");
        out.extend_from_slice(word(0));
        out.push(b'\'');
        out.extend_from_slice(if length == 0 && word(0).is_empty() {
            b". Please enter one of the following commands only:\n"
        } else {
            b", but maybe one of the following ones is a better match:\n"
        });
    }
    // Those whose other words look most like the other words of the line.
    let mut close: Vec<(usize, &[u8])> = Vec::new();
    if !word(length).is_empty() {
        for (names, text) in visible.clone() {
            let Some(text) = text else { continue };
            if matching(names) < length {
                continue;
            }
            let mut wanted = Fingerprint::empty();
            let mut had = Fingerprint::empty();
            let mut total = 0;
            for at in (length..5).take_while(|&at| !word(at).is_empty()) {
                wanted.add(word(at));
                total += word(at).len();
            }
            for w in names.iter().skip(length) {
                had.add(w);
                total += w.len();
            }
            let distance = wanted.distance(&had);
            if distance < 5 * total / 2 {
                close.push((distance, text));
            }
        }
        close.sort_by_key(|&(distance, _)| distance);
        close.truncate(MAX_MATCHES);
    }
    let mut listed: Vec<&[u8]> = match close.first() {
        Some(&(best, _)) => close
            .iter()
            .take_while(|&&(distance, _)| distance <= 5 * best / 2)
            .map(|&(_, text)| text)
            .collect(),
        None => visible
            .filter(|&(names, _)| matching(names) >= length)
            .filter_map(|(_, text)| text)
            .collect(),
    };
    listed.sort_unstable();
    for line in listed {
        out.extend(msg!("  {}\n", line));
    }
    out.extend_from_slice(
        b"  help [<command>]                        : list matching or all commands\n\
          \x20 prompt [help | n | i | p | timed ]*     : toggle interactive mode with prompt\n\
          \x20 quit                                    : disconnect\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_c_does_in_one_piece_is_not_taken_for_pieces() {
        for yields in [&["show", "stat"][..], &["show", "ssl", "cert"]] {
            assert!(made_in_pieces(yields), "{yields:?}");
        }
        for whole in [
            &["clear", "table"][..],
            &["clear", "map"],
            &["get", "map"],
            &["debug", "dev", "loop"],
        ] {
            assert!(!made_in_pieces(whole), "{whole:?}");
        }
    }

    fn none(_: &mut Client, _: &Args<'_>) -> Answer {
        Ok(Reply::Silent)
    }

    const TABLE: &[Command] = &[
        Command::new(&["help"], "", none),
        Command::new(&["show", "info"], "show info", none),
        Command::new(&["show", "stat"], "show stat", none),
        Command::new(&["clear", "counters"], "clear counters", none),
    ];

    fn text(line: &[&str]) -> String {
        let args = Args {
            words: line.iter().map(|w| w.as_bytes().to_vec()).collect(),
            payload: None,
        };
        let listed = TABLE.iter().map(|c| (c.words, c.usage));
        String::from_utf8(usage(listed, &args.words)).expect("text")
    }

    #[test]
    fn help_lists_what_begins_alike() {
        let all = text(&["help"]);
        let listed: Vec<&str> = all.lines().skip(1).take(3).map(str::trim).collect();
        assert_eq!(listed, ["clear counters", "show info", "show stat"]);
        assert!(!text(&["help", "show"]).contains("clear"));
    }

    #[test]
    fn a_word_of_any_bytes_is_said_as_it_came() {
        let words = vec![b"\xe9\x01".to_vec()];
        let listed = TABLE.iter().map(|c| (c.words, c.usage));
        let said = usage(listed, &words);
        assert!(said.starts_with(b"Unknown command: '\xe9\x01', but maybe"));
    }

    #[test]
    fn a_word_close_to_another_is_suggested() {
        let out = text(&["show", "stats"]);
        assert!(
            out.starts_with("Unknown command: 'show', but maybe"),
            "{out}"
        );
        assert!(out.contains("show stat\n"), "{out}");
        assert!(!out.contains("clear"), "{out}");
    }

    #[test]
    fn no_command_is_registered_twice() {
        let mut words: Vec<_> = TABLES
            .iter()
            .flat_map(|t| t.iter())
            .map(|c| c.words)
            .collect();
        let all = words.len();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), all);
    }
}
