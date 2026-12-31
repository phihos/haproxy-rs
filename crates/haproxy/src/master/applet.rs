//! The commands the master runs itself: those of the CLI which make sense
//! without proxies, and those of the processes and reloads.
//! C: cli.c, mworker.c: the commands with `ACCESS_MASTER`

use std::time::Duration;

use hap_config::bind::AccessLevel;
use hap_proxy::command_line::{Command, Input, Parsed, listed, usage, words};
use hap_proxy::debug_mode::{self, Listing, Session};
use tokio::time::sleep;

use super::Master;
use super::procs::Proc;

/// `_loadstatus` looks again this often while a worker starts.
const LOAD_WAIT: Duration = Duration::from_millis(50);

/// The commands in the order C registers them in, with their lines in `help`.
pub(crate) const COMMANDS: &[(&[&str], &str)] = &[
    (&["help"], ""),
    (
        &["echo"],
        "echo <text>                             : print text to the output",
    ),
    (&["prompt"], ""),
    (&["quit"], ""),
    (&["expert-mode"], ""),
    (&["experimental-mode"], ""),
    (&["mcli-debug-mode"], ""),
    (
        &["show", "env"],
        "show env [var]                          : dump environment variables known to the process",
    ),
    (
        &["show", "cli", "sockets"],
        "show cli sockets                        : dump list of cli sockets",
    ),
    (
        &["show", "cli", "level"],
        "show cli level                          : display the level of the current CLI session",
    ),
    (
        &["show", "version"],
        "show version                            : show version of the current process",
    ),
    (
        &["operator"],
        "operator                                : lower the level of the current CLI session to \
         operator",
    ),
    (
        &["user"],
        "user                                    : lower the level of the current CLI session to \
         user",
    ),
    (&["_send_status"], ""),
    (
        &["show", "startup-logs"],
        "show startup-logs                       : report logs emitted during HAProxy startup",
    ),
    (
        &["@<relative pid>"],
        "@<relative pid>                         : send a command to the <relative pid> process",
    ),
    (
        &["@!<pid>"],
        "@!<pid>                                 : send a command to the <pid> process",
    ),
    (
        &["@master"],
        "@master                                 : send a command to the master process",
    ),
    (
        &["show", "proc"],
        "show proc                               : show processes status",
    ),
    (
        &["reload"],
        "reload                                  : achieve a soft-reload (-sf) of haproxy",
    ),
    (
        &["hard-reload"],
        "hard-reload                             : achieve a hard-reload (-st) of haproxy",
    ),
    (&["_loadstatus"], ""),
];

/// What the session has to do besides sending the output.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub output: Vec<u8>,
    /// Nothing more is read.
    pub close: bool,
    /// The client is to be handed to the next master, which `true` makes a
    /// hard reload. What follows in the line is not run.
    pub reload: Option<bool>,
    /// `_send_status` has arrived: whom the request came from is no longer
    /// listened to.
    pub ready: bool,
}

/// The state of one client of the master's commands (`struct appctx`).
pub struct Applet {
    input: Input,
    level: AccessLevel,
    /// The level of the line which accepted the client.
    line_level: AccessLevel,
    expert: bool,
    experimental: bool,
    debug: bool,
    prompt: bool,
    interactive: bool,
    timed: bool,
    /// The number of the client which asks.
    pub asker: u64,
    /// What the commands of a worker are run with, made for the first.
    worker: Option<Session>,
}

impl Applet {
    pub fn new(level: AccessLevel, bufsize: usize, max_payload: usize) -> Applet {
        Applet {
            input: Input::new(bufsize, max_payload),
            level,
            line_level: level,
            expert: false,
            experimental: false,
            debug: false,
            prompt: false,
            interactive: false,
            timed: false,
            worker: None,
            asker: 0,
        }
    }

    /// Runs the lines of `data` which are complete.
    pub async fn feed(&mut self, master: &Master, data: &mut Vec<u8>) -> Outcome {
        let mut outcome = Outcome::default();
        while !outcome.close && outcome.reload.is_none() {
            let mut rest = &data[..];
            let parsed = self.input.parse(&mut rest);
            let taken = data.len() - rest.len();
            data.drain(..taken);
            let line = match parsed {
                Parsed::More => break,
                Parsed::Line(line) => line,
                Parsed::Error(message) => {
                    outcome.output.extend_from_slice(message.as_bytes());
                    outcome.close = true;
                    break;
                }
            };
            for command in line.commands() {
                let last = command.last;
                let line_feed = self.run(master, &command, &mut outcome).await;
                if outcome.close || outcome.reload.is_some() {
                    break;
                }
                if self.prompt {
                    outcome
                        .output
                        .extend_from_slice(if last { b"\n> " } else { b"\n" });
                } else if line_feed {
                    outcome.output.push(b'\n');
                }
            }
            if !self.interactive {
                outcome.close = true;
            }
        }
        outcome
    }

    fn require(&self, level: AccessLevel, out: &mut Vec<u8>) -> bool {
        let rank = |level| match level {
            AccessLevel::User => 1,
            AccessLevel::Operator => 2,
            AccessLevel::Admin => 3,
        };
        let allowed = rank(self.level) >= rank(level);
        if !allowed {
            out.extend_from_slice(b"Permission denied\n");
        }
        allowed
    }

    /// Runs one command. False if no line feed ends its answer.
    async fn run(&mut self, master: &Master, line: &Command<'_>, outcome: &mut Outcome) -> bool {
        let line_level = self.line_level;
        let out = &mut outcome.output;
        let Some(words) = words(line.text) else {
            out.extend_from_slice(
                format!(
                    "Too many arguments. Commands must have at most {} arguments.\n",
                    hap_proxy::command_line::MAX_ARGS
                )
                .as_bytes(),
            );
            return true;
        };
        let word = |at: usize| words.get(at).map_or(&[][..], Vec::as_slice);
        if word(0).is_empty() {
            return true;
        }
        let found = COMMANDS.iter().find(|(names, _)| {
            names
                .iter()
                .enumerate()
                .all(|(at, name)| word(at) == name.as_bytes())
        });
        let Some((names, _)) = found else {
            if self.debug && debug_mode::knows(&words) {
                let (connections, requests) = master.counted();
                let clients = master.connected();
                master.debug_state().counted(connections, requests, clients);
                // What C lists here are the master's own clients.
                let listing = match words.iter().map(Vec::as_slice).collect::<Vec<_>>()[..] {
                    [b"show", b"sess"] => Some(Listing::Sessions),
                    [b"show", b"sess", b"all"] => Some(Listing::Full),
                    // One of them, by what it is listed as.
                    [b"show", b"sess", id] => Listing::one(id),
                    [b"show", b"fd"] => Some(Listing::Descriptors),
                    _ => None,
                };
                if let Some(what) = listing
                    && self.level != AccessLevel::User
                {
                    master.listing(what, self.asker, out);
                    return true;
                }
                let session = self
                    .worker
                    .get_or_insert_with(|| Session::new(master.debug_state(), line_level));
                return session
                    .run(self.level, self.expert, self.experimental, line, out)
                    .await;
            }
            self.usage(&words, out);
            return true;
        };
        match *names {
            ["help"] => self.usage(&words, out),
            ["echo"] => {
                let given: Vec<&[u8]> = (1..).map(word).take_while(|w| !w.is_empty()).collect();
                out.extend(given.join(&b' '));
                out.push(b'\n');
            }
            // Only the master's own `prompt` reaches here, over `@@`.
            ["prompt"] => self.set_prompt(&words, out),
            ["quit"] => outcome.close = true,
            ["expert-mode"] | ["experimental-mode"] | ["mcli-debug-mode"] => {
                let silent = !word(1).is_empty() && word(2) == b"-";
                if !self.require(AccessLevel::Admin, out) {
                    return !silent;
                }
                let flag = match names[0] {
                    "expert-mode" => &mut self.expert,
                    "experimental-mode" => &mut self.experimental,
                    _ => &mut self.debug,
                };
                if word(1).is_empty() {
                    let state = if *flag { "ON" } else { "OFF" };
                    out.extend(format!("{} is {state}\n", names[0]).into_bytes());
                } else {
                    *flag = word(1) == b"on";
                }
                return !silent;
            }
            ["operator"] | ["user"] => {
                let silent = word(1) == b"-";
                let level = if names[0] == "operator" {
                    AccessLevel::Operator
                } else {
                    AccessLevel::User
                };
                if self.require(level, out) {
                    self.level = level;
                }
                (self.expert, self.experimental) = (false, false);
                return !silent;
            }
            ["show", "env"] => {
                if !self.require(AccessLevel::Operator, out) {
                    return true;
                }
                let wanted = word(2);
                let mut found = false;
                for (name, value) in master.env.entries() {
                    if wanted.is_empty() || name == wanted {
                        out.extend([name, b"=", value, b"\n"].concat());
                        found = true;
                        if !wanted.is_empty() {
                            break;
                        }
                    }
                }
                if !found && !wanted.is_empty() {
                    out.extend_from_slice(b"Variable not found\n");
                }
            }
            // The master has no `stats socket`.
            ["show", "cli", "sockets"] => {}
            ["show", "cli", "level"] => out.extend_from_slice(match self.level {
                AccessLevel::Admin => b"admin\n",
                AccessLevel::Operator => b"operator\n",
                AccessLevel::User => b"user\n",
            }),
            ["show", "version"] => {
                out.extend(format!("{}\n", hap_core::version::version()).into_bytes());
            }
            ["_send_status"] => {
                let pid = hap_core::number::atol(word(2));
                master.worker_ready(pid as i32);
                outcome.ready = true;
            }
            ["show", "startup-logs"] => {
                if self.require(AccessLevel::Operator, out) {
                    master.startup_logs(out);
                }
            }
            ["show", "proc"] => {
                if !self.require(AccessLevel::Operator, out) {
                    return true;
                }
                let debug = word(2) == b"debug";
                if !debug && !word(2).is_empty() {
                    out.extend_from_slice(b"'show proc' only supports 'debug' as argument\n");
                    return true;
                }
                show_proc(&master.procs.borrow(), super::now(), debug, out);
            }
            ["reload"] | ["hard-reload"] => {
                if !self.require(AccessLevel::Operator, out) {
                    return true;
                }
                if master.starting() {
                    out.extend_from_slice(b"Success=0\n--\nAnother reload is still in progress.\n");
                } else {
                    outcome.reload = Some(names[0] == "hard-reload");
                }
            }
            ["_loadstatus"] => {
                if !self.require(AccessLevel::Operator, out) {
                    return true;
                }
                while master.starting() {
                    sleep(LOAD_WAIT).await;
                }
                out.extend_from_slice(if master.loaded() {
                    b"Success=1\n"
                } else {
                    b"Success=0\n"
                });
                let mut logs = Vec::new();
                master.startup_logs(&mut logs);
                if !logs.is_empty() {
                    out.extend_from_slice(b"--\n");
                    out.extend(logs);
                }
            }
            // A prefix written as `help` lists it, which only `@@ ` brings here.
            ["@!<pid>"] | ["@master"] => {}
            _ => self.usage(&words, out),
        }
        true
    }

    /// The list of the master's commands, with `mcli-debug-mode on` also
    /// those of a worker which the modes of the client show.
    fn usage(&self, words: &[Vec<u8>], out: &mut Vec<u8>) {
        if !self.debug {
            return out.extend(usage(COMMANDS.iter().copied(), words));
        }
        let worker: Vec<(&[&str], &str)> = listed()
            .filter(|c| (self.expert || !c.expert) && (self.experimental || !c.experimental))
            .filter(|c| COMMANDS.iter().all(|(names, _)| *names != c.words))
            .map(|c| (c.words, c.usage))
            .collect();
        let all = COMMANDS.iter().copied().chain(worker.iter().copied());
        out.extend(usage(all, words));
    }

    /// `prompt` as the CLI takes it, which also has `n` and `help`.
    fn set_prompt(&mut self, words: &[Vec<u8>], out: &mut Vec<u8>) {
        const USAGE: &[u8] = b"Usage: prompt [help | n | i | p | timed]*\n\
Changes the default prompt and interactive mode. Available options:\n\
\x20 help    display this help\n\
\x20 n       set to single-command mode (no prompt, single command)\n\
\x20 i       set to interactive mode only (no prompt, multi-command)\n\
\x20 p       set to prompt+interactive mode (prompt + multi-command)\n\
\x20 timed   toggle displaying the current date in the prompt\n\
Without any argument, toggles between n/i->p, p->n.\n";
        let (mut mode, mut timed) = (None, false);
        for word in words.iter().skip(1).take_while(|w| !w.is_empty()) {
            match &word[..] {
                b"n" => mode = Some((false, false)),
                b"i" => mode = Some((false, true)),
                b"p" => mode = Some((true, true)),
                b"timed" => timed = true,
                _ => return out.extend_from_slice(USAGE),
            }
        }
        if timed {
            (self.prompt, self.interactive) = (false, false);
            self.timed = !self.timed;
            mode = mode.or(Some((true, true)));
        }
        let toggled = !(self.prompt && self.interactive);
        (self.prompt, self.interactive) = mode.unwrap_or((toggled, toggled));
    }
}

/// `0d00h00m00s`
fn uptime(started: i64, now: i64) -> String {
    let up = (now - started).max(0);
    format!(
        "{}d{:02}h{:02}m{:02}s",
        up / 86_400,
        up % 86_400 / 3600,
        up % 3600 / 60,
        up % 60
    )
}

/// `cli_io_handler_show_proc()`
fn show_proc(procs: &[Proc], now: i64, debug: bool, out: &mut Vec<u8>) {
    let mut row = |columns: [&str; 5], ipc: [String; 2]| {
        let [pid, kind, reloads, up, version] = columns;
        out.extend(
            format!("{pid:<15} {kind:<15} {reloads:<15} {up:<15} {version:<15}").into_bytes(),
        );
        if debug {
            out.extend(format!("\t\t {:<15} {:<15}", ipc[0], ipc[1]).into_bytes());
        }
        out.push(b'\n');
    };
    let ipc = |p: &Proc| p.ipc.map(|fd| fd.to_string());
    // C prints the `#` in front of the first column.
    let title = format!("#{:<14}", "<PID>");
    row(
        [&title, "<type>", "<reloads>", "<uptime>", "<version>"],
        ["<ipc_fd[0]>".into(), "<ipc_fd[1]>".into()],
    );
    if let Some(master) = super::procs::own(procs) {
        row(
            [
                &std::process::id().to_string(),
                "master",
                &format!("{} [failed: {}]", master.reloads, master.failed_reloads),
                &uptime(master.started, now),
                hap_core::version::version(),
            ],
            ipc(master),
        );
    }
    let workers = |leaving| {
        procs
            .iter()
            .filter(move |p| p.is_worker() && p.leaving == leaving)
    };
    let mut titles = [Some("# workers\n"), None];
    if workers(true).next().is_some() {
        titles[1] = Some("# old workers\n");
    }
    for (leaving, title) in [false, true].into_iter().zip(titles) {
        let Some(title) = title else {
            continue;
        };
        out.extend_from_slice(title.as_bytes());
        for p in workers(leaving) {
            let line = format!(
                "{:<15} {:<15} {:<15} {:<15} {:<15}",
                p.pid,
                "worker",
                p.reloads,
                uptime(p.started, now),
                String::from_utf8_lossy(&p.version)
            );
            out.extend(line.into_bytes());
            if debug {
                out.extend(format!("\t\t {:<15} {:<15}", p.ipc[0], p.ipc[1]).into_bytes());
            }
            out.push(b'\n');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::procs::Kind;
    use super::*;

    #[test]
    fn show_proc_lists_workers_of_both_generations() {
        let mut master = Proc::new(Kind::Master, 1, 0);
        master.own = true;
        let worker = |pid, leaving| {
            let mut p = Proc::new(Kind::Worker, pid, 100);
            p.leaving = leaving;
            p.version = b"v".to_vec();
            p
        };
        let mut out = Vec::new();
        let procs = [master, worker(2, false), worker(3, true)];
        show_proc(&procs, 90_161, false, &mut out);
        let text = String::from_utf8(out).expect("text");
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("#<PID>          <type>"), "{text}");
        assert!(lines[1].contains("master          0 [failed: 0]   1d01h02m41s"));
        assert_eq!(lines[2], "# workers");
        assert!(
            lines[3].starts_with("2               worker          0               1d01h01m01s")
        );
        assert_eq!(lines[4], "# old workers");
        assert!(lines[5].starts_with("3 "));
    }
}
