//! The commands of debug.c, `debug dev log` and `show dev` of which are
//! here, and the profiling commands.
//! C: debug.c, activity.c

use std::sync::atomic::Ordering;
use std::time::Instant;

use hap_config::bind::AccessLevel;
use hap_config::global::TaskProfiling;
use hap_core::anon::hash_word;

use super::command::{Answer, Args, Client, Command, Reply, Restriction, error, info};
use super::engine::dev;

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["show", "dev"],
        "show dev                                : show debug info for developers",
        show_dev,
    ),
    Command::new(
        &["show", "libs"],
        "show libs                               : show loaded object files and libraries",
        dev::show_libs,
    ),
    Command {
        words: &["debug", "counters"],
        usage: "debug counters [?|all|bug|cnt|chk|glt]* : dump/reset rare event counters",
        restriction: Restriction::None,
        run: dev::counters,
    },
    Command {
        words: &["debug", "dev", "abort"],
        usage: "debug dev abort                         : call ABORT_NOW() and possibly crash",
        restriction: Restriction::Expert,
        run: dev::abort,
    },
    Command {
        words: &["debug", "dev", "bug"],
        usage: "debug dev bug                           : call BUG_ON() and crash",
        restriction: Restriction::Expert,
        run: dev::bug,
    },
    Command {
        words: &["debug", "dev", "check"],
        usage: "debug dev check                         : call CHECK_IF() and possibly crash",
        restriction: Restriction::Expert,
        run: dev::check,
    },
    Command {
        words: &["debug", "dev", "close"],
        usage: "debug dev close  <fd> [hard]            : close this file descriptor",
        restriction: Restriction::Expert,
        run: dev::close,
    },
    Command {
        words: &["debug", "dev", "deadlock"],
        usage: "debug dev deadlock [nbtask]             : deadlock between this number of tasks",
        restriction: Restriction::Expert,
        run: dev::deadlock,
    },
    Command {
        words: &["debug", "dev", "delay"],
        usage: "debug dev delay  [ms]                   : sleep this long",
        restriction: Restriction::Expert,
        run: dev::delay,
    },
    Command {
        words: &["debug", "dev", "fd"],
        usage: "debug dev fd                            : scan for rogue/unhandled FDs",
        restriction: Restriction::Expert,
        run: dev::fd,
    },
    Command {
        words: &["debug", "dev", "exit"],
        usage: "debug dev exit   [code]                 : immediately exit the process",
        restriction: Restriction::Expert,
        run: dev::exit,
    },
    Command {
        words: &["debug", "dev", "hash"],
        usage: "debug dev hash   [msg]                  : return msg hashed if anon is set",
        restriction: Restriction::None,
        run: dev::hash,
    },
    Command {
        words: &["debug", "dev", "hex"],
        usage: "debug dev hex    <addr> [len]           : dump a memory area",
        restriction: Restriction::Expert,
        run: dev::hex,
    },
    Command {
        words: &["debug", "dev", "log"],
        usage: "debug dev log    [msg] ...              : send this msg to global logs",
        restriction: Restriction::Expert,
        run: log,
    },
    Command {
        words: &["debug", "dev", "loop"],
        usage: "debug dev loop   <ms> [isolated|warn]   : loop this long, possibly isolated",
        restriction: Restriction::Expert,
        run: dev::busy_loop,
    },
    Command {
        words: &["debug", "dev", "panic"],
        usage: "debug dev panic                         : immediately trigger a panic",
        restriction: Restriction::Expert,
        run: dev::panic,
    },
    Command {
        words: &["debug", "dev", "sched"],
        usage: "debug dev sched  {task|tasklet} [k=v]*  : stress the scheduler",
        restriction: Restriction::Expert,
        run: dev::sched,
    },
    Command {
        words: &["debug", "dev", "stream"],
        usage: "debug dev stream [k=v]*                 : show/manipulate stream flags",
        restriction: Restriction::Expert,
        run: dev::stream,
    },
    Command {
        words: &["debug", "dev", "sym"],
        usage: "debug dev sym    <addr>                 : resolve symbol address",
        restriction: Restriction::Expert,
        run: dev::sym,
    },
    Command {
        words: &["debug", "dev", "task"],
        usage: "debug dev task <ptr> [wake|expire|kill] : show/wake/expire/kill task/tasklet",
        restriction: Restriction::Expert,
        run: dev::task,
    },
    Command {
        words: &["debug", "dev", "tkill"],
        usage: "debug dev tkill  [thr] [sig]            : send signal to thread",
        restriction: Restriction::Expert,
        run: dev::tkill,
    },
    Command {
        words: &["debug", "dev", "warn"],
        usage: "debug dev warn                          : call WARN_ON() and possibly crash",
        restriction: Restriction::Expert,
        run: dev::warn,
    },
    Command {
        words: &["debug", "dev", "write"],
        usage: "debug dev write  [size]                 : write that many bytes in return",
        restriction: Restriction::Expert,
        run: dev::write,
    },
    Command::new(
        &["set", "profiling"],
        "set profiling <what> {auto|on|off}      : enable/disable resource profiling (tasks,memory)",
        set_profiling,
    ),
    Command::new(
        &["show", "profiling"],
        "show profiling [<what>|<#lines>|<opts>]*: show profiling state (all,status,tasks,memory)",
        show_profiling,
    ),
];

fn show_dev(client: &mut Client, args: &Args<'_>) -> Answer {
    if !args.get(2).is_empty() {
        return Ok(error("This command takes no argument.\n"));
    }
    let report = &client.shared.developer;
    let mut out = report.head.clone();
    for (name, value) in [
        ("node name", &report.node_name),
        ("distro pretty name", &report.distro),
    ] {
        if value.is_empty() {
            continue;
        }
        out.extend_from_slice(format!("  {name}: ").as_bytes());
        out.extend_from_slice(&hash_word(client.anon_key, value, "", ""));
        out.push(b'\n');
    }
    out.extend_from_slice(&report.tail);
    Ok(info(out))
}

/// `LOG_INFO`
const INFO: u8 = 6;

fn log(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let shared = &client.shared;
    shared.debug_commands.fetch_add(1, Ordering::Relaxed);
    let words: Vec<&[u8]> = (3..)
        .map(|at| args.get(at))
        .take_while(|w| !w.is_empty())
        .collect();
    let mut message = words.join(&b' ');
    // C's line is made in a buffer, and `send_log()` cuts trailing line ends.
    message.truncate(shared.global.tune.bufsize as usize - 1);
    message.truncate(shared.logs.size.saturating_sub(1));
    while message.last() == Some(&b'\n') {
        message.pop();
    }
    shared.logs.send_global(INFO, &message, shared.local_time);
    Ok(Reply::Silent)
}

/// `set profiling`, `show profiling`. There are no functions of tasks and no
/// pools to list, so the tables stay empty; the states are those of C, and the
/// streams are timed while tasks are profiled.
#[derive(Debug)]
pub(crate) struct Measured {
    tasks: TaskProfiling,
    since: Option<Instant>,
    until: Option<Instant>,
}

impl Measured {
    pub(crate) fn tasks(&self) -> TaskProfiling {
        self.tasks
    }

    pub(crate) fn new(tasks: TaskProfiling) -> Measured {
        Measured {
            tasks,
            since: None,
            until: None,
        }
    }
}

const WHAT: &str = "Expects a combination of either 'on', 'auto', 'off', 'lock', 'no-lock', \
                    'memory' or 'no-memory'.\n";

fn set_profiling(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    match args.get(2) {
        b"memory" => return Ok(error("Memory profiling not compiled in.\n")),
        b"tasks" => {}
        _ => return Ok(error("Expects either 'tasks' or 'memory'.\n")),
    }
    let mut at = 3;
    while !args.get(at).is_empty() {
        let mut measured = client.shared.profiling.lock();
        match args.get(at) {
            b"on" => {
                measured.tasks = TaskProfiling::On;
                (measured.since, measured.until) = (Some(Instant::now()), None);
            }
            b"auto" => {
                // It is never found busy enough to be on.
                measured.tasks = TaskProfiling::Auto;
                (measured.since, measured.until) = (Some(Instant::now()), None);
            }
            b"off" => {
                measured.tasks = TaskProfiling::Off;
                measured.until = measured.since.map(|_| Instant::now());
            }
            // What they add has nothing to be measured on.
            b"lock" | b"no-lock" | b"memory" | b"no-memory" => {}
            _ => break,
        }
        at += 1;
    }
    let on = client.shared.profiling.lock().tasks() == TaskProfiling::On;
    client.shared.profiled.store(on, Ordering::Relaxed);
    if at == 3 || !args.get(at).is_empty() {
        return Ok(error(WHAT));
    }
    Ok(Reply::Silent)
}

fn show_profiling(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    // What is shown: 0 all, 4 the state, 5 the tasks, 6 the memory.
    let mut step = 0;
    for word in (2..).map(|at| args.get(at)).take_while(|w| !w.is_empty()) {
        match word {
            b"all" => step = 0,
            b"status" => step = 4,
            b"tasks" => step = 5,
            b"memory" => step = 6,
            b"byaddr" | b"bytime" | b"byctx" | b"aggr" => {}
            _ if word[0].is_ascii_digit() => {}
            _ => {
                return Ok(error(
                    "Expects either 'all', 'status', 'tasks', 'memory', 'byaddr', 'bytime', \
                     'byctx', 'aggr' or a max number of output lines.\n",
                ));
            }
        }
    }
    let measured = client.shared.profiling.lock();
    let mut out = String::new();
    if step == 0 || step == 4 {
        let tasks = match measured.tasks {
            TaskProfiling::On => "on",
            TaskProfiling::Auto => "auto-off",
            TaskProfiling::Off => "off",
        };
        out.push_str(&format!(
            "Per-task CPU profiling              : {tasks:<8}      # set profiling tasks \
             {{on|auto|off}}\nMemory usage profiling              : off           \
             # set profiling memory {{on|off}}\n"
        ));
    }
    if step == 0 || step == 5 {
        let now = Instant::now();
        let seconds = |from: Instant, to: Instant| to.duration_since(from).as_secs_f64();
        let over = measured
            .since
            .map_or(0.0, |s| seconds(s, measured.until.unwrap_or(now)));
        let ago = measured.until.map_or(0.0, |u| seconds(u, now));
        out.push_str(&format!(
            "Tasks activity over {over:.3} sec till {ago:.3} sec ago:\n  function              \
             \x20       calls   cpu_tot   cpu_avg   lkw_avg   lkd_avg   mem_avg   lat_avg\n"
        ));
    }
    Ok(Reply::Output(out.into_bytes()))
}
