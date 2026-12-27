//! `debug dev`, `debug counters` and `show libs`. What ends or blocks the
//! process in C does so here.
//! C: debug.c

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use hap_config::bind::AccessLevel;
use hap_core::anon::hash_word;
use hap_core::number::{atol, strtoul};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use self::watchdog::{Watchdog, panic_now, say};
use crate::cli::command::{Answer, Args, Client, Reply, error, info};
use crate::runtime::current_thread;

mod memory;
mod orphans;
mod threads;
mod watchdog;

pub(in crate::cli) use memory::{hex, stream, sym, task};
pub(in crate::cli) use orphans::fd;
pub(crate) use threads::register as register_thread;
pub(crate) use watchdog::blocked_warnings;

/// `atoi()`
fn atoi(text: &[u8]) -> i32 {
    atol(text) as i32
}

/// `strtoul()` with base 0, without its end pointer.
fn c_strtoul(text: &[u8]) -> u64 {
    match strtoul(text) {
        Some((value, _)) => value,
        None if text.first().is_some_and(u8::is_ascii_digit) => u64::MAX,
        None => 0,
    }
}

/// `cli_has_level(appctx, ACCESS_LVL_ADMIN)`
fn admin(client: &Client) -> Result<(), Reply> {
    client.require(AccessLevel::Admin)
}

/// `debug_commands_issued`
fn count(client: &Client) {
    client.shared.debug_commands.fetch_add(1, Ordering::Relaxed);
}

/// `TAINTED_WARN`
const TAINTED_WARN: u32 = 0x10;

/// Where C's `_complain()` says it was, by the line of its debug.c.
const BUG_LINE: u32 = 1145;
const WARN_LINE: u32 = 1158;
const CHECK_LINE: u32 = 1171;

/// The counters of the three conditions these commands meet, in the order
/// C lists them.
static MET: [AtomicU32; 3] = [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
const CHECK: usize = 0;
const WARN: usize = 1;
const BUG: usize = 2;

/// `ABORT_NOW()` and a fatal `BUG_ON()`: an illegal instruction.
fn trap() -> ! {
    let _ = nix::sys::signal::raise(Signal::SIGILL);
    std::process::abort();
}

pub(in crate::cli) fn abort(client: &mut Client, _: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    say(
        "\nABORT at src/debug.c:1184: This was triggered on purpose from the CLI \
         'debug dev abort' command.\n",
    );
    trap();
}

pub(in crate::cli) fn bug(client: &mut Client, _: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    MET[BUG].fetch_add(1, Ordering::Relaxed);
    say(&format!(
        "\nFATAL: bug condition \"one > zero\" matched at src/debug.c:{BUG_LINE}\n\
         This was triggered on purpose from the CLI 'debug dev bug' command.\n"
    ));
    trap();
}

pub(in crate::cli) fn warn(client: &mut Client, _: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    MET[WARN].fetch_add(1, Ordering::Relaxed);
    client
        .shared
        .tainted
        .fetch_or(TAINTED_WARN, Ordering::Relaxed);
    say(&format!(
        "\nWARNING: warn condition \"one > zero\" matched at src/debug.c:{WARN_LINE} \
         (please report to developers)\n\
         This was triggered on purpose from the CLI 'debug dev warn' command.\n"
    ));
    Ok(Reply::Silent)
}

pub(in crate::cli) fn check(client: &mut Client, _: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    // Said the first time only.
    if MET[CHECK].fetch_add(1, Ordering::Relaxed) == 0 {
        client
            .shared
            .tainted
            .fetch_or(TAINTED_WARN, Ordering::Relaxed);
        say(&format!(
            "\nWARNING: check condition \"one > zero\" matched at src/debug.c:{CHECK_LINE} \
             (please report to developers)\n\
             This was triggered on purpose from the CLI 'debug dev check' command.\n"
        ));
    }
    Ok(Reply::Silent)
}

pub(in crate::cli) fn exit(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    std::process::exit(atoi(args.get(3)));
}

pub(in crate::cli) fn panic(client: &mut Client, _: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    panic_now();
}

pub(in crate::cli) fn close(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    let word = args.get(3);
    if word.is_empty() {
        return Err(error(
            "Missing file descriptor number (optionally followed by 'hard').\n",
        ));
    }
    let fd = atoi(word);
    if fd < 0 || client.shared.max_fd.is_some_and(|max| fd >= max) {
        return Err(error("File descriptor out of range.\n"));
    }
    // What C's table holds are its sockets; anything open can be closed
    // `hard`.
    let format = hap_net::describe(fd).map(|d| d.mode & libc::S_IFMT);
    let socket = fd > 2 && format == Some(libc::S_IFSOCK);
    if args.get(4) != b"hard" && !socket {
        return Ok(info("File descriptor was already closed.\n"));
    }
    // What has no type is the runtime's own, without which no thread goes on:
    // C's ends at its next `epoll_ctl()`.
    if format == Some(0) {
        trap();
    }
    // One which is not open is refused, and C says nothing about that.
    let _ = hap_net::close_in_place(fd);
    count(client);
    Ok(Reply::Silent)
}

pub(in crate::cli) fn delay(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    // The argument of `usleep()` has 32 bits: a negative delay is a long one.
    let microseconds = i64::from(atoi(args.get(3))).wrapping_mul(1000) as u32;
    std::thread::sleep(Duration::from_micros(microseconds.into()));
    Ok(Reply::Silent)
}

pub(in crate::cli) fn busy_loop(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    let milliseconds = u64::try_from(atoi(args.get(3))).unwrap_or(0);
    count(client);
    let deadline = Instant::now() + Duration::from_millis(milliseconds);
    let alone = (args.get(4) == b"isolated").then(|| threads::isolate(Duration::from_secs(5)));
    let warned = args.get(4) == b"warn";
    let mut watchdog = Watchdog::new(&client.shared, 1);
    while Instant::now() < deadline {
        if warned {
            watchdog.excuse();
        }
        watchdog.look();
    }
    drop(alone);
    Ok(Reply::Silent)
}

/// The lock the tasks of `debug dev deadlock` take and never give back.
static LOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(in crate::cli) fn deadlock(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    count(client);
    let threads = i64::from(client.shared.threads.max(1));
    // Past the second one on a thread there is nothing to add.
    let tasks = i64::from(atoi(args.get(3))).min(2 * threads);
    for task in (1..=tasks).rev() {
        let Some(thread) = threads::handle((task % threads) as usize) else {
            continue;
        };
        let shared = client.shared.clone();
        thread.spawn(async move {
            if !LOCKED.swap(true, Ordering::SeqCst) {
                return;
            }
            let mut watchdog = Watchdog::new(&shared, 0);
            loop {
                watchdog.look();
                std::hint::spin_loop();
            }
        });
    }
    Ok(Reply::Silent)
}

/// The signals the process takes with `signalfd`, which one raised on a thread
/// would never reach.
const TAKEN: [i32; 6] = [
    Signal::SIGHUP as i32,
    Signal::SIGQUIT as i32,
    Signal::SIGUSR1 as i32,
    Signal::SIGUSR2 as i32,
    Signal::SIGTTIN as i32,
    Signal::SIGTTOU as i32,
];

pub(in crate::cli) fn tkill(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    let thread = atoi(args.get(3));
    if thread < 0 || i64::from(thread) > i64::from(client.shared.threads) {
        return Err(error("Thread number out of range (use 0 for current).\n"));
    }
    let signal = match args.get(4) {
        b"" => Signal::SIGABRT as i32,
        word => atoi(word),
    };
    count(client);
    // Whatever the thread, what a signal does is done to the process.
    match Signal::try_from(signal) {
        Ok(taken) if TAKEN.contains(&signal) => {
            // It is our own process, so this cannot fail.
            let _ = kill(Pid::this(), taken);
        }
        // C's watchdog takes it and finds the thread well.
        Ok(Signal::SIGALRM) => {}
        // The first of these only removes Rust's report of a stack overflow.
        Ok(Signal::SIGSEGV | Signal::SIGBUS) => {
            hap_net::raise(signal);
            hap_net::raise(signal);
        }
        _ => hap_net::raise(signal),
    }
    Ok(Reply::Silent)
}

pub(in crate::cli) fn hash(client: &mut Client, args: &Args<'_>) -> Answer {
    let mut text = hash_word(client.anon_key, args.get(3), "", "");
    text.push(b'\n');
    Ok(info(text))
}

pub(in crate::cli) fn write(client: &mut Client, args: &Args<'_>) -> Answer {
    if args.get(3).is_empty() {
        return Err(error("Missing output size.\n"));
    }
    let len = c_strtoul(args.get(3));
    let size = u64::from(client.shared.global.tune.bufsize);
    if len >= size {
        return Err(error("Output too large, must be <tune.bufsize.\n"));
    }
    count(client);
    let mut out = vec![b'.'; len as usize];
    for at in (64..out.len()).step_by(64) {
        out[at] = b'\n';
    }
    Ok(info(out))
}

/// The most entries one `debug dev sched` makes.
const MOST_SCHEDULED: u64 = 1 << 16;

const SCHED_USAGE: &str = "Usage: debug dev sched {task|tasklet} { <obj> = <value> }*\n\
\x20    <obj>   = {count | tid | inter | print | rt }\n\
\x20    <value> = 64-bit dec/hex integer (0x prefix supported)\n";

/// What `debug dev sched` was asked for.
#[derive(Debug, Default, PartialEq)]
struct Sched {
    count: u64,
    thread: u64,
    inter: u32,
    print: u32,
    ignored: Vec<u8>,
}

/// Reads the settings, `word` giving the words after `task`; the error is what
/// C refuses with.
fn settings<'a>(word: impl Fn(usize) -> &'a [u8], thread: u64) -> Result<Sched, Vec<u8>> {
    let mut asked = Sched {
        thread,
        ..Sched::default()
    };
    for at in (0..).take_while(|&at| !word(at).is_empty()) {
        let setting = word(at);
        let end = setting.iter().position(|c| b"=^+-".contains(c));
        let name = &setting[..end.unwrap_or(setting.len())];
        if !matches!(name, b"count" | b"tid" | b"inter" | b"print" | b"rt") {
            return Err([b"Unsupported setting: '", setting, b"'.\n"].concat());
        }
        // Without an operator C reads on into the next word.
        let value = end.map_or_else(|| word(at + 1), |end| &setting[end + 1..]);
        let (new, used) = hap_core::number::strtol(value, 0);
        if !value.is_empty() && used != value.len() {
            for piece in [
                b"Ignoring unparsable value '",
                value,
                b"' for field '",
                name,
            ] {
                asked.ignored.extend_from_slice(piece);
            }
            asked.ignored.extend_from_slice(b"'.\n");
            continue;
        }
        let new = new as u64;
        match name {
            b"count" => asked.count = new,
            b"tid" => asked.thread = new,
            b"inter" => asked.inter = new as u32,
            b"print" => asked.print = new as u32,
            _ => {}
        }
    }
    Ok(asked)
}

pub(in crate::cli) fn sched(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    let tasks = match args.get(3) {
        b"task" => true,
        b"tasklet" => false,
        _ => return Err(error(SCHED_USAGE)),
    };
    count(client);
    let own = current_thread().index;
    let asked = settings(|at| args.get(4 + at), own as u64).map_err(error)?;
    if asked.count == 0 {
        return Err(error("count must be at least 1.\n"));
    }
    if asked.count > MOST_SCHEDULED {
        return Err(error("Not enough memory"));
    }
    let thread = if (asked.thread as i32) < client.shared.threads as i32 {
        usize::try_from(asked.thread as i32).unwrap_or(own)
    } else {
        own
    };
    let Some(thread) = threads::handle(thread) else {
        return Err(error("Not enough memory"));
    };
    for entry in 0..asked.count {
        let shared = client.shared.clone();
        let every = Duration::from_millis(asked.inter.into());
        let print = tasks && asked.print != 0;
        thread.spawn(async move {
            while !shared.stopping() {
                if print {
                    let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
                        .map_or(Duration::ZERO, Duration::from)
                        .as_nanos();
                    // Standard output gone is nothing to stop for.
                    let _ = std::io::Write::write_all(
                        &mut std::io::stdout(),
                        format!(
                            "task {:#x}: time_ms={}.{}\n",
                            entry + 1,
                            now / 1_000_000,
                            now % 1_000_000
                        )
                        .as_bytes(),
                    );
                }
                // A tasklet has no timer; a task without `inter` runs again
                // at once.
                if tasks && !every.is_zero() {
                    tokio::time::sleep(every).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
        });
    }
    Ok(if asked.ignored.is_empty() {
        Reply::Silent
    } else {
        info(asked.ignored)
    })
}

/// The kinds `debug counters` chooses among, as bits.
mod kind {
    pub const BUG: u32 = 1;
    pub const CHK: u32 = 2;
    pub const CNT: u32 = 4;
    pub const GLT: u32 = 8;
}

/// The listed conditions: C's file and line, kind, function and command.
const SITES: [(u32, u32, &str, &str); 3] = [
    (CHECK_LINE, kind::CHK, "debug_parse_cli_check", "check"),
    (WARN_LINE, kind::BUG, "debug_parse_cli_warn", "warn"),
    (BUG_LINE, kind::BUG, "debug_parse_cli_bug", "bug"),
];

fn counters_text(types: u32, all: bool) -> Vec<u8> {
    let mut lines = String::new();
    for ((line, kind, function, command), met) in SITES.iter().zip(&MET) {
        let met = met.load(Ordering::Relaxed);
        if (types != 0 && types & kind == 0) || (met == 0 && !all) {
            continue;
        }
        let kind = if *kind == kind::CHK { "CHK" } else { "BUG" };
        lines.push_str(&format!(
            "{met:<10} {kind:>3} debug.c:{line} {function}(): \"one > zero\" [This was triggered \
             on purpose from the CLI 'debug dev {command}' command.]\n"
        ));
    }
    if !lines.is_empty() {
        lines.insert_str(
            0,
            "Count     Type Location function(): \"condition\" [comment]\n",
        );
    }
    lines.into_bytes()
}

pub(in crate::cli) fn counters(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let (mut types, mut all, mut action) = (0, false, &b"show"[..]);
    for word in (2..).map(|at| args.get(at)).take_while(|w| !w.is_empty()) {
        match word {
            b"reset" | b"off" | b"on" | b"show" => action = word,
            b"all" => all = true,
            b"bug" => types |= kind::BUG,
            b"chk" => types |= kind::CHK,
            b"cnt" => types |= kind::CNT,
            b"glt" => types |= kind::GLT,
            _ => {
                return Err(error(
                    "Expects an optional action ('reset','show','on','off'), optional types \
                     ('bug','chk','cnt','glt') and optionally 'all' to even dump null counters.\n",
                ));
            }
        }
    }
    if action != b"show" {
        admin(client)?;
    }
    if action == b"reset" {
        for ((_, kind, ..), met) in SITES.iter().zip(&MET) {
            if types == 0 || types & kind != 0 {
                met.store(0, Ordering::Relaxed);
            }
        }
        return Ok(Reply::Silent);
    }
    // There is nothing which `off` and `on` would stop: no `COUNT_IF`.
    Ok(Reply::Output(counters_text(types, all)))
}

pub(in crate::cli) fn show_libs(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let text = hap_net::LOADED_OBJECTS.get().map_or_else(Vec::new, |f| f());
    Ok(if text.is_empty() {
        Reply::Silent
    } else {
        info(text)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(words: &[&str]) -> Result<Sched, String> {
        settings(|at| words.get(at).map_or(&b""[..], |w| w.as_bytes()), 1)
            .map_err(|e| String::from_utf8_lossy(&e).into_owned())
    }

    #[test]
    fn settings_of_sched() {
        let all = asked(&["count=0x10", "tid=0", "inter=5", "print=1", "rt=1"]).unwrap();
        assert_eq!((all.count, all.thread, all.inter, all.print), (16, 0, 5, 1));
        assert_eq!(
            asked(&["count", "2"]),
            Err("Unsupported setting: '2'.\n".into())
        );
        let ignored = asked(&["count=1", "inter=zz"]).unwrap();
        assert_eq!(ignored.count, 1);
        assert_eq!(
            ignored.ignored,
            b"Ignoring unparsable value 'zz' for field 'inter'.\n"
        );
    }

    #[test]
    fn counters_say_nothing_without_a_line() {
        assert_eq!(counters_text(kind::GLT, true), b"");
        let listed = String::from_utf8(counters_text(kind::CHK, true)).unwrap();
        assert!(
            listed.contains(" CHK debug.c:1171 debug_parse_cli_check(): "),
            "{listed}"
        );
    }
}
