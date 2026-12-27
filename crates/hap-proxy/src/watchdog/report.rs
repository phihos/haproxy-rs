//! What is written of a blocked thread. C dumps the call trace of its stack
//! and the task it runs; neither can be had of a thread from another one.
//! C: debug.c: ha_stuck_warning, ha_panic, ha_thread_dump_one

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};

use hap_core::{features, version};

use super::{Lua, Slot, cpu_nanos};
use crate::runtime::Shared;

/// `TAINTED_PANIC`, `TAINTED_LUA_STUCK`, `TAINTED_LUA_STUCK_SHARED`,
/// `TAINTED_WARN_BLOCKED_TRAFFIC`
const PANIC: u32 = 0x200;
const LUA_STUCK: u32 = 0x400;
const LUA_STUCK_SHARED: u32 = 0x800;
const BLOCKED: u32 = 0x2000;

/// `BlockedTrafficWarnings`
static WARNINGS: AtomicU32 = AtomicU32::new(0);

pub(crate) fn blocked_warnings() -> u32 {
    WARNINGS.load(Ordering::Relaxed)
}

/// Writes to standard error without the lock a stuck thread may hold, and does
/// without it if that is gone.
fn say(text: &str) {
    let mut left = text.as_bytes();
    while !left.is_empty() {
        match nix::unistd::write(std::io::stderr(), left) {
            Ok(0) => return,
            Ok(n) => left = &left[n..],
            Err(nix::errno::Errno::EINTR) => {}
            Err(_) => return,
        }
    }
}

/// What a thread was doing, as the dump of it shows.
struct Doing {
    lua: u8,
    command: bool,
}

/// The lines of one thread, marked if it is the one which is blocked (`*`) and
/// if it counts as stuck (`>`).
fn dump(out: &mut String, shared: &Shared, index: usize, marks: (bool, bool), since: u64) {
    let watched = shared.watch.threads.lock();
    let thread = watched.iter().find(|w| w.slot.index == index);
    let doing = thread.map_or(
        Doing {
            lua: 0,
            command: false,
        },
        |w| Doing {
            lua: w.slot.lua.load(Ordering::Relaxed),
            command: w.slot.command.load(Ordering::Relaxed),
        },
    );
    if doing.lua == Lua::Stream as u8 {
        let shared_state = thread.is_some_and(|w| w.slot.lua_shared.load(Ordering::Relaxed));
        let mark = if shared_state {
            LUA_STUCK | LUA_STUCK_SHARED
        } else {
            LUA_STUCK
        };
        shared.tainted.fetch_or(mark, Ordering::Relaxed);
    }
    drop(watched);

    let Some(activity) = shared.activity.get(index) else {
        return;
    };
    let group = shared.idle.get(index).map_or(0, |(group, _)| *group);
    let local = 1 + shared
        .idle
        .iter()
        .take(index)
        .filter(|(at, _)| *at == group)
        .count();
    let tid = activity.tid.load(Ordering::Relaxed);
    let now = cpu_nanos(tid);
    let stuck = marks.1;
    let _ = write!(
        out,
        "{}{}Thread {:<2}: id=0x{tid:x} act=0 glob=0 wq=0 rq=0 tl=0 tlsz=0 rqsz=0\n     \
         {:2}/{local:<2}   loops={} ctxsw=0 stuck={} prof=0 harmless=0 isolated=0 locks=0\n             \
         cpu_ns: poll={since} now={now} diff={}\n",
        if marks.0 { '*' } else { ' ' },
        if stuck { '>' } else { ' ' },
        index + 1,
        group + 1,
        activity.loops.load(Ordering::Relaxed),
        u8::from(stuck),
        now.saturating_sub(since),
    );
    if doing.command {
        out.push_str("             exec_ctx: applet '<CLI>'\n");
    }
    out.push_str("             curr_task=0\n");
    if doing.lua == Lua::Stream as u8 {
        out.push_str("             Current executing Lua from a stream analyser -- \n");
    } else if doing.lua == Lua::Task as u8 {
        out.push_str("             Current executing a Lua task -- \n");
    }
}

/// The hint a script which blocks gets.
fn lua_note(out: &mut String, shared: &Shared) {
    let tainted = shared.tainted.load(Ordering::Relaxed);
    if tainted & LUA_STUCK_SHARED != 0 && shared.threads > 1 {
        out.push_str(
            "### Note: at least one thread was stuck in a Lua context loaded using the\n\
             \x20         'lua-load' directive, which is known for causing heavy contention\n\
             \x20         when used with threads. Please consider using 'lua-load-per-thread'\n\
             \x20         instead if your code is safe to run in parallel on multiple threads.\n",
        );
    } else if tainted & LUA_STUCK != 0 {
        out.push_str(
            "### Note: at least one thread was stuck in a Lua context in a way that suggests\n\
             \x20         heavy processing inside a dependency or a long loop that can't yield.\n\
             \x20         Please make sure any external code you may rely on is safe for use in\n\
             \x20         an event-driven engine.\n",
        );
    }
}

/// `ha_stuck_warning()`
pub(super) fn warn(shared: &Shared, slot: &Slot, since: u64, now: u64, stuck: bool) {
    shared.tainted.fetch_or(BLOCKED, Ordering::Relaxed);
    WARNINGS.fetch_add(1, Ordering::Relaxed);
    let thread = slot.index + 1;
    let blocked = now.saturating_sub(since) / 1_000_000;
    let streams = slot.streams.load(Ordering::Relaxed);
    let mut out = format!(
        "\nWARNING! thread {thread} has stopped processing traffic for {blocked} milliseconds\n\
         \x20   with {streams} streams currently blocked, prevented from making any progress.\n\
         \x20   While this may occasionally happen with inefficient configurations\n\
         \x20   involving excess of regular expressions, map_reg, or heavy Lua processing,\n\
         \x20   this must remain exceptional because the system's stability is now at risk.\n\
         \x20   Timers in logs may be reported incorrectly, spurious timeouts may happen,\n\
         \x20   some incoming connections may silently be dropped, health checks may\n\
         \x20   randomly fail, and accesses to the CLI may block the whole process. The\n\
         \x20   blocking delay before emitting this warning may be adjusted via the global\n\
         \x20   'warn-blocked-traffic-after' directive. Please check the trace below for\n\
         \x20   any clues about configuration elements that need to be corrected:\n\n"
    );
    dump(&mut out, shared, slot.index, (true, stuck), since);
    lua_note(&mut out, shared);
    let _ = writeln!(
        out,
        " => Trying to gracefully recover now (pid {}).",
        std::process::id()
    );
    say(&out);
}

/// What the start has read of the machine, as `ha_panic()` shows it.
fn system(shared: &Shared) -> String {
    let report = &shared.developer;
    let head = String::from_utf8_lossy(&report.head);
    let value = |name: &str| {
        head.lines().find_map(|line| {
            line.strip_prefix("  ")?
                .strip_prefix(name)?
                .strip_prefix(": ")
        })
    };
    let mut out = String::from("\nOperating system info:\n");
    for name in ["virtual machine", "container"] {
        if let Some(value) = value(name) {
            let _ = writeln!(out, "  {name}: {value}");
        }
    }
    let kernel: Vec<&str> = ["OS name", "OS release", "OS version", "OS architecture"]
        .map(|name| value(name).unwrap_or_default())
        .into();
    if kernel.iter().any(|part| !part.is_empty()) {
        let _ = writeln!(out, "  kernel: {}", kernel.join(" "));
    }
    if !report.distro.is_empty() {
        let distro = String::from_utf8_lossy(&report.distro);
        let _ = writeln!(out, "  userland: {distro}");
    }
    out.push('\n');
    out
}

/// `ha_panic()`: says all that is known of every thread and ends the process
/// with `SIGABRT`.
pub(crate) fn panic_now(shared: &Shared, caller: usize, stuck: Option<u64>) -> ! {
    shared.tainted.fetch_or(PANIC, Ordering::Relaxed);
    say(&format!(
        "\nPANIC! Thread {} is about to kill the process (pid {}).\n\
         \nHAProxy info:\n  version: {}\n  features: {}\n{}",
        caller + 1,
        std::process::id(),
        version::version(),
        features::list(),
        system(shared),
    ));
    for index in 0..shared.activity.len() {
        let mut out = String::new();
        let marks = (index == caller, index == caller && stuck.is_some());
        let tid = shared
            .activity
            .get(index)
            .map_or(0, |a| a.tid.load(Ordering::Relaxed));
        let since = stuck.filter(|_| index == caller);
        let since = since.unwrap_or_else(|| cpu_nanos(tid));
        dump(&mut out, shared, index, marks, since);
        say(&out);
    }
    let mut out = String::new();
    lua_note(&mut out, shared);
    out.push_str(
        "\n\
         Hint: when reporting this bug to developers, please check if a core file was\n\
         \x20     produced, open it with 'gdb', issue 't a a bt full', check that the\n\
         \x20     output does not contain sensitive data, then join it with the bug report.\n\
         \x20     For more info, please see https://github.com/haproxy/haproxy/issues/2374\n",
    );
    say(&out);
    std::process::abort();
}
