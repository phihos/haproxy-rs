//! What is written of a thread: by `show threads`, of a blocked one and at
//! a panic. The calls it is in are asked of the thread itself; their names are
//! ours. Of the stream it is at, it says what `show sess all` does.
//! C: debug.c: ha_thread_dump_one, ha_task_dump, ha_stuck_warning, ha_panic

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use hap_config::global::TaskProfiling;
use hap_core::{features, version};
use hap_net::stack;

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

/// How long a thread has to say what it is in.
const PATIENCE: Duration = Duration::from_secs(1);
const SCRIPT_PATIENCE: Duration = Duration::from_millis(200);

/// The calls of the script a thread runs, which it says at the next count of
/// its instructions; nothing of one which is in a function of the library.
fn script_calls(slot: &Slot) -> Option<String> {
    slot.script.lock().take();
    slot.ask_script.store(true, Ordering::Relaxed);
    let limit = Instant::now() + SCRIPT_PATIENCE;
    loop {
        if let Some(calls) = slot.script.lock().take() {
            return Some(calls);
        }
        if Instant::now() >= limit {
            slot.ask_script.store(false, Ordering::Relaxed);
            return None;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// The calls a thread is in, as `ha_dump_backtrace()` writes them.
fn trace(out: &mut String, addresses: &[u64]) {
    if addresses.is_empty() {
        return;
    }
    let _ = writeln!(out, "             call trace({}):", addresses.len());
    for frame in stack::describe(addresses) {
        let address = format!("{:#x}", frame.address);
        let _ = write!(out, "             | {address:>14} <");
        for (at, byte) in frame.before.iter().enumerate() {
            let space = if at == 0 { "" } else { " " };
            let _ = match byte {
                Some(byte) => write!(out, "{space}{byte:02x}"),
                None => write!(out, "{space}--"),
            };
        }
        let _ = write!(out, "]: {}", frame.symbol);
        if let Some(callee) = &frame.callee {
            let _ = write!(out, " > {callee}");
        }
        out.push('\n');
    }
}

/// The lines of one thread, marked if it is the one which asks or is blocked
/// (`*`). It has run since `since` of its processor time, or else since it was
/// last seen to wait or go on.
fn dump(out: &mut String, shared: &Shared, index: usize, mine: bool, since: Option<u64>) {
    let watched = shared.watch.threads.lock();
    let thread = watched.iter().find(|w| w.slot.index == index);
    let slot = thread.map(|w| w.slot.clone()).unwrap_or_default();
    let stack = thread.map(|w| w.stack.clone());
    // What others have queued for it, the watching thread's own question
    // aside (C: `rqueue_shared`, which also makes a thread `act`ive).
    let queued = u8::from(thread.is_some_and(|w| {
        let asked = w.probe != 0 && slot.probed.load(Ordering::Relaxed) != w.probe;
        w.runtime.metrics().global_queue_depth() > usize::from(asked)
    }));
    drop(watched);
    let lua = slot.lua.load(Ordering::Relaxed);
    if lua == Lua::Stream as u8 {
        let mark = if slot.lua_shared.load(Ordering::Relaxed) {
            LUA_STUCK | LUA_STUCK_SHARED
        } else {
            LUA_STUCK
        };
        shared.tainted.fetch_or(mark, Ordering::Relaxed);
    }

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
    let since = since.unwrap_or_else(|| slot.seen.load(Ordering::Relaxed));
    let parked = slot.parked.load(Ordering::Relaxed);
    let stuck = slot.stuck.load(Ordering::Relaxed);
    let _ = write!(
        out,
        "{}{}Thread {:<2}: id=0x{tid:x} act={queued} glob={queued} wq=0 rq=0 tl=0 tlsz=0 rqsz=0\n     \
         {:2}/{local:<2}   loops={} ctxsw={} stuck={} prof={} harmless={} isolated=0 \
         locks=0\n             cpu_ns: poll={since} now={now} diff={}\n",
        if mine { '*' } else { ' ' },
        if stuck { '>' } else { ' ' },
        index + 1,
        group + 1,
        activity.loops.load(Ordering::Relaxed),
        slot.polls.load(Ordering::Relaxed),
        u8::from(stuck),
        u8::from(shared.profiling.lock().tasks() == TaskProfiling::On),
        u8::from(parked),
        now.saturating_sub(since),
    );
    let action = (lua == Lua::Stream as u8)
        .then(|| crate::lua::running_action(index))
        .flatten();
    if let Some((name, ..)) = &action {
        let _ = writeln!(
            out,
            "             exec_ctx: act kwl starting with 'lua.{name}'"
        );
    }
    // Where C's list of the command was registered.
    match usize::from(slot.command.load(Ordering::Relaxed)) {
        0 => {}
        1 => out.push_str("             exec_ctx: applet '<CLI>'\n"),
        code => {
            if let Some((place, _)) = crate::cli::registered::REGISTERED.get(code - 2) {
                let _ = writeln!(out, "             exec_ctx: ctx registered at {place}");
            }
        }
    }
    let stream = slot.stream.load(Ordering::Relaxed);
    let stream = (stream != 0)
        .then(|| crate::cli::sessions::of_thread(shared, stream, "             "))
        .flatten();
    match slot.running.get() {
        Some((task, name)) => {
            // A task which is no stream's counts no calls of its own.
            let (calls, context) = match &stream {
                Some((calls, _)) => (*calls, slot.stream.load(Ordering::Relaxed)),
                None => (1, task),
            };
            let _ = writeln!(
                out,
                "             curr_task={task:#x} (task) calls={calls} last=0"
            );
            let _ = writeln!(out, "               fct={name} ctx={context:#x}");
        }
        None => out.push_str("             curr_task=0\n"),
    }
    if let Some((_, stream)) = &stream {
        out.push_str(stream);
        if let Some((name, file, line)) = &action {
            let _ = writeln!(
                out,
                "               current_rule=\"lua.{name}\" [{file}:{line}] (RUNNING)"
            );
        }
    }
    let script = match lua {
        lua if lua == Lua::Stream as u8 => Some("Current executing Lua from a stream analyser"),
        lua if lua == Lua::Task as u8 => Some("Current executing a Lua task"),
        _ => None,
    };
    if let Some(script) = script {
        let _ = write!(out, "             {script} -- ");
        // Only at a panic, as C has it: to ask may disturb the script.
        if shared.tainted.load(Ordering::Relaxed) & PANIC != 0
            && let Some(calls) = script_calls(&slot)
        {
            out.push_str("stack traceback:");
            for line in calls.lines() {
                out.push_str("\n                 ");
                out.push_str(line);
            }
        }
        out.push('\n');
    }
    // One which waits for events is in no call worth showing, and is left
    // alone.
    if let Some(stack) = stack.filter(|_| !parked) {
        trace(out, &stack.trace(PATIENCE));
    }
}

/// `show threads`, asked for by the thread `calling`.
pub(crate) fn threads_text(shared: &Shared, calling: usize) -> String {
    let mut out = String::new();
    for index in 0..shared.activity.len() {
        dump(&mut out, shared, index, index == calling, None);
    }
    out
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
pub(super) fn warn(shared: &Shared, slot: &Slot, since: u64, now: u64) {
    // A panic under way says it all.
    if shared.tainted.fetch_or(BLOCKED, Ordering::Relaxed) & PANIC != 0 {
        return;
    }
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
    dump(&mut out, shared, slot.index, true, Some(since));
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
    // Who comes second leaves the first to its dump, which ends the process.
    if shared.tainted.fetch_or(PANIC, Ordering::Relaxed) & PANIC != 0 {
        loop {
            std::thread::park();
        }
    }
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
        let since = stuck.filter(|_| index == caller);
        dump(&mut out, shared, index, index == caller, since);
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
