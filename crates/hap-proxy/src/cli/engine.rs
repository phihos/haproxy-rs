//! `show fd`, `show threads`, `show tasks`, `show pools` and `show activity`:
//! the dumps of C's engine, in its layout.
//! C: debug.c: ha_thread_dump_one; activity.c: cli_io_handler_show_tasks,
//! cli_io_handler_show_activity; pool.c: cli_parse_show_pools, dump_pools_info
//!
//! There are no tasks with queues and no pools here: what counts them is 0.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hap_config::bind::AccessLevel;
use hap_config::global::TaskProfiling;
use hap_core::number::atol;

use super::command::{Answer, Args, Client, Command, Reply, error};

mod descriptors;
pub(crate) mod dev;
use crate::checks::load::{self, Load};
use crate::runtime::{Shared, current_thread};

pub(super) const COMMANDS: &[Command] = &[
    Command::new(
        &["show", "fd"],
        "show fd [-!plcfbs]* [num]               : dump list of file descriptors in use or a \
         specific one",
        descriptors::show,
    ),
    Command::new(
        &["show", "activity"],
        "show activity [-1|0|thread_num]         : show per-thread activity stats (for \
         support/developers)",
        show_activity,
    ),
    Command::new(
        &["show", "tasks"],
        "show tasks                              : show running tasks",
        show_tasks,
    ),
    Command::new(
        &["show", "threads"],
        "show threads                            : show some threads debugging information",
        show_threads,
    ),
    Command::new(
        &["show", "pools"],
        "show pools [by*] [match <pfx>] [nb]     : report information about the memory pools \
         usage",
        show_pools,
    ),
];

/// What one thread counts of itself.
#[derive(Debug, Default)]
pub(crate) struct Activity {
    /// The kernel's number of the thread.
    pub tid: AtomicI32,
    /// Times it woke up from waiting for events.
    pub loops: AtomicU32,
    /// Connections it has accepted.
    pub accepted: AtomicU32,
    /// Connections another thread has queued for it.
    pub pushed: AtomicU32,
}

fn threads_text(shared: &Shared, calling: usize) -> String {
    let profiled = i32::from(shared.profiling.lock().tasks() == TaskProfiling::On);
    let mut out = String::new();
    let mut local = vec![0; shared.thread_groups.max(1) as usize];
    for (at, ((group, _), activity)) in shared.idle.iter().zip(&shared.activity).enumerate() {
        let mark = if at == calling { '*' } else { ' ' };
        let number = local.get_mut(*group).map_or(1, |n: &mut u32| {
            *n += 1;
            *n
        });
        let tid = activity.tid.load(Ordering::Relaxed);
        let loops = activity.loops.load(Ordering::Relaxed);
        let now = crate::watchdog::cpu_nanos(tid);
        let _ = write!(
            out,
            "{mark} Thread {:<2}: id=0x{tid:x} act=0 glob=0 wq=0 rq=0 tl=0 tlsz=0 rqsz=0\n     \
             {:2}/{number:<2}   loops={loops} ctxsw=0 stuck=0 prof={profiled} harmless=0 \
             isolated=0 locks=0\n             cpu_ns: poll=0 now={now} diff=0\n             \
             curr_task=0\n",
            at + 1,
            group + 1,
        );
    }
    out
}

fn show_threads(client: &mut Client, _: &Args<'_>) -> Answer {
    let text = threads_text(&client.shared, current_thread().index);
    Ok(Reply::Output(text.into_bytes()))
}

fn show_tasks(client: &mut Client, _: &Args<'_>) -> Answer {
    let text = format!(
        "Running tasks: 0 ({} threads)\n  function                     places     %    lat_tot   \
         lat_avg  calls_tot  calls_avg calls%\n",
        client.shared.threads
    );
    Ok(Reply::Output(text.into_bytes()))
}

fn show_pools(_: &mut Client, args: &Args<'_>) -> Answer {
    let mut at = 2;
    while !args.get(at).is_empty() {
        match args.get(at) {
            b"byname" | b"bysize" | b"byusage" | b"detailed" => {}
            b"match" if !args.get(at + 1).is_empty() => at += 1,
            word if word[0].is_ascii_digit() => {}
            _ => {
                return Ok(error(
                    "Expects either 'byname', 'bysize', 'byusage', 'match <pfx>', 'detailed', or \
                     a max number of output lines.\n",
                ));
            }
        }
        at += 1;
    }
    Ok(Reply::Output(
        b"Dumping pools usage. Use SIGQUIT to flush them.\n\
          Total: 0 pools, 0 bytes allocated, 0 used (~0 by thread caches).\n"
            .to_vec(),
    ))
}

/// A line of `show activity`: the sum or average, then each thread's value,
/// or what `target` asks for of them.
fn line(out: &mut String, name: &str, values: &[u32], average: bool, target: i32) {
    let many = values.len() > 1;
    out.push_str(name);
    if many && target <= 0 {
        let sum = values.iter().fold(0u32, |sum, &v| sum.wrapping_add(v));
        let count = values.len() as u32;
        let all = if average {
            sum.wrapping_add(count / 2) / count
        } else {
            sum
        };
        let _ = write!(out, " {all}{}", if target < 0 { " [" } else { "" });
    }
    for (at, value) in values.iter().enumerate() {
        if target == -1 || usize::try_from(target) == Ok(at + 1) {
            let _ = write!(out, " {value}");
        }
    }
    out.push_str(if many && target < 0 { " ]\n" } else { "\n" });
}

fn show_activity(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Operator)?;
    let shared = &client.shared;
    let target = match args.get(2) {
        b"" => -1,
        word => atol(word) as i32,
    };
    if target < -1 || i64::from(target) > i64::from(shared.threads) {
        return Ok(error("Thread ID number must be between -1 and nbthread\n"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let up = shared.started.elapsed();
    let mut out = format!(
        "thread_id: {} (1..{})\ndate_now: {}.{:06}\nuptime_now: {}.{:06}\n",
        current_thread().index + 1,
        shared.threads,
        now.as_secs(),
        now.subsec_micros(),
        up.as_secs(),
        up.subsec_micros(),
    );
    let of = |value: fn(&Activity) -> &AtomicU32| {
        let read = |a: &Activity| value(a).load(Ordering::Relaxed);
        shared.activity.iter().map(read).collect::<Vec<u32>>()
    };
    let nothing = vec![0; shared.activity.len()];
    let checks = |value: fn(&Load) -> &AtomicU32| {
        (0..shared.activity.len())
            .map(|index| value(load::of(shared, index)).load(Ordering::Relaxed))
            .collect::<Vec<u32>>()
    };
    let busy: Vec<u32> = shared
        .idle
        .iter()
        .map(|(_, idle)| u32::from(100 - idle.load(Ordering::Relaxed).min(100)))
        .collect();
    for name in [
        "ctxsw:",
        "tasksw:",
        "empty_rq:",
        "long_rq:",
        "curr_rq:",
        "loops:",
        "wake_tasks:",
        "wake_signal:",
        "poll_io:",
        "poll_exp:",
        "poll_drop_fd:",
        "poll_skip_fd:",
        "conn_dead:",
        "stream_calls:",
        "pool_fail:",
        "buf_wait:",
        "cpust_ms_tot:",
        "cpust_ms_1s:",
        "cpust_ms_15s:",
        "avg_cpu_pct:",
        "avg_loop_us:",
        "accepted:",
        "accq_pushed:",
        "accq_full:",
        "accq_ring:",
        "fd_takeover:",
        "check_adopted:",
        "check_started:",
        "check_active:",
        "check_running:",
    ] {
        let counted = match name {
            "loops:" => of(|a| &a.loops),
            "accepted:" => of(|a| &a.accepted),
            "accq_pushed:" => of(|a| &a.pushed),
            "avg_cpu_pct:" => busy.clone(),
            "check_adopted:" => checks(|c| &c.adopted),
            "check_started:" => checks(|c| &c.started),
            "check_active:" => checks(|c| &c.active),
            "check_running:" => checks(|c| &c.running),
            _ => nothing.clone(),
        };
        let average = name.starts_with("avg_");
        line(&mut out, name, &counted, average, target);
    }
    Ok(Reply::Output(out.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(values: &[u32], average: bool, target: i32) -> String {
        let mut out = String::new();
        line(&mut out, "n:", values, average, target);
        out
    }

    #[test]
    fn a_line_shows_what_is_asked_for() {
        assert_eq!(text(&[1, 2], false, -1), "n: 3 [ 1 2 ]\n");
        assert_eq!(text(&[1, 2], true, -1), "n: 2 [ 1 2 ]\n");
        assert_eq!(text(&[1, 2], false, 0), "n: 3\n");
        assert_eq!(text(&[1, 2], false, 2), "n: 2\n");
        assert_eq!(text(&[7], false, -1), "n: 7\n");
        assert_eq!(text(&[7], false, 0), "n:\n");
        assert_eq!(text(&[7], false, 1), "n: 7\n");
    }
}
