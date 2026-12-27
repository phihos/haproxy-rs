//! What C's watchdog does to a thread which a command keeps busy: after
//! `warn-blocked-traffic-after` of its own CPU time a warning every time that
//! much more has passed, and the end of the process once it has been stuck for
//! a second. Only the threads these commands block are watched.
//! C: wdt.c: wdt_handler; debug.c: ha_stuck_warning, ha_panic

use std::io::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use nix::time::{ClockId, clock_gettime};

use crate::runtime::{Shared, current_thread};

/// `TAINTED_WARN_BLOCKED_TRAFFIC`
const TAINTED_BLOCKED: u32 = 0x2000;

/// `BlockedTrafficWarnings`
static WARNINGS: AtomicU32 = AtomicU32::new(0);

pub(crate) fn blocked_warnings() -> u32 {
    WARNINGS.load(Ordering::Relaxed)
}

fn cpu_time() -> Duration {
    clock_gettime(ClockId::CLOCK_THREAD_CPUTIME_ID).map_or(Duration::ZERO, Duration::from)
}

/// What is due at a tick of the watchdog's timer.
#[derive(Debug, PartialEq, Eq)]
enum Tick {
    Nothing,
    Warn,
    Panic,
}

#[derive(Debug)]
struct Ticks {
    /// `warn-blocked-traffic-after`, in milliseconds.
    every: u64,
    count: u64,
    stuck: bool,
}

impl Ticks {
    fn at(&mut self, busy: u64) -> Tick {
        if busy < (self.count + 1) * self.every {
            return Tick::Nothing;
        }
        self.count += 1;
        // The first one only notes that the thread has not moved on.
        if self.count < 2 {
            return Tick::Nothing;
        }
        if self.stuck {
            return Tick::Panic;
        }
        self.stuck = (self.count - 1) * self.every >= 1000;
        Tick::Warn
    }
}

/// The watch over the calling thread, from now on.
pub(super) struct Watchdog<'s> {
    shared: &'s Shared,
    start: Duration,
    ticks: Ticks,
    /// How many streams the warning says are blocked.
    streams: u32,
}

impl<'s> Watchdog<'s> {
    pub fn new(shared: &'s Shared, streams: u32) -> Watchdog<'s> {
        Watchdog {
            shared,
            start: cpu_time(),
            ticks: Ticks {
                every: u64::from(shared.global.no_effect.warn_blocked_ms.max(1)),
                count: 0,
                stuck: false,
            },
            streams,
        }
    }

    /// The code under way says that it knows it takes long (`~TH_FL_STUCK`).
    pub fn excuse(&mut self) {
        self.ticks.stuck = false;
    }

    /// Looks at the clock; does not return once the thread counts as stuck.
    pub fn look(&mut self) {
        let busy = cpu_time().saturating_sub(self.start).as_millis();
        let busy = u64::try_from(busy).unwrap_or(u64::MAX);
        match self.ticks.at(busy) {
            Tick::Nothing => {}
            Tick::Warn => warn(self.shared, busy, self.streams),
            Tick::Panic => panic_now(),
        }
    }
}

fn warn(shared: &Shared, busy: u64, streams: u32) {
    shared.tainted.fetch_or(TAINTED_BLOCKED, Ordering::Relaxed);
    WARNINGS.fetch_add(1, Ordering::Relaxed);
    let thread = current_thread().index + 1;
    say(&format!(
        "\nWARNING! thread {thread} has stopped processing traffic for {busy} milliseconds\n\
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
    ));
}

/// Writes to standard error, and does without it if that is gone.
pub(super) fn say(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// `ha_panic()`
pub(super) fn panic_now() -> ! {
    say(&format!(
        "\nPANIC! Thread {} is about to kill the process (pid {}).\n\
         \n\
         Hint: when reporting this bug to developers, please check if a core file was\n\
         \x20     produced, open it with 'gdb', issue 't a a bt full', check that the\n\
         \x20     output does not contain sensitive data, then join it with the bug report.\n\
         \x20     For more info, please see https://github.com/haproxy/haproxy/issues/2374\n",
        current_thread().index + 1,
        std::process::id()
    ));
    std::process::abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ticks, in order, of a thread which stays busy.
    fn until_panic(every: u64) -> (u64, u64) {
        let mut ticks = Ticks {
            every,
            count: 0,
            stuck: false,
        };
        let mut warnings = 0;
        for tick in 1.. {
            match ticks.at(tick * every) {
                Tick::Nothing => {}
                Tick::Warn => warnings += 1,
                Tick::Panic => return (warnings, tick * every),
            }
        }
        unreachable!()
    }

    #[test]
    fn the_warnings_and_the_end_come_when_c_has_them() {
        assert_eq!(until_panic(100), (10, 1200));
        assert_eq!(until_panic(300), (4, 1800));
        assert_eq!(until_panic(1000), (1, 3000));
    }
}
