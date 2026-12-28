//! How many checks each thread has, and the handing over of one from a thread
//! which is full (`process_chk_conn()`, `tune.max-checks-per-thread`).

use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, OnceLock, PoisonError};

use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::Kind;
use crate::runtime::{Shared, ThreadInfo};

type Check = ((usize, usize), Kind);

/// What C counts of a thread's checks, as `show activity` has it.
pub struct Load {
    /// Those which are due, run or wait for their turn.
    pub active: AtomicU32,
    /// Those which run.
    pub running: AtomicU32,
    pub started: AtomicU32,
    /// Those which another thread handed to this one.
    pub adopted: AtomicU32,
    /// The connections of checks which have a multiplexer of their own and
    /// are none of their server's (`Tasks` of `show info`).
    pub muxes: AtomicU32,
    hand: UnboundedSender<Check>,
    handed: Mutex<Option<UnboundedReceiver<Check>>>,
}

fn all(shared: &Shared) -> &'static [Load] {
    static ALL: OnceLock<Vec<Load>> = OnceLock::new();
    ALL.get_or_init(|| {
        (0..shared.threads.max(1))
            .map(|_| {
                let (hand, handed) = unbounded_channel();
                Load {
                    active: AtomicU32::new(0),
                    running: AtomicU32::new(0),
                    started: AtomicU32::new(0),
                    adopted: AtomicU32::new(0),
                    muxes: AtomicU32::new(0),
                    hand,
                    handed: Mutex::new(Some(handed)),
                }
            })
            .collect()
    })
}

/// Counts a connection of a check among [`Load::muxes`] until dropped.
pub(super) struct Mux(&'static Load);

impl Mux {
    pub(super) fn new(shared: &Shared, thread: ThreadInfo) -> Mux {
        let load = of(shared, thread.index);
        load.muxes.fetch_add(1, Relaxed);
        Mux(load)
    }
}

impl Drop for Mux {
    fn drop(&mut self) {
        self.0.muxes.fetch_sub(1, Relaxed);
    }
}

/// A check which has its turn on a thread.
pub struct Turn {
    load: &'static Load,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Turn {
    /// `permit` is what a limit gave; the check is already counted as due.
    pub fn new(shared: &Shared, thread: ThreadInfo, permit: Option<OwnedSemaphorePermit>) -> Turn {
        let load = of(shared, thread.index);
        load.started.fetch_add(1, Relaxed);
        load.running.fetch_add(1, Relaxed);
        Turn {
            load,
            _permit: permit,
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.load.running.fetch_sub(1, Relaxed);
        self.load.active.fetch_sub(1, Relaxed);
    }
}

/// The counts of the thread with `index`.
pub fn of(shared: &Shared, index: usize) -> &'static Load {
    let all = all(shared);
    &all[index % all.len()]
}

/// Where `thread` receives what is handed to it, which only happens where
/// there is a limit and another thread.
pub fn handed(shared: &Shared, thread: ThreadInfo) -> Option<UnboundedReceiver<Check>> {
    if shared.global.tune.max_checks_per_thread == 0 || all(shared).len() < 2 {
        return None;
    }
    of(shared, thread.index)
        .handed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// Whether to move from the first as against the second, which has less to do
/// by more than the margin of `check_thread_cmp_active()`.
fn moves(mine: u32, theirs: u32) -> bool {
    u64::from(mine) * 128 >= u64::from(theirs) * 129
}

/// Gives a check which is due on `thread` to one with less to do: only where
/// others already wait here, and three are due.
pub fn hand_over(shared: &Shared, thread: ThreadInfo, check: Check) -> bool {
    let limit = shared.global.tune.max_checks_per_thread;
    let all = all(shared);
    let count = all.len();
    let here = of(shared, thread.index);
    for _ in 0..count.min(3) {
        // More are due than may run, so some wait and the thread is full:
        // C's comparison of the loads does not come into it.
        let active = here.active.load(Relaxed);
        if limit == 0 || active < 3 || active <= limit {
            break;
        }
        let other = &all[((u64::from(crate::runtime::random()) * count as u64) >> 32) as usize];
        if std::ptr::eq(other, here) {
            continue;
        }
        if moves(active, other.active.load(Relaxed)) {
            other.active.fetch_add(1, Relaxed);
            other.adopted.fetch_add(1, Relaxed);
            if other.hand.send(check).is_ok() {
                return true;
            }
            other.active.fetch_sub(1, Relaxed);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::moves;

    #[test]
    fn a_full_thread_moves_to_one_with_fewer() {
        assert!(moves(4, 3));
        assert!(!moves(3, 4));
        assert!(!moves(3, 3));
    }
}
