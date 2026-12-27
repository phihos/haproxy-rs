//! How many checks each thread has, and the handing over of one from a thread
//! which is full (`process_chk_conn()`, `tune.max-checks-per-thread`).

use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, OnceLock, PoisonError};

use tokio::sync::Semaphore;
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
                    hand,
                    handed: Mutex::new(Some(handed)),
                }
            })
            .collect()
    })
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

/// Whether to move `mine` from the first as against the second: it has more
/// (`check_thread_cmp_active()`) and either it is full or has more than twice
/// as many (`check_thread_cmp_load()`, whose run queues are not looked at).
fn moves(mine: u32, theirs: u32, full: bool) -> bool {
    u64::from(mine) * 128 >= u64::from(theirs) * 129 && (full || theirs * 2 < mine)
}

/// Gives a check which is due on `thread` to one with less to do: only where
/// others already wait here, and three are due.
pub fn hand_over(shared: &Shared, thread: ThreadInfo, running: &Semaphore, check: Check) -> bool {
    let all = all(shared);
    let count = all.len();
    let here = of(shared, thread.index);
    for _ in 0..count.min(3) {
        let active = here.active.load(Relaxed);
        let runs = here.running.load(Relaxed);
        // Some wait for a turn.
        if active < 3 || active <= runs || running.available_permits() != 0 {
            break;
        }
        let other = &all[((u64::from(crate::runtime::random()) * count as u64) >> 32) as usize];
        if std::ptr::eq(other, here) {
            continue;
        }
        let full = runs >= shared.global.tune.max_checks_per_thread;
        if moves(active, other.active.load(Relaxed), full) {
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
        assert!(moves(4, 3, true));
        assert!(!moves(3, 3, true));
        assert!(!moves(4, 3, false));
        assert!(moves(5, 2, false));
    }
}
