//! Running something on another thread, and keeping the others waiting.
//! C: thread.c: thread_isolate

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::Duration;

use parking_lot::{Mutex, MutexGuard};
use tokio::runtime::Handle;

use crate::runtime::current_thread;

static THREADS: Mutex<Vec<(usize, Handle)>> = Mutex::new(Vec::new());

/// Every thread gives itself here once it runs.
pub(crate) fn register(index: usize) {
    let mut threads = THREADS.lock();
    threads.retain(|(at, _)| *at != index);
    threads.push((index, Handle::current()));
}

pub(super) fn handle(index: usize) -> Option<Handle> {
    let threads = THREADS.lock();
    threads
        .iter()
        .find(|(at, _)| *at == index)
        .map(|(_, handle)| handle.clone())
}

static ALONE: Mutex<()> = Mutex::new(());
/// Threads which do nothing until the one which has [`ALONE`] is done.
static WAITING: AtomicUsize = AtomicUsize::new(0);
/// Which turn it is.
static TURN: AtomicU64 = AtomicU64::new(0);

const PAUSE: Duration = Duration::from_millis(1);

/// The calling thread runs alone for as long as this lives.
pub(super) struct Alone(Option<MutexGuard<'static, ()>>);

impl Drop for Alone {
    fn drop(&mut self) {
        TURN.fetch_add(1, Ordering::SeqCst);
        self.0 = None;
    }
}

/// Stops every other thread, or gives up after `limit`: a thread which is
/// stuck ends the process by itself.
pub(super) fn isolate(limit: Duration) -> Alone {
    // Whoever waits for its turn does nothing either.
    WAITING.fetch_add(1, Ordering::SeqCst);
    let guard = ALONE.lock();
    WAITING.fetch_sub(1, Ordering::SeqCst);
    let turn = TURN.load(Ordering::SeqCst);
    let own = current_thread().index;
    let others: Vec<Handle> = THREADS
        .lock()
        .iter()
        .filter(|(at, _)| *at != own)
        .map(|(_, handle)| handle.clone())
        .collect();
    let arrived = Arc::new(AtomicUsize::new(0));
    for other in &others {
        let arrived = arrived.clone();
        other.spawn(async move {
            if TURN.load(Ordering::SeqCst) != turn {
                return;
            }
            arrived.fetch_add(1, Ordering::SeqCst);
            while TURN.load(Ordering::SeqCst) == turn {
                sleep(PAUSE);
            }
        });
    }
    let mut waited = Duration::ZERO;
    while arrived.load(Ordering::SeqCst) + WAITING.load(Ordering::SeqCst) < others.len()
        && waited < limit
    {
        sleep(PAUSE);
        waited += PAUSE;
    }
    Alone(Some(guard))
}
