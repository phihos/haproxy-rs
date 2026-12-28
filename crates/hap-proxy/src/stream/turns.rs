//! When a stream sends what it has read, among the streams of its thread.
//!
//! C's poller reads every socket which is ready before the tasks it has woken
//! send, so the sends of a thread come in a run and their receivers are woken
//! once for many of them. Here a task reads, looks at and sends one message
//! after the other: each receiver falls asleep again between two sends, and a
//! send which has to wake its receiver costs several times one which finds it
//! running. So a task which has a message to pass on goes to the back of the
//! run queue first, where others have work too.
//! C: conn_fd_handler, run_tasks_from_lists

use std::cell::Cell;

use crate::h1::back_of_queue;

/// Lets what is queued on the thread run before the caller goes on, if other
/// connections' tasks have run since the calling one was last polled. A thread
/// with one busy connection pays nothing.
///
/// `waits` is set meanwhile, for the other side of the exchange; it is cleared
/// however the wait ends, also where the caller is dropped in it.
pub(super) async fn after_the_others(waits: &Cell<bool>) {
    if !crate::watchdog::among_others() {
        return;
    }
    let _waiting = Raised::new(waits);
    // To the back of the queue at once: `yield_now` would first have the driver
    // polled.
    back_of_queue().await;
}

/// A flag which is set for as long as this lives.
struct Raised<'a>(&'a Cell<bool>);

impl<'a> Raised<'a> {
    fn new(flag: &'a Cell<bool>) -> Raised<'a> {
        flag.set(true);
        Raised(flag)
    }
}

impl Drop for Raised<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}
