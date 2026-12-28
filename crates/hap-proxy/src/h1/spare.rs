//! Buffers which are used for one message and then handed to the next, so that
//! a request does not allocate its own. C: the pool of buffers

use std::cell::RefCell;

/// How many of one use a thread keeps.
const KEPT: usize = 8;
/// A buffer which has grown beyond this is given back to the system.
const LARGEST: usize = 64 * 1024;

thread_local! {
    static SPARE: [RefCell<Vec<Vec<u8>>>; 2] = Default::default();
}

/// What a buffer is for: their sizes differ, and each keeps to its own.
#[derive(Clone, Copy)]
pub(crate) enum Use {
    /// The head of a message being written.
    Head,
    /// What is read from a connection.
    Read,
}

/// An empty buffer, with the room an earlier one had if there is one.
pub(crate) fn take(kind: Use) -> Vec<u8> {
    SPARE
        .try_with(|spare| spare[kind as usize].borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Keeps the room of `buffer` for the next.
pub(crate) fn give(kind: Use, mut buffer: Vec<u8>) {
    if buffer.capacity() == 0 || buffer.capacity() > LARGEST {
        return;
    }
    buffer.clear();
    let _ = SPARE.try_with(|spare| {
        let mut kept = spare[kind as usize].borrow_mut();
        if kept.len() < KEPT {
            kept.push(buffer);
        }
    });
}
