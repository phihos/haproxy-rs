//! Buffers which are used for one message and then handed to the next, so that
//! a request does not allocate its own. C: the pool of buffers

use std::cell::{Cell, RefCell};

/// How many of one use a thread keeps.
const KEPT: usize = 8;
/// A buffer which has grown beyond this is given back to the system.
const LARGEST: usize = 64 * 1024;
/// That of a read is `tune.bufsize`, which is taken anew for each look at a
/// socket: it is kept up to more.
const LARGEST_READ: usize = 1024 * 1024;
/// That of the output of an HTTP/2 connection grows to some of its buffers
/// while bodies go through.
const LARGEST_OUTPUT: usize = 256 * 1024;

thread_local! {
    static SPARE: [RefCell<Vec<Vec<u8>>>; 3] = Default::default();
    /// The read buffer given back last: one is taken for each look at a socket
    /// and most come back at once, which has to cost next to nothing.
    static LAST: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// What a buffer is for: their sizes differ, and each keeps to its own.
#[derive(Clone, Copy)]
pub(crate) enum Use {
    /// The head of a message being written.
    Head,
    /// What is read from a connection.
    Read,
    /// What an HTTP/2 connection is about to write.
    Output,
}

/// An empty buffer, with the room an earlier one had if there is one.
#[inline]
pub(crate) fn take(kind: Use) -> Vec<u8> {
    if let Use::Read = kind
        && let Ok(last) = LAST.try_with(Cell::take)
        && last.capacity() != 0
    {
        return last;
    }
    SPARE
        .try_with(|spare| spare[kind as usize].borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Keeps the room of `buffer` for the next.
#[inline]
pub(crate) fn give(kind: Use, mut buffer: Vec<u8>) {
    let largest = match kind {
        Use::Head => LARGEST,
        Use::Read => LARGEST_READ,
        Use::Output => LARGEST_OUTPUT,
    };
    if buffer.capacity() == 0 || buffer.capacity() > largest {
        return;
    }
    buffer.clear();
    if let Use::Read = kind {
        let Ok(before) = LAST.try_with(|last| last.replace(buffer)) else {
            return;
        };
        if before.capacity() != 0 {
            keep(kind, before);
        }
    } else {
        keep(kind, buffer);
    }
}

fn keep(kind: Use, buffer: Vec<u8>) {
    let _ = SPARE.try_with(|spare| {
        let mut kept = spare[kind as usize].borrow_mut();
        if kept.len() < KEPT {
            kept.push(buffer);
        }
    });
}
