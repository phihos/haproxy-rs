//! The event sinks: the two in-memory rings, and standard output and error.
//! C: sink.c: sink_init, sink_write; ring.c

use std::collections::VecDeque;
use std::io::Write as _;
use std::sync::Arc;

use parking_lot::Mutex;
use tokio::sync::Notify;

/// The size of `buf0` and `dpapi`.
const RING_SIZE: usize = 1 << 20;

/// What a ring keeps of a message besides its bytes.
const OVERHEAD: usize = 3;

/// The longest message a sink takes (`sink->maxlen`, `BUFSIZE`).
const MAX_MESSAGE: usize = 16384;

/// The names, types and descriptions, as `show events` lists them.
pub(crate) const SINKS: [(&str, &str, &str); 4] = [
    ("stdout", "fd", "standard output (fd#1)"),
    ("stderr", "fd", "standard output (fd#2)"),
    ("buf0", "buffer", "in-memory ring buffer"),
    ("dpapi", "buffer", "DPAPI ring buffer"),
];

#[derive(Debug, Default)]
struct Kept {
    messages: VecDeque<Arc<[u8]>>,
    bytes: usize,
    /// The number of the oldest one kept.
    first: u64,
}

/// A ring of messages, whose oldest ones make room for new ones.
#[derive(Debug, Default)]
pub(crate) struct Ring {
    kept: Mutex<Kept>,
    /// Told of each new message.
    pub added: Notify,
}

impl Ring {
    fn write(&self, message: Vec<u8>) {
        let mut kept = self.kept.lock();
        kept.bytes += message.len() + OVERHEAD;
        kept.messages.push_back(message.into());
        while kept.bytes > RING_SIZE {
            let Some(old) = kept.messages.pop_front() else {
                break;
            };
            kept.bytes -= old.len() + OVERHEAD;
            kept.first += 1;
        }
        drop(kept);
        self.added.notify_waiters();
    }

    /// The number the next message will have.
    pub fn end(&self) -> u64 {
        let kept = self.kept.lock();
        kept.first + kept.messages.len() as u64
    }

    /// The messages from number `from` on, as far as they are kept, and the
    /// number to ask for next.
    pub fn since(&self, from: u64) -> (Vec<Arc<[u8]>>, u64) {
        let kept = self.kept.lock();
        let skip = from.saturating_sub(kept.first) as usize;
        let messages = kept.messages.iter().skip(skip).cloned().collect();
        (messages, kept.first + kept.messages.len() as u64)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Sinks {
    buf0: Ring,
    dpapi: Ring,
}

impl Sinks {
    pub fn ring(&self, name: &[u8]) -> Option<&Ring> {
        match name {
            b"buf0" => Some(&self.buf0),
            b"dpapi" => Some(&self.dpapi),
            _ => None,
        }
    }

    /// Writes `message` to the sink `name`. `header` is what a ring puts in
    /// front, made only for one.
    pub fn write(&self, name: &[u8], message: &[u8], header: impl FnOnce() -> Vec<u8>) {
        let cut = |room: usize| &message[..message.len().min(room)];
        match name {
            // A sink which cannot be written to loses the message.
            b"stdout" => {
                let line = [cut(MAX_MESSAGE), b"\n"].concat();
                let _ = std::io::stdout().write_all(&line);
                let _ = std::io::stdout().flush();
            }
            b"stderr" => {
                let line = [cut(MAX_MESSAGE), b"\n"].concat();
                let _ = std::io::stderr().write_all(&line);
            }
            _ => {
                let Some(ring) = self.ring(name) else {
                    return;
                };
                let mut line = header();
                line.extend_from_slice(cut(MAX_MESSAGE.saturating_sub(line.len())));
                ring.write(line);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_messages_make_room() {
        let sinks = Sinks::default();
        let message = vec![b'x'; 1000];
        for _ in 0..2000 {
            sinks.write(b"buf0", &message, Vec::new);
        }
        let ring = sinks.ring(b"buf0").expect("ring");
        let (kept, next) = ring.since(0);
        assert_eq!(next, 2000);
        assert_eq!(kept.len(), RING_SIZE / (1000 + OVERHEAD));
        assert_eq!(ring.since(next).0.len(), 0);
        assert_eq!(ring.since(next - 1).0.len(), 1);
    }
}
