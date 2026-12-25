//! A ring of messages of a fixed size, written by many threads and read by
//! several readers, each at its own pace. A writer never waits: it makes room
//! by forgetting the oldest messages, up to the first one a reader has still to
//! take, and loses its message if that is not enough.
//! C: ring.c: ring_write(), ring_dispatch_messages()

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::Mutex;
use tokio::sync::Notify;

/// `RING_MAX_READERS`
const MAX_READERS: u32 = 254;

/// The bytes C writes a length in.
fn varint_bytes(value: usize) -> usize {
    let mut limit = 240;
    let mut bytes = 1;
    while value >= limit && bytes < 10 {
        limit += 1 << (4 + 7 * bytes);
        bytes += 1;
    }
    bytes
}

/// What a message of `length` bytes takes of a ring: its length, itself and
/// the count of the readers that follows it.
fn cost(length: usize) -> usize {
    varint_bytes(length) + length + 1
}

#[derive(Debug)]
struct State {
    messages: VecDeque<Box<[u8]>>,
    /// What the messages take, and one for the count that comes first.
    used: usize,
    /// The number of the oldest message kept.
    first: u64,
    /// The numbers the readers have to take next, and how many of them.
    positions: BTreeMap<u64, u32>,
}

impl State {
    fn end(&self) -> u64 {
        self.first + self.messages.len() as u64
    }

    fn register(&mut self, at: u64) {
        *self.positions.entry(at).or_default() += 1;
    }

    fn unregister(&mut self, at: u64) {
        if let Some(count) = self.positions.get_mut(&at) {
            *count -= 1;
            if *count == 0 {
                self.positions.remove(&at);
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Ring {
    state: Mutex<State>,
    /// The bytes of the storage (`ring_size()`).
    size: usize,
    /// The readers attached.
    readers: AtomicU32,
    /// Told of each new message while there are readers.
    pub added: Notify,
}

/// What a reader makes of a message it is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Took {
    /// Taken, or never to be taken: on to the next.
    Message,
    /// No room for it now: it is shown again.
    Nothing,
}

impl Ring {
    pub fn new(size: u64) -> Ring {
        Ring {
            state: Mutex::new(State {
                messages: VecDeque::new(),
                used: 1,
                first: 0,
                positions: BTreeMap::new(),
            }),
            size: usize::try_from(size).unwrap_or(usize::MAX),
            readers: AtomicU32::new(0),
            added: Notify::new(),
        }
    }

    /// Appends the message made of `parts`, cut to `longest` bytes. False if it
    /// is lost.
    pub fn write(&self, parts: &[&[u8]], longest: usize) -> bool {
        let total: usize = parts.iter().map(|p| p.len()).sum();
        let length = total.min(longest);
        let needed = cost(length);
        if needed.saturating_add(1) > self.size {
            return false;
        }
        let mut message = Vec::with_capacity(length);
        for part in parts {
            let room = length - message.len();
            message.extend_from_slice(&part[..part.len().min(room)]);
        }
        {
            let mut state = self.state.lock();
            let held = state.positions.keys().next().copied();
            // What has to go, up to the first message a reader waits for.
            let (mut used, mut drop) = (state.used, 0);
            while used + needed + 2 > self.size
                && drop < state.messages.len()
                && held != Some(state.first + drop as u64)
            {
                used -= cost(state.messages[drop].len());
                drop += 1;
            }
            if used + needed + 2 > self.size {
                return false;
            }
            state.messages.drain(..drop);
            state.first += drop as u64;
            state.used = used + needed;
            state.messages.push_back(message.into_boxed_slice());
        }
        if self.readers.load(Ordering::SeqCst) != 0 {
            self.added.notify_waiters();
        }
        true
    }

    #[cfg(test)]
    fn contents(&self) -> Vec<Vec<u8>> {
        let state = self.state.lock();
        state.messages.iter().map(|m| m.to_vec()).collect()
    }
}

/// One reader of a ring. It holds back the writers from what it has still to
/// read once it has read for the first time, until it is dropped.
#[derive(Debug)]
pub(crate) struct Reader {
    ring: Arc<Ring>,
    /// The number of the next message; none before the first read.
    at: Option<u64>,
}

impl PartialEq for Reader {
    fn eq(&self, other: &Reader) -> bool {
        Arc::ptr_eq(&self.ring, &other.ring) && self.at == other.at
    }
}

impl Eq for Reader {}

impl Reader {
    /// `None` if the ring has all the readers it can have.
    pub fn attach(ring: &Arc<Ring>) -> Option<Reader> {
        ring.readers
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_READERS).then(|| n + 1)
            })
            .ok()?;
        Some(Reader {
            ring: ring.clone(),
            at: None,
        })
    }

    pub fn ring(&self) -> &Arc<Ring> {
        &self.ring
    }

    /// Shows the messages from this reader's place on to `take`, until it has
    /// no room. The first time, it starts at the oldest one, or after the
    /// newest one with `new_only`. True if it came to the end.
    pub fn read(&mut self, new_only: bool, mut take: impl FnMut(&[u8]) -> Took) -> bool {
        let mut state = self.ring.state.lock();
        let at = match self.at {
            Some(at) => at,
            None => {
                let at = if new_only { state.end() } else { state.first };
                state.register(at);
                self.at = Some(at);
                at
            }
        };
        let mut next = at;
        let mut ended = true;
        for message in state.messages.iter().skip((at - state.first) as usize) {
            if take(message) == Took::Nothing {
                ended = false;
                break;
            }
            next += 1;
        }
        if next != at {
            state.unregister(at);
            state.register(next);
            self.at = Some(next);
        }
        ended
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if let Some(at) = self.at {
            self.ring.state.lock().unregister(at);
        }
        self.ring.readers.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(reader: &mut Reader, room: usize) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        reader.read(false, |m| {
            if got.len() == room {
                return Took::Nothing;
            }
            got.push(m.to_vec());
            Took::Message
        });
        got
    }

    #[test]
    fn the_oldest_make_room() {
        let ring = Ring::new(100);
        for i in 0..20u8 {
            assert!(ring.write(&[&[i; 8]], usize::MAX));
        }
        // 1 + 9 * 10 + the two C keeps free
        assert_eq!(ring.contents().len(), 9);
        assert_eq!(ring.contents()[0], [11; 8]);
        assert!(!ring.write(&[&[0; 96]], usize::MAX));
        assert!(ring.write(&[&[0; 95]], usize::MAX));
    }

    #[test]
    fn a_reader_holds_what_it_has_not_read() {
        let ring = Arc::new(Ring::new(50));
        let mut reader = Reader::attach(&ring).unwrap();
        // Nothing is held before the first read.
        for i in 0..6u8 {
            assert!(ring.write(&[&[i; 8]], usize::MAX));
        }
        assert_eq!(read(&mut reader, 1), [[2; 8]]);
        assert!(ring.write(&[&[9; 8]], usize::MAX));
        assert!(!ring.write(&[&[10; 8]], usize::MAX));
        assert_eq!(read(&mut reader, 10).len(), 4);
        assert!(ring.write(&[&[11; 8]], usize::MAX));
        assert_eq!(read(&mut reader, 10), [[11; 8]]);
        drop(reader);
        assert!(ring.state.lock().positions.is_empty());
    }

    #[test]
    fn messages_are_cut_and_readers_counted() {
        let ring = Arc::new(Ring::new(1000));
        assert!(ring.write(&[b"ab", b"cdef", b"g"], 4));
        assert_eq!(ring.contents(), [b"abcd".to_vec()]);
        let all: Vec<_> = (0..MAX_READERS).map(|_| Reader::attach(&ring)).collect();
        assert!(all.iter().all(Option::is_some));
        assert!(Reader::attach(&ring).is_none());
        drop(all);
        assert!(Reader::attach(&ring).is_some());
    }

    #[test]
    fn many_writers_against_a_reader() {
        let ring = Arc::new(Ring::new(2000));
        let mut reader = Reader::attach(&ring).unwrap();
        assert!(read(&mut reader, 1).is_empty());
        let written = std::thread::scope(|scope| {
            let writers: Vec<_> = (0..4u8)
                .map(|w| {
                    let ring = &ring;
                    scope.spawn(move || {
                        (0..5000)
                            .filter(|&i| ring.write(&[&[w; 7][..i % 7 + 1]], usize::MAX))
                            .count()
                    })
                })
                .collect();
            let mut seen = 0;
            while writers.iter().any(|w| !w.is_finished()) {
                for m in read(&mut reader, 50) {
                    assert!(m.iter().all(|&c| c == m[0]));
                    seen += 1;
                }
            }
            seen += read(&mut reader, usize::MAX).len();
            let written: usize = writers.into_iter().map(|w| w.join().unwrap()).sum();
            assert_eq!(seen, written);
            written
        });
        assert!(written > 0);
    }
}
