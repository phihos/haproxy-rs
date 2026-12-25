//! A ring of messages of a fixed size, written by many threads and read by
//! several readers, each at its own pace. A writer never waits: it makes room
//! by forgetting the oldest messages, up to the first one a reader has still to
//! take, and loses its message if that is not enough.
//! C: ring.c: ring_write(), ring_dispatch_messages()
//!
//! With `backing-file` the file holds the ring as C's mapping does.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use hap_core::number::encode_varint;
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

/// Where the head and the tail are in the file, and where its area starts
/// (`struct ring_storage`).
const TAIL_AT: u64 = 64;
const HEAD_AT: u64 = 128;
const AREA_AT: u64 = 192;

#[derive(Debug)]
struct Message {
    /// Where the count before it is, counted from the ring's first byte and
    /// without going round.
    at: u64,
    bytes: Box<[u8]>,
}

#[derive(Debug)]
struct State {
    messages: VecDeque<Message>,
    /// Where the last count is.
    last: u64,
    /// The number of the oldest message kept.
    first: u64,
    /// The numbers the readers have to take next, and how many of them.
    positions: BTreeMap<u64, u32>,
    /// `backing-file`
    file: Option<Arc<File>>,
}

impl State {
    fn end(&self) -> u64 {
        self.first + self.messages.len() as u64
    }

    /// Where the count before the message of number `number` is.
    fn count_at(&self, number: u64) -> u64 {
        let message = self.messages.get((number - self.first) as usize);
        message.map_or(self.last, |m| m.at)
    }

    fn register(&mut self, at: u64, size: u64) {
        *self.positions.entry(at).or_default() += 1;
        self.show_count(at, size);
    }

    fn unregister(&mut self, at: u64, size: u64) {
        if let Some(count) = self.positions.get_mut(&at) {
            *count -= 1;
            if *count == 0 {
                self.positions.remove(&at);
            }
            self.show_count(at, size);
        }
    }

    /// Writes to the file how many readers are before message `number`.
    fn show_count(&self, number: u64, size: u64) {
        let Some(file) = &self.file else {
            return;
        };
        let count = self.positions.get(&number).copied().unwrap_or(0);
        // As a mapping, the file is written without asking how it went.
        let _ = file.write_all_at(&[count as u8], AREA_AT + self.count_at(number) % size);
    }

    /// Writes to the file the newest message and where the ring starts and
    /// ends now.
    fn show_newest(&self, size: u64) {
        let (Some(file), Some(message)) = (&self.file, self.messages.back()) else {
            return;
        };
        let mut bytes = Vec::with_capacity(message.bytes.len() + 4);
        encode_varint(&mut bytes, message.bytes.len() as u64);
        bytes.extend_from_slice(&message.bytes);
        // The count after it, which nobody waits at yet.
        bytes.push(0);
        let start = (message.at + 1) % size;
        let whole = bytes.len().min((size - start) as usize);
        let _ = file.write_all_at(&bytes[..whole], AREA_AT + start);
        let _ = file.write_all_at(&bytes[whole..], AREA_AT);
        let head = self.count_at(self.first) % size;
        let _ = file.write_all_at(&head.to_ne_bytes(), HEAD_AT);
        let _ = file.write_all_at(&((self.last + 1) % size).to_ne_bytes(), TAIL_AT);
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
                last: 0,
                first: 0,
                positions: BTreeMap::new(),
                file: None,
            }),
            size: usize::try_from(size).unwrap_or(usize::MAX),
            readers: AtomicU32::new(0),
            added: Notify::new(),
        }
    }

    /// Keeps the ring in `file`, which the configuration has made an empty
    /// ring of this size.
    pub fn back(&self, file: Arc<File>) {
        self.state.lock().file = Some(file);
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
            let used = |drop: u64| (state.last - state.count_at(state.first + drop)) as usize + 1;
            let mut drop = 0;
            while used(drop) + needed + 2 > self.size
                && drop < state.messages.len() as u64
                && held != Some(state.first + drop)
            {
                drop += 1;
            }
            if used(drop) + needed + 2 > self.size {
                return false;
            }
            state.messages.drain(..drop as usize);
            state.first += drop;
            let at = state.last;
            state.last += needed as u64;
            state.messages.push_back(Message {
                at,
                bytes: message.into_boxed_slice(),
            });
            state.show_newest(self.size as u64);
        }
        if self.readers.load(Ordering::SeqCst) != 0 {
            self.added.notify_waiters();
        }
        true
    }

    #[cfg(test)]
    fn contents(&self) -> Vec<Vec<u8>> {
        let state = self.state.lock();
        state.messages.iter().map(|m| m.bytes.to_vec()).collect()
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
        let size = self.ring.size as u64;
        let mut state = self.ring.state.lock();
        let at = match self.at {
            Some(at) => at,
            None => {
                let at = if new_only { state.end() } else { state.first };
                state.register(at, size);
                self.at = Some(at);
                at
            }
        };
        let mut next = at;
        let mut ended = true;
        for message in state.messages.iter().skip((at - state.first) as usize) {
            if take(&message.bytes) == Took::Nothing {
                ended = false;
                break;
            }
            next += 1;
        }
        if next != at {
            state.unregister(at, size);
            state.register(next, size);
            self.at = Some(next);
        }
        ended
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if let Some(at) = self.at {
            let size = self.ring.size as u64;
            self.ring.state.lock().unregister(at, size);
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
    fn the_file_holds_what_a_mapping_would() {
        let path = std::env::temp_dir().join(format!("haprs-ring-{}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("a new file");
        // The name is not needed any more.
        std::fs::remove_file(&path).expect("our file");
        file.set_len(AREA_AT + 20).expect("room");
        let file = Arc::new(file);
        let ring = Arc::new(Ring::new(20));
        ring.back(file.clone());
        let held = |at: u64, length: usize| {
            let mut bytes = vec![0; length];
            file.read_exact_at(&mut bytes, at).expect("the file");
            bytes
        };
        ring.write(&[b"abcdefg"], 100);
        assert_eq!(held(AREA_AT, 11), b"\0\x07abcdefg\0\0");
        assert_eq!(held(TAIL_AT, 8), 10u64.to_ne_bytes());
        // A reader counts itself before what it has to read next.
        let mut reader = Reader::attach(&ring).expect("room for readers");
        read(&mut reader, 9);
        assert_eq!(held(AREA_AT + 9, 1), [1]);
        // The next one goes round, and the first is forgotten.
        ring.write(&[b"ABCDEFGHIJKL"], 100);
        assert_eq!(held(AREA_AT + 9, 11), b"\x01\x0cABCDEFGHI");
        assert_eq!(held(AREA_AT, 4), b"JKL\0");
        assert_eq!(held(HEAD_AT, 8), 9u64.to_ne_bytes());
        assert_eq!(held(TAIL_AT, 8), 4u64.to_ne_bytes());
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
