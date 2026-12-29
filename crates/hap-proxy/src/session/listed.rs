//! What `show fd` says of a client's connection which has no stream: how far
//! it has come, noted by the thread which serves it. A word per descriptor,
//! in blocks made as descriptors come into use. Nothing is taken out: what is
//! noted is only read for a connection that is open, and each begins anew.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use hap_http::h1::State;

use parking_lot::Mutex;
use tokio::time::Instant;

const PER_BLOCK: usize = 4096;
type Block = Box<[AtomicU64]>;
/// Room for sixteen million descriptors.
static BLOCKS: [OnceLock<Block>; 4096] = [const { OnceLock::new() }; 4096];
/// What a connection holds of a request head which is not all there: made only where one comes
/// in parts.
static PARTS: [OnceLock<Block>; 4096] = [const { OnceLock::new() }; 4096];

/// The states a request head can be waited for in.
const STATES: [State; 17] = [
    State::RqBefore,
    State::RqBeforeCr,
    State::RqMeth,
    State::RqMethSp,
    State::RqUri,
    State::RqUriSp,
    State::RqVer,
    State::RqLineEnd,
    State::HdrFirst,
    State::HdrName,
    State::HdrCol,
    State::HdrL1Sp,
    State::HdrL1Lf,
    State::HdrL1Lws,
    State::HdrVal,
    State::HdrL2Lf,
    State::HdrL2Lws,
];
/// What the deadlines count from, in milliseconds.
static BASE: OnceLock<Instant> = OnceLock::new();

/// Where a connection without a stream stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stands {
    /// Its handshakes go on: a PROXY protocol header, a NetScaler one, TLS.
    Shaking { proxy: bool, cip: bool },
    /// HTTP/1 waits for a request, the next one after a response or the first.
    H1 {
        next: bool,
        expires: Option<Instant>,
        /// A part of a request head is held ([`part`]).
        partial: bool,
    },
    /// HTTP/2 has no stream.
    H2,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Noted {
    pub thread: usize,
    /// A PROXY protocol header has come.
    pub rcvd_proxy: bool,
    pub stands: Stands,
    /// The glitches of the connection as of then.
    pub glitches: u32,
}

/// What the word has room for. A count of as much or more is in [`MANY`].
const MOST_GLITCHES: u32 = 0xfff;
/// By descriptor, those of the few connections which have that many.
static MANY: Mutex<BTreeMap<usize, u32>> = Mutex::new(BTreeMap::new());

fn keep_many(fd: usize, glitches: u32) {
    if glitches >= MOST_GLITCHES {
        MANY.lock().insert(fd, glitches);
    }
}

fn pack(noted: Noted, base: Instant) -> u64 {
    let (state, a, b, expires) = match noted.stands {
        Stands::Shaking { proxy, cip } => (1, proxy, cip, None),
        Stands::H1 {
            next,
            expires,
            partial,
        } => (2, next, partial, expires),
        Stands::H2 => (3, false, false, None),
    };
    // 0 for never; the clock wraps after 49 days, as C's ticks do.
    let expires = expires.map_or(0, |at| {
        (at.saturating_duration_since(base).as_millis() as u32).max(1)
    });
    state
        | u64::from(a) << 2
        | u64::from(b) << 3
        | u64::from(noted.rcvd_proxy) << 4
        | ((noted.thread as u64) & 0xfff) << 8
        | u64::from(noted.glitches.min(MOST_GLITCHES)) << 20
        | u64::from(expires) << 32
}

fn unpack(word: u64, base: Instant) -> Option<Noted> {
    let (a, b) = (word & 4 != 0, word & 8 != 0);
    let expires = (word >> 32) as u32;
    let expires =
        (expires != 0).then(|| base + std::time::Duration::from_millis(u64::from(expires)));
    let stands = match word & 3 {
        1 => Stands::Shaking { proxy: a, cip: b },
        2 => Stands::H1 {
            next: a,
            expires,
            partial: b,
        },
        3 => Stands::H2,
        _ => return None,
    };
    Some(Noted {
        thread: (word >> 8) as usize & 0xfff,
        rcvd_proxy: word & 16 != 0,
        stands,
        glitches: (word >> 20) as u32 & MOST_GLITCHES,
    })
}

/// Notes where the connection of descriptor `fd` stands.
pub(crate) fn note(fd: Option<i32>, noted: Noted) {
    let Some(fd) = fd.and_then(|fd| usize::try_from(fd).ok()) else {
        return;
    };
    let Some(block) = BLOCKS.get(fd / PER_BLOCK) else {
        return;
    };
    let block = block.get_or_init(|| (0..PER_BLOCK).map(|_| AtomicU64::new(0)).collect());
    let base = *BASE.get_or_init(Instant::now);
    keep_many(fd, noted.glitches);
    block[fd % PER_BLOCK].store(pack(noted, base), Ordering::Relaxed);
}

/// A part of a request head: how many bytes of it are held, where they begin in the buffer C
/// would hold them in, and how far the parser has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Part {
    pub held: usize,
    pub head: usize,
    pub state: State,
}

/// Notes what descriptor `fd` holds; a [`Stands::H1`] with `partial` says that it is current.
pub(crate) fn note_part(fd: Option<i32>, part: Part) {
    let Some(fd) = fd.and_then(|fd| usize::try_from(fd).ok()) else {
        return;
    };
    let Some(block) = PARTS.get(fd / PER_BLOCK) else {
        return;
    };
    let block = block.get_or_init(|| (0..PER_BLOCK).map(|_| AtomicU64::new(0)).collect());
    let state = STATES.iter().position(|&s| s == part.state).unwrap_or(0);
    let held = u32::try_from(part.held).unwrap_or(u32::MAX);
    let head = (part.head as u64).min(0x00ff_ffff);
    let word = u64::from(held) | head << 32 | (state as u64) << 56;
    block[fd % PER_BLOCK].store(word, Ordering::Relaxed);
}

/// What [`note_part`] last noted of descriptor `fd`.
pub(crate) fn part(fd: i32) -> Option<Part> {
    let fd = usize::try_from(fd).ok()?;
    let word = PARTS.get(fd / PER_BLOCK)?.get()?[fd % PER_BLOCK].load(Ordering::Relaxed);
    Some(Part {
        held: word as u32 as usize,
        head: (word >> 32) as usize & 0x00ff_ffff,
        state: *STATES.get((word >> 56) as usize)?,
    })
}

/// Changes the glitches of what was last noted of descriptor `fd`, which a request has just
/// added to.
pub(crate) fn note_glitches(fd: Option<i32>, glitches: u32) {
    let Some(fd) = fd.and_then(|fd| usize::try_from(fd).ok()) else {
        return;
    };
    let Some(block) = BLOCKS.get(fd / PER_BLOCK).and_then(OnceLock::get) else {
        return;
    };
    keep_many(fd, glitches);
    let word = &block[fd % PER_BLOCK];
    let others = word.load(Ordering::Relaxed) & !(u64::from(MOST_GLITCHES) << 20);
    let glitches = u64::from(glitches.min(MOST_GLITCHES)) << 20;
    word.store(others | glitches, Ordering::Relaxed);
}

/// What was last noted of descriptor `fd`.
pub(crate) fn noted(fd: i32) -> Option<Noted> {
    let fd = usize::try_from(fd).ok()?;
    let block = BLOCKS.get(fd / PER_BLOCK)?.get()?;
    let word = block[fd % PER_BLOCK].load(Ordering::Relaxed);
    let mut noted = unpack(word, *BASE.get()?)?;
    if noted.glitches == MOST_GLITCHES {
        noted.glitches = MANY.lock().get(&fd).copied().unwrap_or(MOST_GLITCHES);
    }
    Some(noted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_noted_is_read_back() {
        let at = Instant::now() + std::time::Duration::from_secs(20);
        let next = Stands::H1 {
            next: true,
            expires: Some(at),
            partial: true,
        };
        let read = Part {
            held: 8,
            head: 67,
            state: State::RqVer,
        };
        note_part(Some(70_000), read);
        assert_eq!(part(70_000), Some(read));
        let shaking = Stands::Shaking {
            proxy: true,
            cip: false,
        };
        for stands in [next, shaking, Stands::H2] {
            note(
                Some(70_000),
                Noted {
                    thread: 65,
                    rcvd_proxy: true,
                    stands,
                    glitches: 3,
                },
            );
            let read = noted(70_000).expect("noted");
            assert_eq!((read.thread, read.rcvd_proxy, read.glitches), (65, true, 3));
            match (read.stands, stands) {
                (Stands::H1 { expires, .. }, Stands::H1 { .. }) => {
                    let off = at.saturating_duration_since(expires.expect("set"));
                    assert!(off.as_millis() <= 1);
                }
                (read, stands) => assert_eq!(read, stands),
            }
        }
        assert!(noted(70_001).is_none());
        note_glitches(Some(70_000), 5000);
        assert_eq!(noted(70_000).map(|noted| noted.glitches), Some(5000));
    }
}
