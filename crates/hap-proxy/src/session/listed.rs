//! What `show fd` says of a client's connection which has no stream: how far
//! it has come, noted by the thread which serves it. A word per descriptor,
//! in blocks made as descriptors come into use. Nothing is taken out: what is
//! noted is only read for a connection that is open, and each begins anew.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::time::Instant;

const PER_BLOCK: usize = 4096;
type Block = Box<[AtomicU64]>;
/// Room for sixteen million descriptors.
static BLOCKS: [OnceLock<Block>; 4096] = [const { OnceLock::new() }; 4096];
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
}

fn pack(noted: Noted, base: Instant) -> u64 {
    let (state, a, b, expires) = match noted.stands {
        Stands::Shaking { proxy, cip } => (1, proxy, cip, None),
        Stands::H1 { next, expires } => (2, next, false, expires),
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
        | u64::from(expires) << 32
}

fn unpack(word: u64, base: Instant) -> Option<Noted> {
    let (a, b) = (word & 4 != 0, word & 8 != 0);
    let expires = (word >> 32) as u32;
    let expires =
        (expires != 0).then(|| base + std::time::Duration::from_millis(u64::from(expires)));
    let stands = match word & 3 {
        1 => Stands::Shaking { proxy: a, cip: b },
        2 => Stands::H1 { next: a, expires },
        3 => Stands::H2,
        _ => return None,
    };
    Some(Noted {
        thread: (word >> 8) as usize & 0xfff,
        rcvd_proxy: word & 16 != 0,
        stands,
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
    block[fd % PER_BLOCK].store(pack(noted, base), Ordering::Relaxed);
}

/// What was last noted of descriptor `fd`.
pub(crate) fn noted(fd: i32) -> Option<Noted> {
    let fd = usize::try_from(fd).ok()?;
    let block = BLOCKS.get(fd / PER_BLOCK)?.get()?;
    let word = block[fd % PER_BLOCK].load(Ordering::Relaxed);
    unpack(word, *BASE.get()?)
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
        };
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
                },
            );
            let read = noted(70_000).expect("noted");
            assert_eq!((read.thread, read.rcvd_proxy), (65, true));
            match (read.stands, stands) {
                (Stands::H1 { expires, .. }, Stands::H1 { .. }) => {
                    let off = at.saturating_duration_since(expires.expect("set"));
                    assert!(off.as_millis() <= 1);
                }
                (read, stands) => assert_eq!(read, stands),
            }
        }
        assert!(noted(70_001).is_none());
    }
}
