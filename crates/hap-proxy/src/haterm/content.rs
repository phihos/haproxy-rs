//! The bytes of the responses, which C builds once in buffers of 16 kB.

use std::sync::LazyLock;

use crate::runtime::random;

const SIZE: usize = 16384;
const LINE: u64 = 50;

/// The common response: lines of 50 bytes.
static LINES: LazyLock<[u8; SIZE]> = LazyLock::new(|| {
    std::array::from_fn(|i| match (i % 50, i % 10) {
        (49, _) => b'\n',
        (_, 0) => b'.',
        (_, digit) => b'0' + digit as u8,
    })
});

/// That of `?k=1`.
static ONES: [u8; SIZE] = [b'1'; SIZE];

/// That of `?R=1`, the same for all responses of the process.
static RANDOM: LazyLock<[u8; SIZE]> =
    LazyLock::new(|| std::array::from_fn(|_| (random() >> 16) as u8));

/// Which of them a response is made of.
#[derive(Debug, Clone, Copy)]
pub(super) enum Content {
    Lines,
    Ones,
    Random,
}

impl Content {
    /// What may be added at once after `added` bytes: the pattern as far as
    /// its buffer goes, `most` bytes at most.
    pub(super) fn next(self, added: u64, most: u64) -> &'static [u8] {
        let (buffer, period): (&[u8], u64) = match self {
            Content::Lines => (&LINES[..], LINE),
            Content::Ones => (&ONES[..], SIZE as u64),
            Content::Random => (&RANDOM[..], SIZE as u64),
        };
        let rest = &buffer[(added % period) as usize..];
        &rest[..rest.len().min(usize::try_from(most).unwrap_or(usize::MAX))]
    }
}

/// The help page of `/?`.
pub(super) fn help() -> Vec<u8> {
    [
        b"HAProxy's dummy HTTP server for benchmarks - version ",
        hap_core::version::version().as_bytes(),
        include_bytes!("help.txt"),
    ]
    .concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_fifty_bytes_and_go_on_across_buffers() {
        assert_eq!(Content::Lines.next(0, 12), b".123456789.1");
        assert_eq!(Content::Lines.next(49, 3), b"\n.1");
        let whole = Content::Lines.next(0, u64::MAX).len() as u64;
        assert_eq!(whole, 16384);
        assert_eq!(Content::Lines.next(whole, 1), Content::Lines.next(34, 1));
        assert_eq!(Content::Ones.next(16383, 9), b"1");
    }
}
