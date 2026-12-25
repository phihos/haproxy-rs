//! The dictionary of a session: a server's name or address is sent with a
//! number once and by the number from then on.
//! C: peers.c: dcache_tx_insert(), flush_dcache(), `struct dcache`

use std::sync::Arc;

/// `PEER_STKT_CACHE_MAX_ENTRIES`
pub const ENTRIES: usize = 128;

/// What one peer has been told, and what it has told.
#[derive(Debug)]
pub struct Dictionary {
    /// The values sent, by number.
    pub sent: Box<[Option<Arc<[u8]>>]>,
    /// The number the next new one takes.
    next: usize,
    /// The values received, by number.
    pub received: Box<[Option<Arc<[u8]>>]>,
}

/// The number of a value about to be sent.
pub struct Numbered {
    /// From 0; one more on the wire.
    pub number: usize,
    /// The peer has not been told the value.
    pub new: bool,
}

impl Dictionary {
    pub fn new() -> Dictionary {
        Dictionary {
            sent: vec![None; ENTRIES].into(),
            next: 0,
            received: vec![None; ENTRIES].into(),
        }
    }

    /// The number of `value`, a new one taking the place of the oldest.
    pub fn number(&mut self, value: &Arc<[u8]>) -> Numbered {
        let known = self.sent.iter().position(|v| v.as_ref() == Some(value));
        if let Some(number) = known {
            return Numbered { number, new: false };
        }
        let number = self.next;
        self.sent[number] = Some(value.clone());
        self.next = (number + 1) % ENTRIES;
        Numbered { number, new: true }
    }

    /// The message which was to tell of `number` has not been sent.
    pub fn untold(&mut self, number: usize) {
        self.sent[number] = None;
    }

    /// The session has ended.
    pub fn flush(&mut self) {
        self.sent.fill(None);
        self.received.fill(None);
        self.next = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_go_round() {
        let mut dictionary = Dictionary::new();
        let value = |n: usize| -> Arc<[u8]> { n.to_string().into_bytes().into() };
        for n in 0..ENTRIES {
            let found = dictionary.number(&value(n));
            assert!(found.new && found.number == n);
        }
        assert!(!dictionary.number(&value(5)).new);
        assert_eq!(dictionary.number(&value(1000)).number, 0);
        assert!(dictionary.number(&value(0)).new);
        dictionary.untold(1);
        assert!(dictionary.number(&value(0)).new);
    }
}
