//! The static table and the dynamic one of a decoder.
//! C: hpack-tbl.c, hpack-tbl.h

use std::collections::VecDeque;

/// `tune.h2.header-table-size` when unset.
pub const DEFAULT_TABLE_SIZE: usize = 4096;

/// What each entry costs on top of its name and value.
const ENTRY_OVERHEAD: usize = 32;

/// RFC 7541 appendix A; index 1 is the first entry here.
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// The dynamic table: newest entry first, evicted by size as the protocol
/// counts it. C stores it in one buffer, which changes nothing that shows.
#[derive(Debug, Clone)]
pub struct Table {
    /// Name and value of an entry in one allocation, and the name's length.
    entries: VecDeque<(Box<[u8]>, usize)>,
    /// Bytes of names and values.
    bytes: usize,
    size: usize,
}

impl Table {
    pub fn new(size: usize) -> Table {
        Table {
            entries: VecDeque::new(),
            bytes: 0,
            size,
        }
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Name and value of the dynamic entry with position `at`, 0 the newest.
    pub fn get(&self, at: usize) -> Option<(&[u8], &[u8])> {
        let (data, name_len) = self.entries.get(at)?;
        Some(data.split_at(*name_len))
    }

    fn fits(&self, len: usize) -> bool {
        (self.entries.len() + 1) * ENTRY_OVERHEAD + self.bytes + len <= self.size
    }

    /// Evicts the oldest entries until the new one fits. One larger than the
    /// table empties it and is not stored.
    pub fn insert(&mut self, name: &[u8], value: &[u8]) {
        let len = name.len() + value.len();
        // In a full table of headers which repeat, the entry which leaves is
        // as long as the one which comes: its memory is used again.
        let mut left = None;
        while !self.fits(len) {
            let Some((data, _)) = self.entries.pop_back() else {
                return;
            };
            self.bytes -= data.len();
            left = Some(data);
        }
        self.bytes += len;
        let data = match left.filter(|left| left.len() == len) {
            Some(mut data) => {
                let (head, tail) = data.split_at_mut(name.len());
                head.copy_from_slice(name);
                tail.copy_from_slice(value);
                data
            }
            None => [name, value].concat().into_boxed_slice(),
        };
        self.entries.push_front((data, name.len()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_by_size() {
        let mut t = Table::new(100);
        t.insert(b"a", b"1");
        t.insert(b"b", b"2");
        assert_eq!(t.len(), 2);
        t.insert(b"c", b"3");
        assert_eq!(t.len(), 2);
        assert_eq!(t.get(0), Some((&b"c"[..], &b"3"[..])));
        assert_eq!(t.get(1), Some((&b"b"[..], &b"2"[..])));
        t.insert(&[b'x'; 40], &[b'y'; 28]);
        assert_eq!(t.len(), 1);
        t.insert(&[b'x'; 40], &[b'y'; 29]);
        assert!(t.is_empty());
    }
}
