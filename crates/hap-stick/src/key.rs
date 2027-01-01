//! Keys: the bytes entries are found by.
//! C: stick_table.c: smp_to_stkey(), stksess_setkey()

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::settings::KeyType;
use crate::table::Table;

/// A value which is to be a key, already of the table's type.
#[derive(Debug, Clone, Copy)]
pub enum KeyValue<'a> {
    Integer(u32),
    Ip(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Str(&'a [u8]),
    Binary(&'a [u8]),
}

/// The bytes of a key as a table keeps and compares them.
#[derive(Debug, Clone)]
pub struct Key<'a>(Bytes<'a>);

/// Where the bytes of a [`Key`] are. Most keys are made of a value which has
/// gone by the time the key is used, and are short: a request which is tracked
/// by its address or a number allocates nothing for its key.
#[derive(Debug, Clone)]
enum Bytes<'a> {
    Borrowed(&'a [u8]),
    Short(u8, [u8; SHORT]),
    Long(Box<[u8]>),
}

impl PartialEq for Key<'_> {
    fn eq(&self, other: &Key<'_>) -> bool {
        self.bytes() == other.bytes()
    }
}

impl Eq for Key<'_> {}

impl<'a> Bytes<'a> {
    fn copy(bytes: &[u8]) -> Bytes<'a> {
        let mut short = [0; SHORT];
        match short.get_mut(..bytes.len()) {
            Some(room) => {
                room.copy_from_slice(bytes);
                Bytes::Short(bytes.len() as u8, short)
            }
            None => Bytes::Long(bytes.into()),
        }
    }
}

impl Key<'_> {
    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            Bytes::Borrowed(bytes) => bytes,
            Bytes::Short(len, bytes) => &bytes[..usize::from(*len)],
            Bytes::Long(bytes) => bytes,
        }
    }

    /// The key without the value it was made from, to use later.
    pub fn into_owned(self) -> Key<'static> {
        Key(match self.0 {
            Bytes::Borrowed(bytes) => Bytes::copy(bytes),
            Bytes::Short(len, bytes) => Bytes::Short(len, bytes),
            Bytes::Long(bytes) => Bytes::Long(bytes),
        })
    }

    /// The key of the bytes a table keeps, as a peer sends them.
    pub fn from_bytes(bytes: &[u8]) -> Key<'_> {
        Key(Bytes::Borrowed(bytes))
    }
}

impl Table {
    /// The key for `value` in this table, `None` if it cannot be one. Strings
    /// stop at a NUL and are cut to `len`, binary blocks are cut or filled
    /// with zeros to `len`. An integer is kept in the host's byte order.
    pub fn key<'a>(&self, value: KeyValue<'a>) -> Option<Key<'a>> {
        let settings = self.settings();
        let size = usize::try_from(settings.key_size).unwrap_or(usize::MAX);
        let bytes: Bytes<'a> = match (settings.key_type, value) {
            (KeyType::Integer, KeyValue::Integer(v)) => Bytes::copy(&v.to_ne_bytes()),
            (KeyType::Ip, KeyValue::Ip(a)) => Bytes::copy(&a.octets()),
            (KeyType::Ipv6, KeyValue::Ipv6(a)) => Bytes::copy(&a.octets()),
            (KeyType::Str, KeyValue::Str(s)) => {
                Bytes::Borrowed(cut_string(s, size.saturating_sub(1)))
            }
            (KeyType::Binary, KeyValue::Binary(b)) => {
                if b.len() >= size {
                    Bytes::Borrowed(&b[..size])
                } else {
                    // C fills a buffer of `tune.bufsize` bytes.
                    if size > settings.bufsize as usize {
                        return None;
                    }
                    let mut filled = b.to_vec();
                    filled.resize(size, 0);
                    Bytes::Long(filled.into())
                }
            }
            _ => return None,
        };
        Some(Key(bytes))
    }

    /// What an entry made for `key` is found by. A string is cut again where
    /// a whole update would not fit in a buffer (`stksess_setkey`).
    pub fn stored<'k>(&self, key: &'k [u8]) -> &'k [u8] {
        let settings = self.settings();
        if settings.key_type != KeyType::Str {
            return key;
        }
        let room = settings.bufsize.saturating_sub(settings.message_size) as usize;
        key.get(..room).unwrap_or(key)
    }
}

/// The bytes of a key as its entry keeps them. Short ones, which addresses,
/// numbers and most names are, lie in the entry itself: comparing keys then
/// reads no other memory, and there is one allocation less.
#[derive(Debug)]
pub(crate) enum Stored {
    Short(u8, [u8; SHORT]),
    Long(Box<[u8]>),
}

/// The most a [`Stored`] keeps in place, with which it is no larger than for a
/// long one.
const SHORT: usize = 22;

impl From<&[u8]> for Stored {
    fn from(key: &[u8]) -> Stored {
        let mut bytes = [0; SHORT];
        match bytes.get_mut(..key.len()) {
            Some(room) => {
                room.copy_from_slice(key);
                Stored::Short(key.len() as u8, bytes)
            }
            None => Stored::Long(key.into()),
        }
    }
}

impl std::ops::Deref for Stored {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Stored::Short(len, bytes) => &bytes[..usize::from(*len)],
            Stored::Long(bytes) => bytes,
        }
    }
}

/// The string `text` up to a NUL, at most `most` bytes of it.
fn cut_string(text: &[u8], most: usize) -> &[u8] {
    let text = text.get(..most).unwrap_or(text);
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_to_be_used_later_is_the_same_short_or_long() {
        for len in [0, 4, 16, SHORT, SHORT + 1, 300] {
            let bytes = vec![7; len];
            let borrowed = Key::from_bytes(&bytes);
            let owned = borrowed.clone().into_owned();
            drop(bytes);
            assert_eq!(owned.bytes(), vec![7; len]);
            assert_eq!(owned.clone().into_owned(), owned);
        }
    }
}
