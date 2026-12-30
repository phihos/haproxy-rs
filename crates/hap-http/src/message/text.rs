//! The bytes of a name, a value or a part of a start line. Most are short and
//! need no memory of their own: a request and its response have some twenty of
//! them.

use smallvec::SmallVec;
use std::borrow::Borrow;
use std::ops::{Deref, DerefMut};

/// As long as this, the bytes are kept in place: the type is then no larger
/// than a vector.
const INLINE: usize = 16;

/// Bytes which are edited as a `Vec<u8>` is.
#[derive(Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Text(SmallVec<[u8; INLINE]>);

impl Clone for Text {
    // As one copy: the `SmallVec` clones an element at a time.
    fn clone(&self) -> Text {
        Text(SmallVec::from_slice(&self.0))
    }
}

impl Text {
    pub fn new() -> Text {
        Text::default()
    }

    /// A header name, which a message keeps in lower case.
    pub fn lowercased(bytes: &[u8]) -> Text {
        match in_place(bytes) {
            // The whole place, of a length known here.
            Some(mut place) => {
                place.make_ascii_lowercase();
                Text(SmallVec::from_buf_and_len(place, bytes.len()))
            }
            None => {
                let mut text = Text::from(bytes);
                text.make_ascii_lowercase();
                text
            }
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Puts `new` where the bytes of `old` are.
    pub fn splice(&mut self, old: std::ops::Range<usize>, new: &[u8]) {
        self.0.drain(old.clone());
        self.0.insert_from_slice(old.start, new);
    }

    /// As a vector of its own, which short bytes get only now.
    pub fn into_vec(self) -> Vec<u8> {
        self.0.into_vec()
    }
}

impl Deref for Text {
    type Target = SmallVec<[u8; INLINE]>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Text {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl AsRef<[u8]> for Text {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8]> for Text {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}

/// The bytes of a short text in their place, taken as two overlapping words:
/// a copy of a length known only here is a call.
#[inline]
fn in_place(bytes: &[u8]) -> Option<[u8; INLINE]> {
    let len = bytes.len();
    let mut place = [0; INLINE];
    if let (Some(first), Some(last)) = (bytes.first_chunk::<8>(), bytes.last_chunk::<8>()) {
        if len > INLINE {
            return None;
        }
        place[..8].copy_from_slice(first);
        place[len - 8..len].copy_from_slice(last);
    } else if let (Some(first), Some(last)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>()) {
        place[..4].copy_from_slice(first);
        place[len - 4..len].copy_from_slice(last);
    } else {
        for (to, &from) in place.iter_mut().zip(bytes) {
            *to = from;
        }
    }
    Some(place)
}

impl From<&[u8]> for Text {
    #[inline]
    fn from(bytes: &[u8]) -> Text {
        Text(match in_place(bytes) {
            Some(place) => SmallVec::from_buf_and_len(place, bytes.len()),
            None => SmallVec::from_slice(bytes),
        })
    }
}

impl<const N: usize> From<&[u8; N]> for Text {
    fn from(bytes: &[u8; N]) -> Text {
        Text(SmallVec::from_slice(bytes))
    }
}

impl From<&str> for Text {
    fn from(text: &str) -> Text {
        Text::from(text.as_bytes())
    }
}

/// Keeps the vector's memory when the bytes are long.
impl From<Vec<u8>> for Text {
    fn from(bytes: Vec<u8>) -> Text {
        Text(if bytes.len() > INLINE {
            SmallVec::from_vec(bytes)
        } else {
            SmallVec::from_slice(&bytes)
        })
    }
}

impl From<Text> for Vec<u8> {
    fn from(text: Text) -> Vec<u8> {
        text.into_vec()
    }
}

impl Extend<u8> for Text {
    fn extend<I: IntoIterator<Item = u8>>(&mut self, bytes: I) {
        self.0.extend(bytes);
    }
}

impl FromIterator<u8> for Text {
    fn from_iter<I: IntoIterator<Item = u8>>(bytes: I) -> Text {
        Text(bytes.into_iter().collect())
    }
}

macro_rules! equals {
    ($($other:ty),*) => {$(
        impl PartialEq<$other> for Text {
            fn eq(&self, other: &$other) -> bool {
                self.0[..] == other[..]
            }
        }

        impl PartialEq<Text> for $other {
            fn eq(&self, text: &Text) -> bool {
                self[..] == text.0[..]
            }
        }
    )*};
}
equals!([u8], &[u8], Vec<u8>);

impl<const N: usize> PartialEq<[u8; N]> for Text {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.0[..] == other[..]
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Text {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.0[..] == other[..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_bytes_of_every_length() {
        let all: Vec<u8> = (0..=u8::MAX).collect();
        for len in 0..=40 {
            for from in [0, 1, 200] {
                let bytes = &all[from..from + len];
                assert_eq!(Text::from(bytes), *bytes);
                assert_eq!(Text::lowercased(bytes), bytes.to_ascii_lowercase());
                assert_eq!(Text::from(bytes).spilled(), len > INLINE);
            }
        }
    }
}
