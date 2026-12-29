//! The bytes of a name, a value or a part of a start line. Most are short and
//! need no memory of their own: a request and its response have some twenty of
//! them. The longer ones of a head which was parsed are parts of one copy of it,
//! as HTX holds them all in one buffer.

use std::borrow::Borrow;
use std::ops::{Deref, DerefMut, Range};
use std::sync::Arc;

/// As long as this, the bytes are kept in place: the type is then no larger
/// than a vector and a word.
const INLINE: usize = 23;

/// Where the bytes are. Their number is beside this, so that asking for it,
/// which the size of each block does, needs no look at which case it is.
#[derive(Clone)]
enum Repr {
    Inline([u8; INLINE]),
    /// A part, from `start`, of a buffer which other texts may share. A change
    /// makes a copy.
    Shared { buf: Arc<[u8]>, start: u32 },
    /// Bytes of its own which have been edited, or came as a vector.
    Own(Box<Vec<u8>>),
}

/// Bytes which are read as a slice and edited as a `Vec<u8>` is.
#[derive(Clone)]
pub struct Text {
    repr: Repr,
    len: u32,
}

/// The number of bytes of a text. No message holds as many as this counts.
#[inline]
fn count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

impl Default for Text {
    fn default() -> Text {
        Text {
            repr: Repr::Inline([0; INLINE]),
            len: 0,
        }
    }
}

/// Where the parts of a head lie which are too long to be kept in place.
#[derive(Debug, Clone, Default)]
pub(crate) struct Span(Option<(usize, usize)>);

impl Span {
    /// Takes note of a part of the input which a message is to hold.
    #[inline]
    pub fn add(&mut self, part: &Range<usize>) {
        if part.len() > INLINE {
            self.0 = Some(match self.0 {
                Some((from, to)) => (from.min(part.start), to.max(part.end)),
                None => (part.start, part.end),
            });
        }
    }
}

/// A copy of the longer parts of a head, from which [`Text`]s are made.
pub(crate) struct Kept<'a> {
    input: &'a [u8],
    /// The copy, and where in the input it begins.
    copy: Option<(Arc<[u8]>, usize)>,
}

impl<'a> Kept<'a> {
    /// Copies what lies between the long parts of `input` that `span` took
    /// note of, at once.
    pub fn new(input: &'a [u8], span: Span) -> Kept<'a> {
        let copy = span
            .0
            .map(|(from, to)| (Arc::from(&input[from..to]), from));
        Kept { input, copy }
    }

    /// The bytes at `part`, which the [`Span`] has seen if it is long.
    #[inline]
    pub fn text(&self, part: Range<usize>) -> Text {
        let len = count(part.len());
        if part.len() <= INLINE {
            return Text {
                repr: self.inline(part),
                len,
            };
        }
        if let Some((copy, from)) = &self.copy
            && let Some(start) = part.start.checked_sub(*from)
            && let Ok(end) = u32::try_from(part.end - from)
            && end as usize <= copy.len()
        {
            return Text {
                repr: Repr::Shared {
                    buf: copy.clone(),
                    start: start as u32,
                },
                len,
            };
        }
        Text::from(&self.input[part])
    }

    /// A header name at `part`, in lower case.
    #[inline]
    pub fn name(&self, part: Range<usize>) -> Text {
        let mut text = self.text(part);
        match &mut text.repr {
            // the whole room at once, whatever the length
            Repr::Inline(bytes) => bytes.make_ascii_lowercase(),
            _ => text.make_ascii_lowercase(),
        }
        text
    }

    /// The short form of `part`. Where the input goes on far enough the whole
    /// room is copied, which needs no call for the length.
    #[inline]
    fn inline(&self, part: Range<usize>) -> Repr {
        match self.input.get(part.start..).and_then(<[u8]>::first_chunk) {
            Some(chunk) => Repr::Inline(*chunk),
            None => {
                let mut bytes = [0; INLINE];
                bytes[..part.len()].copy_from_slice(&self.input[part]);
                Repr::Inline(bytes)
            }
        }
    }
}

impl Text {
    pub fn new() -> Text {
        Text::default()
    }

    /// A header name, which a message keeps in lower case.
    pub fn lowercased(bytes: &[u8]) -> Text {
        let mut text = Text::from(bytes);
        text.make_ascii_lowercase();
        text
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        let len = self.len();
        match &self.repr {
            Repr::Inline(bytes) => &bytes[..len.min(INLINE)],
            Repr::Shared { buf, start } => &buf[*start as usize..][..len],
            Repr::Own(bytes) => &bytes[..len],
        }
    }

    /// The bytes as a vector of this text's own, which `change` may resize.
    fn edit(&mut self, change: impl FnOnce(&mut Vec<u8>)) {
        let mut bytes = std::mem::take(self).into_vec();
        change(&mut bytes);
        *self = Text::from(bytes);
    }

    /// Puts `new` where the bytes of `old` are.
    pub fn splice(&mut self, old: Range<usize>, new: &[u8]) {
        self.edit(|bytes| drop(bytes.splice(old, new.iter().copied())));
    }

    /// Takes the bytes of `range` out.
    pub fn remove(&mut self, range: Range<usize>) {
        self.edit(|bytes| drop(bytes.drain(range)));
    }

    pub fn truncate(&mut self, to: usize) {
        self.len = self.len.min(count(to));
        if let Repr::Own(bytes) = &mut self.repr {
            bytes.truncate(to);
        }
    }

    pub fn push(&mut self, byte: u8) {
        self.extend([byte]);
    }

    /// As a vector of its own, which short and shared bytes get only now.
    pub fn into_vec(self) -> Vec<u8> {
        match self.repr {
            Repr::Own(bytes) => *bytes,
            _ => self.as_slice().to_vec(),
        }
    }
}

impl Deref for Text {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for Text {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        if matches!(self.repr, Repr::Shared { .. }) {
            self.repr = Repr::Own(Box::new(self.as_slice().to_vec()));
        }
        let len = self.len as usize;
        match &mut self.repr {
            Repr::Inline(bytes) => &mut bytes[..len.min(INLINE)],
            Repr::Own(bytes) => &mut bytes[..len],
            Repr::Shared { .. } => &mut [],
        }
    }
}

impl std::fmt::Debug for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for Text {
    fn eq(&self, other: &Text) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Text {}

impl PartialOrd for Text {
    fn partial_cmp(&self, other: &Text) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Text {
    fn cmp(&self, other: &Text) -> std::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl std::hash::Hash for Text {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl AsRef<[u8]> for Text {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for Text {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl From<&[u8]> for Text {
    fn from(bytes: &[u8]) -> Text {
        let repr = if bytes.len() <= INLINE {
            let mut inline = [0; INLINE];
            inline[..bytes.len()].copy_from_slice(bytes);
            Repr::Inline(inline)
        } else {
            Repr::Shared {
                buf: Arc::from(bytes),
                start: 0,
            }
        };
        Text {
            repr,
            len: count(bytes.len()),
        }
    }
}

impl<const N: usize> From<&[u8; N]> for Text {
    fn from(bytes: &[u8; N]) -> Text {
        Text::from(&bytes[..])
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
        if bytes.len() > INLINE {
            Text {
                len: count(bytes.len()),
                repr: Repr::Own(Box::new(bytes)),
            }
        } else {
            Text::from(&bytes[..])
        }
    }
}

impl From<Text> for Vec<u8> {
    fn from(text: Text) -> Vec<u8> {
        text.into_vec()
    }
}

impl Extend<u8> for Text {
    fn extend<I: IntoIterator<Item = u8>>(&mut self, bytes: I) {
        match &mut self.repr {
            Repr::Own(own) => {
                own.extend(bytes);
                self.len = count(own.len());
            }
            _ => self.edit(|own| own.extend(bytes)),
        }
    }
}

impl FromIterator<u8> for Text {
    fn from_iter<I: IntoIterator<Item = u8>>(bytes: I) -> Text {
        Text::from(bytes.into_iter().collect::<Vec<u8>>())
    }
}

macro_rules! equals {
    ($($other:ty),*) => {$(
        impl PartialEq<$other> for Text {
            fn eq(&self, other: &$other) -> bool {
                self.as_slice() == &other[..]
            }
        }

        impl PartialEq<Text> for $other {
            fn eq(&self, text: &Text) -> bool {
                &self[..] == text.as_slice()
            }
        }
    )*};
}
equals!([u8], &[u8], Vec<u8>);

impl<const N: usize> PartialEq<[u8; N]> for Text {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.as_slice() == &other[..]
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Text {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.as_slice() == &other[..]
    }
}

#[cfg(test)]
mod tests;
