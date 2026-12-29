//! The bytes of a name, a value or a part of a start line. Most are short and
//! need no memory of their own: a request and its response have some twenty of
//! them. The longer ones of a head which was parsed are parts of one copy of it,
//! as HTX holds them all in one buffer.

use std::borrow::Borrow;
use std::ops::{Deref, DerefMut, Range};
use std::sync::Arc;

/// As long as this, the bytes are kept in place: the type is then no larger
/// than the other forms of it.
const INLINE: usize = 30;

#[derive(Clone)]
enum Repr {
    Inline {
        len: u8,
        bytes: [u8; INLINE],
    },
    Own(Vec<u8>),
    /// A part of a buffer which other texts share. A change makes a copy.
    Shared {
        buf: Arc<[u8]>,
        start: u32,
        len: u32,
    },
}

/// Bytes which are read as a slice and edited as a `Vec<u8>` is.
#[derive(Clone)]
pub struct Text(Repr);

impl Default for Text {
    fn default() -> Text {
        Text(Repr::Inline {
            len: 0,
            bytes: [0; INLINE],
        })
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
        if part.len() <= INLINE {
            return Text(self.inline(part));
        }
        if let Some((copy, from)) = &self.copy
            && let Some(start) = part.start.checked_sub(*from)
            && let Ok(end) = u32::try_from(part.end - from)
            && end as usize <= copy.len()
        {
            return Text(Repr::Shared {
                buf: copy.clone(),
                start: start as u32,
                len: end - start as u32,
            });
        }
        Text::from(&self.input[part])
    }

    /// A header name at `part`, in lower case.
    #[inline]
    pub fn name(&self, part: Range<usize>) -> Text {
        let mut text = self.text(part);
        match &mut text.0 {
            // the whole room at once, whatever the length
            Repr::Inline { bytes, .. } => bytes.make_ascii_lowercase(),
            _ => text.make_ascii_lowercase(),
        }
        text
    }

    /// The short form of `part`. Where the input goes on far enough the whole
    /// room is copied, which needs no call for the length.
    #[inline]
    fn inline(&self, part: Range<usize>) -> Repr {
        let len = part.len();
        let bytes = match self.input.get(part.start..).and_then(<[u8]>::first_chunk) {
            Some(chunk) => *chunk,
            None => {
                let mut bytes = [0; INLINE];
                bytes[..len].copy_from_slice(&self.input[part]);
                bytes
            }
        };
        Repr::Inline {
            len: len as u8,
            bytes,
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
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Repr::Own(bytes) => bytes,
            Repr::Shared { buf, start, len } => &buf[*start as usize..][..*len as usize],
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
        match &mut self.0 {
            Repr::Inline { len, .. } => *len = usize::from(*len).min(to) as u8,
            Repr::Own(bytes) => bytes.truncate(to),
            Repr::Shared { len, .. } => *len = (*len as usize).min(to) as u32,
        }
    }

    pub fn push(&mut self, byte: u8) {
        self.extend([byte]);
    }

    /// As a vector of its own, which short and shared bytes get only now.
    pub fn into_vec(self) -> Vec<u8> {
        match self.0 {
            Repr::Own(bytes) => bytes,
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
        if matches!(self.0, Repr::Shared { .. }) {
            self.0 = Repr::Own(self.as_slice().to_vec());
        }
        match &mut self.0 {
            Repr::Inline { len, bytes } => &mut bytes[..usize::from(*len)],
            Repr::Own(bytes) => bytes,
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
        if bytes.len() <= INLINE {
            let mut inline = [0; INLINE];
            inline[..bytes.len()].copy_from_slice(bytes);
            Text(Repr::Inline {
                len: bytes.len() as u8,
                bytes: inline,
            })
        } else {
            Text(Repr::Own(bytes.to_vec()))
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
            Text(Repr::Own(bytes))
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
        match &mut self.0 {
            Repr::Own(own) => own.extend(bytes),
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
