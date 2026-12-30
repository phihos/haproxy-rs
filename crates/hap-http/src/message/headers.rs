//! Finding and editing header fields.
//! C: http_htx.c: http_find_header, http_add_header, http_replace_header_value,
//! http_replace_header, http_remove_header, http_append_header_value,
//! http_prepend_header_value, http_get_htx_hdr, http_get_htx_fhdr

use super::{Block, Field, Full, MAX_HEADER_HISTORY, MAX_NAME_LEN, MAX_VALUE_LEN, Message};
use crate::chars::{is_lws, trim_lws_end};
use crate::header::value_end;
use crate::message::Text;
use std::ops::Range;

/// Which header names a search looks at. Comparisons ignore case, and an empty
/// string matches every name.
#[derive(Clone, Copy)]
pub enum NameMatch<'a> {
    Exact(&'a [u8]),
    Prefix(&'a [u8]),
    Suffix(&'a [u8]),
    Substring(&'a [u8]),
    /// Decided by the caller, for regular expressions.
    Matching(&'a dyn Fn(&[u8]) -> bool),
}

impl NameMatch<'_> {
    #[inline]
    pub fn matches(&self, name: &[u8]) -> bool {
        let eq =
            |part: Option<&[u8]>, want: &[u8]| part.is_some_and(|p| p.eq_ignore_ascii_case(want));
        match *self {
            NameMatch::Exact(want) => want.is_empty() || name.eq_ignore_ascii_case(want),
            NameMatch::Prefix(want) => eq(name.get(..want.len()), want),
            NameMatch::Suffix(want) => eq(
                name.len()
                    .checked_sub(want.len())
                    .and_then(|at| name.get(at..)),
                want,
            ),
            NameMatch::Substring(want) => {
                want.is_empty()
                    || name
                        .windows(want.len())
                        .any(|w| w.eq_ignore_ascii_case(want))
            }
            NameMatch::Matching(matches) => matches(name),
        }
    }
}

/// Where a header value was found; see [`Message::find_header`]. A change of the
/// message other than through this position invalidates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderPos {
    block: usize,
    value: Range<usize>,
    lws_before: usize,
    lws_after: usize,
    /// The block at `block` has not been looked at yet.
    rescan: bool,
}

impl HeaderPos {
    fn at(block: usize, value: Range<usize>) -> HeaderPos {
        HeaderPos {
            block,
            value,
            lws_before: 0,
            lws_after: 0,
            rescan: false,
        }
    }

    /// The value from `from`, without blanks around it.
    fn value_at(block: usize, value: &[u8], from: usize, full: bool) -> HeaderPos {
        let start = from + value[from..].iter().take_while(|&&c| is_lws(c)).count();
        let end = if full {
            value.len()
        } else {
            start + value_end(&value[start..])
        };
        let len = trim_lws_end(&value[start..end]).len();
        HeaderPos {
            lws_before: start - from,
            lws_after: end - start - len,
            ..HeaderPos::at(block, start..start + len)
        }
    }
}

impl Message {
    /// The field at a position returned by [`Message::find_header`].
    pub fn header(&self, pos: &HeaderPos) -> Option<&Field> {
        match self.store.get(pos.block) {
            Some(Block::Header(f)) => Some(f),
            _ => None,
        }
    }

    /// The value at a position, trimmed.
    pub fn header_value(&self, pos: &HeaderPos) -> &[u8] {
        self.header(pos)
            .and_then(|f| f.value.get(pos.value.clone()))
            .unwrap_or_default()
    }

    /// The next value of the header `name` (any header if empty), starting after
    /// `after`. With `full` the whole field value is one value, otherwise it is
    /// split on commas.
    pub fn find_header(
        &self,
        name: &[u8],
        after: Option<&HeaderPos>,
        full: bool,
    ) -> Option<HeaderPos> {
        self.find_header_matching(NameMatch::Exact(name), after, full)
    }

    /// Like [`Message::find_header`] with another way to select names. The other
    /// values of the field found before are returned whatever its name.
    pub fn find_header_matching(
        &self,
        name: NameMatch<'_>,
        after: Option<&HeaderPos>,
        full: bool,
    ) -> Option<HeaderPos> {
        let mut next = 0;
        if let Some(pos) = after {
            next = pos.block;
            if !pos.rescan {
                next += 1;
                if !full {
                    let value = &self.header(pos)?.value;
                    let mut at = pos.value.end + pos.lws_after;
                    if at < value.len() {
                        if value[at] == b',' {
                            at += 1;
                        }
                        return Some(HeaderPos::value_at(pos.block, value, at, false));
                    }
                }
            }
        }
        match name {
            // The usual search, whose loop then asks nothing but the names.
            NameMatch::Exact(want) if !want.is_empty() => {
                self.first_field(next, full, |name| name.eq_ignore_ascii_case(want))
            }
            name => self.first_field(next, full, |field| name.matches(field)),
        }
    }

    /// The first value of the first header from `next` on whose name is wanted.
    #[inline]
    fn first_field(
        &self,
        next: usize,
        full: bool,
        wanted: impl Fn(&[u8]) -> bool,
    ) -> Option<HeaderPos> {
        for (i, block) in self.store.iter_from(next) {
            match block {
                Block::EndOfHeaders => break,
                Block::Header(f) if wanted(&f.name) => {
                    return Some(HeaderPos::value_at(i, &f.value, 0, full));
                }
                _ => {}
            }
        }
        None
    }

    /// Occurrence number `occurrence` of a header's values: counted from the
    /// first one (or from `after`) if positive, 0 being 1, and from the last one
    /// if negative, at most [`MAX_HEADER_HISTORY`] back.
    pub fn header_occurrence(
        &self,
        name: &[u8],
        occurrence: i32,
        after: Option<&HeaderPos>,
        full: bool,
    ) -> Option<HeaderPos> {
        let mut found = std::iter::successors(self.find_header(name, after, full), |p| {
            self.find_header(name, Some(p), full)
        });
        if occurrence >= 0 {
            return found.nth(occurrence.saturating_sub(1).max(0) as usize);
        }
        let back = occurrence.unsigned_abs() as usize;
        if back > MAX_HEADER_HISTORY {
            return None;
        }
        // A fetch asks for this one unless told otherwise: nothing is kept.
        if back == 1 {
            return found.last();
        }
        let mut last = std::collections::VecDeque::with_capacity(back);
        for pos in found {
            if last.len() == back {
                last.pop_front();
            }
            last.push_back(pos);
        }
        (last.len() == back).then(|| last.pop_front()).flatten()
    }

    /// Adds a header after the existing ones. With `update_authority`, a `host`
    /// header also rewrites the authority of the request target. On failure to
    /// do that the header stays.
    pub fn add_header(
        &mut self,
        name: &[u8],
        value: &[u8],
        update_authority: bool,
    ) -> Result<(), Full> {
        if name.len() > MAX_NAME_LEN || value.len() > MAX_VALUE_LEN {
            return Err(Full);
        }
        let mut at = self.store.append(Block::Header(Field {
            name: Text::lowercased(name),
            value: value.into(),
        }))?;
        // the new block moves up before anything that must follow the headers
        let rank = Block::EndOfHeaders.rank();
        while let Some((prev, _)) = (0..at)
            .rev()
            .find_map(|i| Some((i, self.store.get(i)?)))
            .filter(|(_, b)| b.rank() >= rank)
        {
            self.store.swap(prev, at);
            at = prev;
        }
        if update_authority && name.eq_ignore_ascii_case(b"host") && self.has_authority() {
            self.update_authority(value)?;
        }
        Ok(())
    }

    /// Puts `new` in place of `old` within the value of the field at `block` and
    /// returns where the field is then.
    fn splice_value(&mut self, block: usize, old: Range<usize>, new: &[u8]) -> Result<usize, Full> {
        let Some(Block::Header(f)) = self.store.get(block) else {
            return Err(Full);
        };
        let len = f.value.len() - old.len() + new.len();
        let name_len = f.name.len();
        if len > MAX_VALUE_LEN && len > f.value.len() {
            return Err(Full);
        }
        let block = self.store.resize(block, name_len + len)?;
        if let Some(Block::Header(f)) = self.store.get_mut(block) {
            f.value.splice(old, new);
        }
        Ok(block)
    }

    /// Replaces the value at `pos` (and the blanks around it), leaving `pos` on
    /// the new value. With `update_authority` the authority of the request
    /// target follows a new `host`; if it cannot, the header stays changed.
    pub fn replace_header_value(
        &mut self,
        pos: &mut HeaderPos,
        new: &[u8],
        update_authority: bool,
    ) -> Result<(), Full> {
        let start = pos.value.start - pos.lws_before;
        let block = self.splice_value(pos.block, start..pos.value.end + pos.lws_after, new)?;
        *pos = HeaderPos::at(block, start..start + new.len());
        if update_authority
            && self.has_authority()
            && self.header(pos).is_some_and(|f| f.name == b"host")
        {
            self.update_authority(new)?;
            // the field may have moved; C goes back to the first `host`
            if let Some(host) = self.find_header(b"host", None, true) {
                let len = self.header(&host).map_or(0, |f| f.value.len());
                *pos = HeaderPos::at(host.block, start.min(len)..(start + new.len()).min(len));
            }
        }
        Ok(())
    }

    /// Makes the value at `pos` lower case where it stands.
    pub fn lowercase_header_value(&mut self, pos: &HeaderPos) {
        if let Some(Block::Header(field)) = self.store.get_mut(pos.block)
            && let Some(value) = field.value.get_mut(pos.value.clone())
        {
            value.make_ascii_lowercase();
        }
    }

    /// Replaces the whole field at `pos`, name and value. A search can go on from
    /// `pos`, which looks at the new field again.
    pub fn replace_header(
        &mut self,
        pos: &mut HeaderPos,
        name: &[u8],
        value: &[u8],
        update_authority: bool,
    ) -> Result<(), Full> {
        if self.header(pos).is_none() || name.len() > MAX_NAME_LEN || value.len() > MAX_VALUE_LEN {
            return Err(Full);
        }
        let mut block = self.store.resize(pos.block, name.len() + value.len())?;
        if let Some(Block::Header(f)) = self.store.get_mut(block) {
            f.name = Text::lowercased(name);
            f.value = value.into();
        }
        if update_authority && self.has_authority() && name.eq_ignore_ascii_case(b"host") {
            self.update_authority(value)?;
            if let Some(host) = self.find_header(b"host", None, true) {
                block = host.block;
            }
        }
        *pos = HeaderPos {
            rescan: true,
            ..HeaderPos::at(block, 0..0)
        };
        Ok(())
    }

    /// Removes the value at `pos` with its comma, or the whole field if it was the
    /// only one. `pos` stays usable to continue a search.
    pub fn remove_header_value(&mut self, pos: &mut HeaderPos) -> bool {
        let Some(f) = self.header(pos) else {
            return false;
        };
        let (name_len, value_len) = (f.name.len(), f.value.len());
        let start = pos.value.start - pos.lws_before;
        let len = pos.lws_before + pos.value.len() + pos.lws_after;
        if len == value_len {
            *pos = HeaderPos {
                rescan: true,
                ..HeaderPos::at(self.store.remove(pos.block).1, 0..0)
            };
            return true;
        }
        // the comma after the first value, before any other one
        let start = start.saturating_sub(1);
        let Ok(block) = self.store.resize(pos.block, name_len + value_len - len - 1) else {
            return false;
        };
        if let Some(Block::Header(f)) = self.store.get_mut(block) {
            f.value.drain(start..start + len + 1);
        }
        *pos = HeaderPos::at(block, start..start);
        true
    }

    /// Adds `data` to a list after the value at `pos`, leaving `pos` on it. An
    /// empty field just gets the value. A comma added before a failure stays.
    pub fn append_header_value(&mut self, pos: &mut HeaderPos, data: &[u8]) -> Result<(), Full> {
        let len = self.header(pos).ok_or(Full)?.value.len();
        let (mut block, mut at) = (pos.block, 0);
        if len > 0 {
            if pos.value.is_empty() {
                return Err(Full);
            }
            at = pos.value.end + pos.lws_after;
            block = self.splice_value(block, at..at, b",")?;
            at += 1;
        }
        block = self.splice_value(block, at..at, data)?;
        *pos = HeaderPos::at(block, at..at + data.len());
        Ok(())
    }

    /// Adds `data` to a list before the value at `pos`, leaving `pos` on it. An
    /// empty value is refused.
    pub fn prepend_header_value(&mut self, pos: &mut HeaderPos, data: &[u8]) -> Result<(), Full> {
        let first = self.header(pos).ok_or(Full)?.value.is_empty();
        if pos.value.is_empty() {
            return Err(Full);
        }
        let at = if first {
            0
        } else {
            pos.value.start - pos.lws_before
        };
        let mut block = self.splice_value(pos.block, at..at, data)?;
        if !first {
            let after = at + data.len();
            block = self.splice_value(block, after..after, b",")?;
        }
        *pos = HeaderPos::at(block, at..at + data.len());
        Ok(())
    }
}
