//! The data of one entry: a block of words laid out by the table.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use hap_core::freq::FreqCtr;

use crate::settings::{DataType, Kind, Store};

/// Where each data type of a table is in the words of an entry.
#[derive(Debug, Default)]
pub(crate) struct Layout {
    /// Per data type: the first word, the elements and the period.
    slots: [Option<(u32, u32, u32)>; DataType::ALL.len()],
    words: u32,
}

impl Layout {
    pub(crate) fn new(stores: &[Store]) -> Layout {
        let mut layout = Layout::default();
        for store in stores {
            let slot = &mut layout.slots[store.data as usize];
            if slot.is_none() {
                *slot = Some((layout.words, store.elements, store.period));
                layout.words += store.elements * width(store.data.kind());
            }
        }
        layout
    }

    pub(crate) fn has(&self, data: DataType) -> bool {
        self.slots[data as usize].is_some()
    }

    pub(crate) fn elements(&self, data: DataType) -> u32 {
        self.slots[data as usize].map_or(0, |(_, elements, _)| elements)
    }

    pub(crate) fn period(&self, data: DataType) -> u32 {
        self.slots[data as usize].map_or(0, |(_, _, period)| period)
    }

    /// The first word of element `index` of `data`, if stored as a `kind`.
    fn at(&self, data: DataType, index: u32, kind: Kind) -> Option<usize> {
        let (start, elements, _) = self.slots[data as usize]?;
        (data.kind() == kind && index < elements).then(|| (start + index * width(kind)) as usize)
    }

    pub(crate) fn empty(&self) -> Data {
        Data {
            words: Words::zero(self.words as usize),
            server_key: None,
        }
    }
}

fn width(kind: Kind) -> u32 {
    match kind {
        Kind::Sint | Kind::Uint => 1,
        Kind::Ull => 2,
        Kind::Rate => 3,
        Kind::Dictionary => 0,
    }
}

/// The words of an entry, in place for as many as a few counters and a rate
/// take: one allocation less for each entry.
#[derive(Debug)]
enum Words {
    Short(u8, [u32; SHORT]),
    Long(Box<[u32]>),
}

/// The most [`Words`] keeps in place.
const SHORT: usize = 5;

impl Words {
    fn zero(len: usize) -> Words {
        if len <= SHORT {
            Words::Short(len as u8, [0; SHORT])
        } else {
            Words::Long(vec![0; len].into())
        }
    }
}

impl Deref for Words {
    type Target = [u32];

    fn deref(&self) -> &[u32] {
        match self {
            Words::Short(len, words) => &words[..usize::from(*len)],
            Words::Long(words) => words,
        }
    }
}

impl DerefMut for Words {
    fn deref_mut(&mut self) -> &mut [u32] {
        match self {
            Words::Short(len, words) => &mut words[..usize::from(*len)],
            Words::Long(words) => words,
        }
    }
}

#[derive(Debug)]
pub struct Data {
    words: Words,
    server_key: Option<Arc<[u8]>>,
}

/// The values of an entry, behind its lock. A getter gives `None` if the table
/// does not store the data type, has no such element or keeps it as something
/// else; a setter then does nothing and returns false.
pub struct Values<'a, G> {
    pub(crate) layout: &'a Layout,
    pub(crate) data: G,
}

impl<G: Deref<Target = Data>> Values<'_, G> {
    pub fn sint(&self, data: DataType, index: u32) -> Option<i32> {
        let at = self.layout.at(data, index, Kind::Sint)?;
        Some(self.data.words[at] as i32)
    }

    pub fn uint(&self, data: DataType, index: u32) -> Option<u32> {
        let at = self.layout.at(data, index, Kind::Uint)?;
        Some(self.data.words[at])
    }

    pub fn ull(&self, data: DataType) -> Option<u64> {
        let at = self.layout.at(data, 0, Kind::Ull)?;
        let words = &self.data.words;
        Some(u64::from(words[at]) | u64::from(words[at + 1]) << 32)
    }

    pub fn freq(&self, data: DataType, index: u32) -> Option<FreqCtr> {
        let at = self.layout.at(data, index, Kind::Rate)?;
        let words = &self.data.words;
        Some(FreqCtr {
            tick: words[at],
            curr: words[at + 1],
            prev: words[at + 2],
        })
    }

    /// The events per period of a rate, over the table's period.
    pub fn rate(&self, data: DataType, index: u32, now: u32) -> Option<u32> {
        let counter = self.freq(data, index)?;
        Some(counter.read(now, self.layout.period(data)))
    }

    /// The name or address of the server the key sticks to.
    pub fn server_key(&self) -> Option<&[u8]> {
        self.data.server_key.as_deref()
    }

    /// The same, to be kept.
    pub fn server_key_shared(&self) -> Option<&Arc<[u8]>> {
        self.data.server_key.as_ref()
    }
}

impl<G: DerefMut<Target = Data>> Values<'_, G> {
    pub fn set_sint(&mut self, data: DataType, index: u32, value: i32) -> bool {
        let at = self.layout.at(data, index, Kind::Sint);
        at.map(|at| self.data.words[at] = value as u32).is_some()
    }

    pub fn set_uint(&mut self, data: DataType, index: u32, value: u32) -> bool {
        let at = self.layout.at(data, index, Kind::Uint);
        at.map(|at| self.data.words[at] = value).is_some()
    }

    pub fn set_ull(&mut self, data: DataType, value: u64) -> bool {
        let Some(at) = self.layout.at(data, 0, Kind::Ull) else {
            return false;
        };
        self.data.words[at] = value as u32;
        self.data.words[at + 1] = (value >> 32) as u32;
        true
    }

    pub fn set_freq(&mut self, data: DataType, index: u32, counter: FreqCtr) -> bool {
        let Some(at) = self.layout.at(data, index, Kind::Rate) else {
            return false;
        };
        let words = [counter.tick, counter.curr, counter.prev];
        self.data.words[at..at + 3].copy_from_slice(&words);
        true
    }

    /// Counts `n` events in a rate and returns those of the current period.
    pub fn add_rate(&mut self, data: DataType, index: u32, now: u32, n: u32) -> Option<u32> {
        let mut counter = self.freq(data, index)?;
        let current = counter.update(now, self.layout.period(data), n);
        self.set_freq(data, index, counter);
        Some(current)
    }

    /// Adds `n` to a counter, which wraps, and returns it.
    pub fn add_uint(&mut self, data: DataType, index: u32, n: u32) -> Option<u32> {
        let value = self.uint(data, index)?.wrapping_add(n);
        self.set_uint(data, index, value);
        Some(value)
    }

    pub fn set_server_key(&mut self, key: Option<Arc<[u8]>>) -> bool {
        let stored = self.layout.has(DataType::ServerKey);
        if stored {
            self.data.server_key = key;
        }
        stored
    }
}
