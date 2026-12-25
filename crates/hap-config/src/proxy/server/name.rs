//! The name of a server, which `set server ... name` changes while other
//! threads read it: each name is kept, and the last one counts.

use std::ops::Deref;

use hap_core::slots::Slots;
use hap_core::text::Part;

#[derive(Debug)]
pub struct Name(Slots<Vec<u8>>);

impl Name {
    /// Takes the place of the name so far.
    pub fn rename(&self, to: Vec<u8>) {
        self.0.add(to);
    }
}

impl From<Vec<u8>> for Name {
    fn from(name: Vec<u8>) -> Name {
        Name(Slots::from(vec![name]))
    }
}

impl Deref for Name {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        static NONE: Vec<u8> = Vec::new();
        self.0.last().unwrap_or(&NONE)
    }
}

impl Part for Name {
    fn put(&self, out: &mut Vec<u8>) {
        self.as_slice().put(out);
    }
}

impl Clone for Name {
    fn clone(&self) -> Name {
        Name::from(Vec::clone(self))
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        **self == **other
    }
}

impl Eq for Name {}

impl PartialEq<[u8]> for Name {
    fn eq(&self, other: &[u8]) -> bool {
        self[..] == *other
    }
}

impl PartialEq<&[u8]> for Name {
    fn eq(&self, other: &&[u8]) -> bool {
        self[..] == **other
    }
}

impl PartialEq<Vec<u8>> for Name {
    fn eq(&self, other: &Vec<u8>) -> bool {
        **self == *other
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Name {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self[..] == other[..]
    }
}
