//! Patterns: how values are matched, the files they come from, and the indexes
//! ACLs and maps look them up in.
//! C: pattern.c, map.c
//!
//! As `pat_ref` does in C, a [`File`] owns its entries, in numbered
//! generations: one is in use, `prepare` numbers a new one, which is filled
//! aside and then committed, which drops the older ones. Whatever matches
//! against the file uses an [`Index`] that the file keeps: one for each way of
//! matching, shared by everything that matches that way. An update goes
//! through the file, which applies it to all of its indexes, so every ACL and
//! map sees it. Inline patterns of an ACL are a file without a name.
//!
//! The configuration's rules, scripts and the command line interface all
//! change entries through [`File`]: that is the one place they share.
//!
//! The methods which go through the patterns one by one keep their last
//! results ([`start_cache`]).
//!
//! Locking: updates are serialized by the file's lock. A lookup takes only the
//! read lock of the tables in use of its own index, which is held for writing
//! while one entry of that generation changes and while a commit swaps the
//! tables. Entries of other generations are behind another lock, so preparing
//! a new version does not delay lookups.

mod cache;
mod file;
mod index;
mod ordered;
mod parse;
mod store;
mod tables;

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::sample::{Data, SmpType};

pub use cache::start_cache;
pub use file::{File, Line, Listing, Retired, SetError, Usage};
pub use index::{Hit, Index, IndexError};
pub use store::{PatternStore, lookup, lookup_name, number_files};

/// Looks a host name up where an address pattern is not an address.
pub type Resolver<'a> = &'a dyn Fn(&[u8]) -> Option<Ipv4Addr>;

/// Reads a whole pattern file.
pub type Reader<'a> = &'a dyn Fn(&[u8]) -> io::Result<Vec<u8>>;

/// A matching method (`PAT_MATCH_*`), and the one of the `method` ACL keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    Found,
    Bool,
    Int,
    Ip,
    Bin,
    Len,
    Str,
    Beg,
    Sub,
    Dir,
    Dom,
    End,
    Reg,
    Regm,
    Meth,
}

impl Match {
    /// The method `-m <name>` selects.
    pub fn from_name(name: &[u8]) -> Option<Match> {
        Some(match name {
            b"found" => Match::Found,
            b"bool" => Match::Bool,
            b"int" => Match::Int,
            b"ip" => Match::Ip,
            b"bin" => Match::Bin,
            b"len" => Match::Len,
            b"str" => Match::Str,
            b"beg" => Match::Beg,
            b"sub" => Match::Sub,
            b"dir" => Match::Dir,
            b"dom" => Match::Dom,
            b"end" => Match::End,
            b"reg" => Match::Reg,
            b"regm" => Match::Regm,
            _ => return None,
        })
    }

    /// The type a value must have to be matched.
    pub fn expects(self) -> SmpType {
        match self {
            Match::Found | Match::Bool | Match::Int => SmpType::Sint,
            Match::Ip => SmpType::Addr,
            Match::Bin => SmpType::Bin,
            Match::Meth => SmpType::Meth,
            _ => SmpType::Str,
        }
    }
}

/// What a set was built from besides the pattern text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchFlags {
    pub ignore_case: bool,
    pub no_dns: bool,
    /// Integer patterns are dotted versions (`pat_parse_dotted_ver`).
    pub versions: bool,
}

/// What distinguishes the indexes of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexKind {
    pub method: Match,
    pub flags: MatchFlags,
    /// The type the values of a map are read as.
    pub values: Option<SmpType>,
}

/// What parsing a pattern may use.
#[derive(Clone, Copy)]
pub struct Parser<'a> {
    /// `tune.bufsize`, which bounds binary patterns.
    pub bufsize: usize,
    pub resolve: Resolver<'a>,
    /// A regex which cannot be run is taken: the configuration is being read,
    /// and the start refuses it then. Else the entry is refused.
    pub deferred: bool,
}

/// The bytes of a pattern or of a value, kept once however many tables name
/// them.
pub type Text = Arc<[u8]>;

/// One pattern as an index gives it out.
#[derive(Debug)]
pub struct Entry {
    /// The pattern as written.
    pub key: Text,
    /// The value of a map entry.
    pub data: Option<Data>,
}

impl IndexKind {
    /// C shares one `pattern_expr` between the ways of matching whose patterns
    /// are read and arranged alike. It counts entries once per such class, and
    /// `get map` reports one line for each.
    fn class(&self) -> (u8, MatchFlags, Option<SmpType>) {
        let method = match self.method {
            Match::Found | Match::Bool => 0,
            Match::Int | Match::Len => 1,
            Match::Ip => 2,
            Match::Bin => 3,
            Match::Str => 4,
            Match::Beg => 5,
            Match::Sub | Match::Dir | Match::Dom | Match::End => 6,
            Match::Reg => 7,
            Match::Regm => 8,
            Match::Meth => 9,
        };
        (method, self.flags, self.values)
    }
}

/// A loaded map, the first argument of the `map` converters.
#[derive(Debug)]
pub struct Map {
    pub file: Arc<File>,
    pub index: Arc<Index>,
}

/// Where the addresses that entries are shown by start.
const REFERENCE_BASE: u64 = 0x7f00_0000_0000;
/// How far apart they are.
const REFERENCE_STEP: u64 = 0x40;

/// How the command line interface names an entry. C shows its address
/// (`%p`), so this has the same form: it is what `del map <map> #0x...` takes.
pub fn reference_text(id: u64) -> String {
    format!("0x{:x}", REFERENCE_BASE + id * REFERENCE_STEP)
}

/// The id of the entry at `address`, if an entry can be there.
pub fn reference_id(address: u64) -> Option<u64> {
    let offset = address.checked_sub(REFERENCE_BASE)?;
    (offset % REFERENCE_STEP == 0).then_some(offset / REFERENCE_STEP)
}

#[cfg(test)]
mod tests;
