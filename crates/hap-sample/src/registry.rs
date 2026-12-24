//! The fetch and converter keywords: const tables next to their code, gathered
//! here.
//! C: sample.c: sample_register_fetches, find_sample_fetch, find_sample_conv

use crate::args::{Arg, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::place::valid_places;
use crate::sample::{Sample, SmpType};

/// A fetch or converter function: false means there is no result.
pub type FetchFn = fn(&[Arg], &mut Sample, &mut dyn Context) -> bool;

/// Validates and rewrites arguments at parse time. The error is the text C
/// puts after "invalid args in ... : ".
pub type CheckFn = fn(&mut Vec<Arg>, &mut ParseEnv) -> Result<(), String>;

pub struct Fetch {
    pub name: &'static str,
    pub args: Spec,
    pub check: Option<CheckFn>,
    pub output: SmpType,
    /// The sources read (`SMP_USE_*`).
    pub use_bits: u32,
    pub run: FetchFn,
}

impl Fetch {
    /// The places it may be used at (`SMP_VAL_*`).
    pub fn places(&self) -> u32 {
        valid_places(self.use_bits)
    }
}

pub struct Conv {
    pub name: &'static str,
    pub args: Spec,
    pub check: Option<CheckFn>,
    pub input: SmpType,
    pub output: SmpType,
    pub run: FetchFn,
}

pub(crate) const fn new_fetch(
    name: &'static str,
    args: Spec,
    check: Option<CheckFn>,
    output: SmpType,
    use_bits: u32,
    run: FetchFn,
) -> Fetch {
    Fetch {
        name,
        args,
        check,
        output,
        use_bits,
        run,
    }
}

pub(crate) const fn new_conv(
    name: &'static str,
    args: Spec,
    check: Option<CheckFn>,
    input: SmpType,
    output: SmpType,
    run: FetchFn,
) -> Conv {
    Conv {
        name,
        args,
        check,
        input,
        output,
        run,
    }
}

/// Every fetch keyword.
pub fn fetches() -> impl Iterator<Item = &'static Fetch> {
    crate::fetch::TABLES.iter().copied().flatten()
}

/// Every converter keyword.
pub fn converters() -> impl Iterator<Item = &'static Conv> {
    crate::conv::TABLES.iter().copied().flatten()
}

pub fn find_fetch(name: &[u8]) -> Option<&'static Fetch> {
    fetches().find(|f| f.name.as_bytes() == name)
}

pub fn find_conv(name: &[u8]) -> Option<&'static Conv> {
    converters().find(|c| c.name.as_bytes() == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = fetches().map(|f| f.name).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
        let mut names: Vec<&str> = converters().map(|c| c.name).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
    }
}
