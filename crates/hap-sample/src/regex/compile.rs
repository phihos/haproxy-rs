//! What `pcre2_compile()` refuses after reading a pattern: the lengths in
//! lookbehinds (`check_lookbehinds()`), then, while the size of the compiled
//! code is counted (`compile_branch()`), references to groups there are not,
//! `\K` in assertions and a pattern which is too large, and last the
//! conditions with too many branches.
//!
//! The size is counted in the code units of the 8-bit library with a link size
//! of 2. With `(*UTF)` the classes of wide characters are counted roughly.

mod lookbehind;
mod size;

use super::errors::Error;
use super::parse::{Name, Named, Parsed};

/// Checks `parsed`, which was read from `pattern`, and sets the lengths in its
/// lookbehinds.
pub(super) fn check(pattern: &[u8], parsed: &mut Parsed) -> Result<(), Error> {
    if parsed.has_lookbehind {
        lookbehind::set_lengths(pattern, parsed)?;
    }
    size::check(pattern, parsed)
}

fn text(pattern: &[u8], name: Name) -> &[u8] {
    &pattern[name.offset..name.offset + name.len]
}

/// The first group of that name.
fn find<'a>(pattern: &[u8], names: &'a [Named], name: Name) -> Option<&'a Named> {
    let wanted = text(pattern, name);
    names.iter().find(|n| text(pattern, n.name) == wanted)
}
