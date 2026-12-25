//! Settings that are parsed and checked as C does, but that no part of the
//! runtime serves yet. `-c` does not mention them; a start refuses, so that
//! nothing pretends to work. The item that builds the part removes the call
//! that adds the entry, and at the end this module goes.

use crate::diag::Diagnostics;
use hap_core::msg;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// As the user would look for it, such as `server check`.
    pub keyword: Vec<u8>,
    pub file: Vec<u8>,
    pub line: u32,
}

/// The unserved settings of a configuration, in order.
#[derive(Debug, Default)]
pub struct Unserved(Vec<Setting>);

impl Unserved {
    pub fn add(&mut self, keyword: &[u8], file: &[u8], line: u32) {
        self.0.push(Setting {
            keyword: keyword.to_vec(),
            file: file.to_vec(),
            line,
        });
    }

    /// A regular expression which C takes and nothing here can run.
    pub fn add_regex(&mut self, pattern: &[u8], file: &[u8], line: u32) {
        self.add(&[b"regex ", pattern].concat(), file, line);
    }

    /// Takes over the entries of `other` that are not there yet. A line of a
    /// `defaults` section is compiled once for each proxy that uses it.
    pub fn append(&mut self, other: Unserved) {
        for setting in other.0 {
            if !self.0.contains(&setting) {
                self.0.push(setting);
            }
        }
    }

    pub fn settings(&self) -> &[Setting] {
        &self.0
    }

    /// Alerts about every entry. True if there is one: the start must end.
    pub fn refuse(&self, diag: &mut Diagnostics) -> bool {
        for setting in &self.0 {
            let place = msg!(":{}] : '", setting.line);
            let message = [
                b"parsing [",
                &setting.file[..],
                place.as_slice(),
                &setting.keyword,
                b"' is not served yet by this implementation, not starting.",
            ];
            diag.alert(message.concat());
        }
        !self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_is_named() {
        let mut unserved = Unserved::default();
        let (mut diag, _, err) = Diagnostics::captured();
        assert!(!unserved.refuse(&mut diag));
        unserved.add(b"server check", b"a.cfg", 7);
        unserved.add(b"stick-table", b"b.cfg", 9);
        assert!(unserved.refuse(&mut diag));
        let text = err.text();
        assert!(
            text.contains("parsing [a.cfg:7] : 'server check' is not served yet"),
            "{text}"
        );
        assert!(text.contains("[b.cfg:9] : 'stick-table'"), "{text}");
    }
}
