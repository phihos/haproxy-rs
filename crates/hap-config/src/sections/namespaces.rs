//! `namespace_list` sections: the network namespaces that may be used.
//! C: cfgparse.c: cfg_parse_netns(), namespace.c: netns_store_insert()

use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use hap_core::netns::Netns;

use hap_core::text::invalid_name_char;

use crate::diag::ErrorCode;
use crate::parse::{Context, Section, Statement};

pub const SECTION: Section = Section {
    name: "namespace_list",
    parse,
    post: None,
};

/// The namespaces named by `namespace_list` sections and by `bind`, `server`
/// and `default-server` lines, in one table as C's: what it holds is what a
/// PROXY protocol header may name. The runtime opens their files.
#[derive(Debug, Default)]
pub struct Namespaces {
    pub entries: Vec<Arc<Netns>>,
}

impl Namespaces {
    pub fn lookup(&self, name: &[u8]) -> Option<Arc<Netns>> {
        self.entries.iter().find(|n| n.name == name).cloned()
    }

    /// Adds an entry unless there is one of its name.
    pub(crate) fn insert(&mut self, netns: Arc<Netns>) {
        if self.lookup(&netns.name).is_none() {
            self.entries.push(netns);
        }
    }
}

fn parse(context: &mut Context, statement: &Statement) -> ErrorCode {
    // Any other line is silently ignored.
    if statement.arg(0) != b"namespace" {
        return ErrorCode::empty();
    }
    for name in statement.args_from(1) {
        if let Some(bad) = invalid_name_char(name) {
            context.alert(&[
                b": character '",
                name.get(bad..=bad).unwrap_or_default(),
                b"' is not permitted in 'namespace' name '",
                name,
                b"'.",
            ]);
            return ErrorCode::ALERT_FATAL;
        }
        if context.sections.namespaces.lookup(name).is_some() {
            context.alert(&[b": Namespace '", name, b"' is already added."]);
            return ErrorCode::ALERT_FATAL;
        }
        let path = [b"/var/run/netns/", name].concat();
        if File::open(OsStr::from_bytes(&path)).is_err() {
            context.alert(&[b": Cannot open namespace '", name, b"'."]);
            return ErrorCode::ALERT_FATAL;
        }
        context.sections.namespaces.insert(Netns::new(name));
    }
    ErrorCode::empty()
}

/// Whether `open()` of a namespace's file would have worked, going by what
/// reading it said: reading fails for the file of a namespace and for a
/// directory, both of which open.
pub(crate) fn opens(read: std::io::Result<Vec<u8>>) -> bool {
    use std::io::ErrorKind::{InvalidInput, IsADirectory};
    read.map_or_else(
        |e| matches!(e.kind(), InvalidInput | IsADirectory),
        |_| true,
    )
}
