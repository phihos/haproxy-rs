//! A network namespace the configuration names (`struct netns_entry`).

use std::os::fd::OwnedFd;
use std::sync::{Arc, OnceLock};

/// One entry of the table: the name, and once the process has opened them the
/// descriptors with which a thread enters it and comes back.
#[derive(Debug)]
pub struct Netns {
    pub name: Vec<u8>,
    files: OnceLock<Files>,
}

/// The namespace's file and that of the process's own namespace.
#[derive(Debug)]
pub struct Files {
    pub own: OwnedFd,
    pub original: Arc<OwnedFd>,
}

impl Netns {
    pub fn new(name: &[u8]) -> Arc<Netns> {
        Arc::new(Netns {
            name: name.to_vec(),
            files: OnceLock::new(),
        })
    }

    /// `None` before [`Netns::set_files`]: sockets are then made where the
    /// thread is, as C makes them before `netns_init()`.
    pub fn files(&self) -> Option<&Files> {
        self.files.get()
    }

    /// The first call counts.
    pub fn set_files(&self, files: Files) {
        let _ = self.files.set(files);
    }
}

impl PartialEq for Netns {
    fn eq(&self, other: &Netns) -> bool {
        self.name == other.name
    }
}

impl Eq for Netns {}
