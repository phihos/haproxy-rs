//! What `show resolvers` and the statistics of name servers say.
//! C: resolvers.c: cli_io_handler_dump_resolvers_to_buffer()

use std::io::Write;
use std::sync::atomic::Ordering;

use super::Resolvers;
use super::engine::Counters;

/// The counters in the order both show them.
pub const COUNTERS: [&str; 16] = [
    "sent",
    "send_error",
    "valid",
    "update",
    "cname",
    "cname_error",
    "any_err",
    "nx",
    "timeout",
    "refused",
    "other",
    "invalid",
    "too_big",
    "truncated",
    "tcp_fallback",
    "outdated",
];

fn values(counters: &Counters) -> [u64; 16] {
    [
        &counters.sent,
        &counters.send_error,
        &counters.valid,
        &counters.update,
        &counters.cname,
        &counters.cname_error,
        &counters.any_err,
        &counters.nx,
        &counters.timeout,
        &counters.refused,
        &counters.other,
        &counters.invalid,
        &counters.too_big,
        &counters.truncated,
        &counters.tcp_fallback,
        &counters.outdated,
    ]
    .map(|counter| counter.load(Ordering::Relaxed))
}

/// The counters of one name server and whose they are.
pub struct Line {
    pub section: Vec<u8>,
    pub nameserver: Vec<u8>,
    pub values: [u64; 16],
}

impl Resolvers {
    /// All name servers, section by section.
    pub fn counters(&self) -> Vec<Line> {
        let mut lines = Vec::new();
        for section in &self.sections {
            let engine = section.engine.lock();
            lines.extend(engine.nameservers.iter().map(|n| Line {
                section: section.name.clone(),
                nameserver: n.name.clone(),
                values: values(&n.counters),
            }));
        }
        lines
    }

    /// `show resolvers [id]`; `None` if there is no such section.
    pub fn show_start(&self, only: Option<&[u8]>) -> Option<Vec<u8>> {
        if only.is_some_and(|name| !self.sections.iter().any(|s| s.name == name)) {
            return None;
        }
        if self.sections.is_empty() {
            return Some(b"No resolvers found\n".to_vec());
        }
        Some(Vec::new())
    }

    /// Appends what one section says, of those `only` asks for; false where
    /// there is no section at `at`.
    pub fn show_section(&self, only: Option<&[u8]>, at: usize, out: &mut Vec<u8>) -> bool {
        let Some(section) = self.sections.get(at) else {
            return false;
        };
        if only.is_none_or(|name| section.name == name) {
            let engine = section.engine.lock();
            let _ = out.write_all(&[b"Resolvers section ", &section.name[..], b"\n"].concat());
            // C's list of name servers is read as if it had one at least.
            for nameserver in &engine.nameservers {
                out.extend_from_slice(&[b" nameserver ", &nameserver.name[..], b":\n"].concat());
                // C's names, which differ in one place.
                let names = COUNTERS.iter().map(|&n| match n {
                    "send_error" => "snd_error",
                    other => other,
                });
                for (name, value) in names.zip(values(&nameserver.counters)) {
                    let label = format!("{name}:");
                    let _ = writeln!(out, "  {label:<13} {value}");
                }
            }
        }
        true
    }

    /// `clear counters all`
    pub fn clear_counters(&self) {
        for section in &self.sections {
            for nameserver in &section.engine.lock().nameservers {
                let counters = &nameserver.counters;
                for counter in [
                    &counters.sent,
                    &counters.send_error,
                    &counters.valid,
                    &counters.update,
                    &counters.cname,
                    &counters.cname_error,
                    &counters.any_err,
                    &counters.nx,
                    &counters.timeout,
                    &counters.refused,
                    &counters.other,
                    &counters.invalid,
                    &counters.too_big,
                    &counters.truncated,
                    &counters.tcp_fallback,
                    &counters.outdated,
                ] {
                    counter.store(0, Ordering::Relaxed);
                }
            }
        }
    }
}
