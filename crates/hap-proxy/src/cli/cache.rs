//! `show cache`. C: cache.c: cli_parse_show_cache, cli_io_handler_show_cache

use hap_core::msg;
use std::fmt::Write;
use std::sync::Arc;

use hap_cache::{Cache, Position, Shown};
use hap_config::bind::AccessLevel;

use super::command::{Answer, Args, Client, Command, Dump, Reply};
use crate::runtime::counters::epoch_seconds;

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "cache"],
    "show cache                              : show cache status",
    show,
)];

fn entry(out: &mut Vec<u8>, address: usize, shown: &Shown) {
    let mut line = format!("{address:#x} hash:{} vary:0x", shown.hash);
    for byte in shown.secondary {
        let _ = write!(line, "{byte:02x}");
    }
    let kind = if shown.hints { "hints" } else { "full" };
    let _ = writeln!(
        line,
        " type:{kind} size:{} ({} blocks), refcount:{}, expire:{}",
        shown.size, shown.blocks, shown.holds, shown.expire
    );
    out.extend_from_slice(line.as_bytes());
}

/// Where the listing is.
#[derive(Default)]
struct Listing {
    cache: usize,
    /// Behind the header of that cache, the entry to go on with.
    from: Option<Position>,
}

impl Listing {
    /// Fills a buffer of `size` bytes, and says whether more follows. C gives way when a line does not
    /// fit: an entry's line is lost then, as it has moved past it already. A header's is not, but C
    /// goes on with the cache it listed last, the whole of it once more.
    fn fill(&mut self, caches: &[Arc<Cache>], size: usize, out: &mut Vec<u8>) -> bool {
        let now = epoch_seconds() as u32;
        let mut line = Vec::new();
        while let Some(cache) = caches.get(self.cache) {
            // Addresses only tell things apart.
            let address = Arc::as_ptr(cache).addr();
            line.clear();
            let from = match self.from {
                Some(from) => from,
                None => {
                    line.extend(msg!("{}: ", format!("{address:#x}")));
                    line.extend_from_slice(cache.name());
                    let rest = format!(
                        " (shctx:{:#x}, available blocks:{})\n",
                        address - 64,
                        cache.available()
                    );
                    line.extend_from_slice(rest.as_bytes());
                    // Not even an empty buffer takes it: said once, not for ever.
                    if out.len() + line.len() > size && !out.is_empty() {
                        self.cache = self.cache.saturating_sub(1);
                        return true;
                    }
                    out.extend_from_slice(&line);
                    line.clear();
                    Position::default()
                }
            };
            let (shown, next) = cache.show(from, 1, now);
            self.from = next;
            if next.is_none() {
                self.cache += 1;
            }
            if let Some(one) = shown.first() {
                let row = usize::try_from(one.id).unwrap_or_default();
                entry(&mut line, address + 64 * row, one);
                if out.len() + line.len() > size {
                    return self.cache < caches.len();
                }
                out.extend_from_slice(&line);
            }
        }
        false
    }
}

fn show(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let caches: Vec<_> = client.shared.caches.all().cloned().collect();
    let size = usize::try_from(client.shared.global.tune.bufsize).unwrap_or_default();
    let mut listing = Listing::default();
    Ok(Reply::Dump(Dump::new(move |out| {
        listing.fill(&caches, size, out)
    })))
}
