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
    /// The cache whose header did not fit, for which the one before it is listed again.
    repeated: Option<usize>,
}

impl Listing {
    /// Fills a buffer of `size` bytes, and says whether more follows. C gives way when a line does not
    /// fit: an entry's line is lost then, as it has moved past it already. A header's is not, but C
    /// goes on with the cache it listed last, the whole of it once more. C does so again each time the
    /// header finds no room, without end where nothing changes: here once, then the header starts the
    /// next buffer.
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
                        if self.repeated != Some(self.cache) {
                            self.repeated = Some(self.cache);
                            self.cache = self.cache.saturating_sub(1);
                        }
                        return true;
                    }
                    if self.repeated == Some(self.cache) {
                        self.repeated = None;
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

#[cfg(test)]
mod tests {
    use hap_cache::{Meta, Settings, Stored};
    use hap_http::message::{LineFlags, StatusLine};

    use super::*;

    fn cache(name: &str, entries: u8) -> Arc<Cache> {
        let settings = Settings {
            blocks: 4096,
            max_object_size: 1 << 20,
            max_secondary_entries: 2,
            early_hints: false,
            early_hints_ratio: 25,
            hint_room: 16384,
            data_block: 15320,
        };
        let cache = Cache::new(name.into(), settings);
        let now = epoch_seconds() as u32;
        for n in 0..entries {
            add(&cache, n, now);
        }
        cache
    }

    fn add(cache: &Arc<Cache>, n: u8, now: u32) {
        // A key which begins with four zeros is none.
        let mut key = [n + 1; 20];
        key[19] = 1;
        let mut writer = cache.begin(&key, 0, &[0; 20], now).unwrap();
        let status = StatusLine {
            flags: LineFlags(LineFlags::IS_RESP),
            status: 200,
            version: b"HTTP/1.1".into(),
            code: b"200".into(),
            reason: b"OK".into(),
        };
        let meta = Meta {
            age: 0,
            last_modified: 0,
            lifetime: 600,
        };
        assert!(writer.head(Stored::new(status), 100, meta, now));
        writer.complete();
    }

    /// The buffers of a listing, at most 100 of them.
    fn listed(caches: &[Arc<Cache>], size: usize) -> Vec<String> {
        let mut listing = Listing::default();
        let mut buffers = Vec::new();
        for _ in 0..100 {
            let mut out = Vec::new();
            let more = listing.fill(caches, size, &mut out);
            assert!(out.len() <= size);
            buffers.push(String::from_utf8(out).unwrap());
            if !more {
                return buffers;
            }
        }
        panic!("a listing without an end");
    }

    /// A header which never finds room behind the cache before it.
    #[test]
    fn the_cache_before_is_listed_once_more_only() {
        // Sizes around each at which the first cache leaves no room for the next header.
        for entries in 0..100 {
            let caches = [
                cache("first", entries),
                cache("second", entries),
                cache("third", 0),
            ];
            for size in [1024, 4096] {
                let all = listed(&caches, size).concat();
                for name in ["first", "second", "third"] {
                    let headers = all.matches(&format!(": {name} (")).count();
                    assert!((1..=2).contains(&headers), "{entries} {size} {name}");
                }
            }
            for size in [8192, 16384, 32768] {
                listed(&caches, size);
            }
        }
    }

    #[test]
    fn entries_added_meanwhile_do_not_keep_it_going() {
        for start in 1..60 {
            let caches = [cache("first", start), cache("second", 0)];
            let now = epoch_seconds() as u32;
            let mut listing = Listing::default();
            let mut all = Vec::new();
            let mut added = start;
            for buffers in 0.. {
                assert!(buffers < 100, "a listing without an end from {start}");
                let mut out = Vec::new();
                let more = listing.fill(&caches, 1024, &mut out);
                all.extend(out);
                if !more {
                    break;
                }
                if added < start + 40 {
                    add(&caches[0], added, now);
                    added += 1;
                }
            }
            assert!(String::from_utf8_lossy(&all).contains(": second ("));
        }
    }
}
