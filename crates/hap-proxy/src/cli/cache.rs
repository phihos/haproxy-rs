//! `show cache`. C: cache.c: cli_parse_show_cache, cli_io_handler_show_cache

use hap_core::msg;
use std::fmt::Write;
use std::sync::Arc;

use hap_cache::{Position, Shown};
use hap_config::bind::AccessLevel;

use super::command::{Answer, Args, Client, Command, Dump, Reply};
use crate::runtime::counters::epoch_seconds;

pub(super) const COMMANDS: &[Command] = &[Command::new(
    &["show", "cache"],
    "show cache                              : show cache status",
    show,
)];

/// The entries of one part of an answer.
const BATCH: usize = 128;

fn entry(out: &mut String, address: usize, shown: &Shown) {
    let _ = write!(out, "{address:#x} hash:{} vary:0x", shown.hash);
    for byte in shown.secondary {
        let _ = write!(out, "{byte:02x}");
    }
    let kind = if shown.hints { "hints" } else { "full" };
    let _ = writeln!(
        out,
        " type:{kind} size:{} ({} blocks), refcount:{}, expire:{}",
        shown.size, shown.blocks, shown.holds, shown.expire
    );
}

fn show(client: &mut Client, _: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let caches: Vec<_> = client.shared.caches.all().cloned().collect();
    if caches.is_empty() {
        return Ok(Reply::Output(Vec::new()));
    }
    let mut at = 0;
    let mut from: Option<Position> = None;
    Ok(Reply::Dump(Dump::new(move |out| {
        let Some(cache) = caches.get(at) else {
            return false;
        };
        // Addresses only tell things apart.
        let address = Arc::as_ptr(cache).addr();
        let mut text = String::new();
        let start = from.unwrap_or_default();
        if from.is_none() {
            out.extend(msg!("{}: ", format!("{address:#x}")));
            out.extend_from_slice(cache.name());
            let _ = writeln!(
                text,
                " (shctx:{:#x}, available blocks:{})",
                address - 64,
                cache.available()
            );
        }
        let (shown, next) = cache.show(start, BATCH, epoch_seconds() as u32);
        for one in &shown {
            let row = usize::try_from(one.id).unwrap_or_default();
            entry(&mut text, address + 64 * row, one);
        }
        out.extend_from_slice(text.as_bytes());
        from = next;
        at += usize::from(from.is_none());
        at < caches.len()
    })))
}
