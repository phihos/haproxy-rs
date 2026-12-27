//! The `debug dev` commands which take addresses of C's memory. There is none
//! of that here, so what they answer is what C answers for an address which
//! cannot be read, a task which is none and a stream which is not there.
//! C: debug.c: debug_parse_cli_hex, debug_parse_cli_sym,
//! debug_parse_cli_stream, debug_parse_cli_task; tools.c: dump_hex

use std::sync::atomic::Ordering;

use hap_config::bind::AccessLevel;
use hap_core::number::strtoul;

use super::{admin, c_strtoul, count};
use crate::cli::command::{Answer, Args, Client, Reply, error, info};

/// A buffer of `tune.bufsize` as C fills it: a piece which does not fit is
/// dropped, and a shorter one after it may still be taken.
struct Chunk {
    data: String,
    size: usize,
}

impl Chunk {
    /// `chunk_strcat()` and `chunk_appendf()`.
    fn add(&mut self, piece: &str) {
        if self.data.len() + piece.len() < self.size {
            self.data.push_str(piece);
        }
    }

    fn full(&self) -> bool {
        self.data.len() + 1 >= self.size
    }
}

/// `dump_hex()` of `len` bytes at `start`, none of which can be read.
fn unreadable(start: u64, len: i32, size: usize) -> String {
    let mut out = Chunk {
        data: String::new(),
        size,
    };
    let skipped = i64::from((start & 15) as u8);
    let base = start & !15;
    let end = skipped + i64::from(len);
    let mut row = 0;
    while row < end && !out.full() {
        // As `%16p` prints it.
        let at = match base.wrapping_add(row as u64) {
            0 => "(nil)".to_owned(),
            at => format!("{at:#x}"),
        };
        out.add(&format!("  {at:>16}: "));
        let inside = |j: i64| row + j >= skipped && row + j < end;
        for j in 0..16 {
            out.add(if inside(j) { "** " } else { "'' " });
            if j == 7 {
                out.add("- ");
            }
        }
        out.add("  ");
        for j in 0..16 {
            out.add(if inside(j) { "*" } else { "'" });
        }
        out.add("\n");
        row += 16;
    }
    out.data
}

pub(in crate::cli) fn hex(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    if args.get(3).is_empty() {
        return Err(error("Missing memory address to dump from.\n"));
    }
    let start = c_strtoul(args.get(3));
    if start == 0 {
        return Err(error("Will not dump from NULL address.\n"));
    }
    count(client);
    let len = match c_strtoul(args.get(4)) {
        // Some 128 bytes, to the next block of 16.
        0 => (start.wrapping_add(128) & !15).wrapping_sub(start),
        len => len,
    };
    let size = client.shared.global.tune.bufsize as usize;
    Ok(info(unreadable(start, len as i32, size)))
}

/// `%#lx`
fn alternate(value: u64) -> String {
    match value {
        0 => "0".to_owned(),
        value => format!("{value:#x}"),
    }
}

pub(in crate::cli) fn sym(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    if args.get(3).is_empty() {
        return Err(error("Missing memory address to be resolved.\n"));
    }
    count(client);
    let address = c_strtoul(args.get(3));
    let at = alternate(address);
    // C's `main%+#lx` with `main` at 0.
    Ok(info(match address {
        0 => format!("{at} resolves to main+0\n"),
        _ => format!("{at} resolves to main+{at}\n"),
    }))
}

const STREAM_USAGE: &str = "Usage: debug dev stream [ strm=<ptr> ] { <obj> <op> <value> | wake }*\n\
\x20    <obj>   = { strm.f | strm.x | scf.s | scb.s | txn.f | req.f | res.f }\n\
\x20    <op>    = {'' (show) | '=' (assign) | '^' (xor) | '+' (or) | '-' (andnot)}\n\
\x20    <value> = 'now' | 64-bit dec/hex integer (0x prefix supported)\n\
\x20    'wake' wakes the stream assigned to 'strm' (default: current)\n";

pub(in crate::cli) fn stream(client: &mut Client, args: &Args<'_>) -> Answer {
    admin(client)?;
    if args.get(3).is_empty() {
        return Err(error(STREAM_USAGE));
    }
    count(client);
    let mut message = Vec::new();
    for word in (3..).map(|at| args.get(at)).take_while(|w| !w.is_empty()) {
        let name = word
            .split(|c| b"=^+-".contains(c))
            .next()
            .unwrap_or_default();
        match name {
            b"wake" => {}
            b"strm" | b"strm.f" | b"strm.x" | b"txn.f" | b"req.f" | b"res.f" | b"scf.s"
            | b"scb.s" => {
                message.extend_from_slice(b"Skipping inaccessible pointer (nil) for field '");
                message.extend_from_slice(name);
                message.extend_from_slice(b"'.\n");
            }
            _ => {
                return Err(error(
                    [b"Unsupported field name: '", word, b"'.\n"].concat(),
                ));
            }
        }
    }
    Ok(if message.is_empty() {
        Reply::Silent
    } else {
        info(message)
    })
}

const TASK_USAGE: &str = "Usage: debug dev task <ptr> [ wake | expire | kill ]\n\
\x20 By default, dumps some info on task/tasklet <ptr>. 'wake' will wake it up\n\
\x20 with all conditions flags but init/exp. 'expire' will expire the entry, and\n\
\x20 'kill' will kill it (warning: may crash since later not idempotent!). All\n\
\x20 changes may crash the process if performed on a wrong object!\n";

pub(in crate::cli) fn task(client: &mut Client, args: &Args<'_>) -> Answer {
    client.require(AccessLevel::Admin)?;
    let word = args.get(3);
    let whole = strtoul(word).is_some_and(|(_, used)| used == word.len());
    // Too many digits saturate, which is a number all the same.
    let long = !word.is_empty() && word.iter().all(u8::is_ascii_digit);
    if !whole && !long {
        return Err(error(TASK_USAGE));
    }
    client.shared.debug_commands.fetch_add(1, Ordering::Relaxed);
    Err(error(
        "The designated memory area doesn't look like a valid task/tasklet\n",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_memory_as_c_dumps_it() {
        assert_eq!(
            unreadable(0x11, 2, 16384),
            "              0x10: '' ** ** '' '' '' '' '' - '' '' '' '' '' '' '' ''   \
             '**'''''''''''''\n"
        );
        assert!(unreadable(1, 1, 16384).starts_with("             (nil): '' ** '' "));
        assert_eq!(unreadable(1, -5, 16384), "");
        assert!(unreadable(1, i32::MAX, 1024).len() < 1024);
    }
}
