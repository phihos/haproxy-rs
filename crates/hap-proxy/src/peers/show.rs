//! `show peers`: the sections, their peers and what each knows of the tables.
//! C: peers.c: peers_dump_head(), peers_dump_peer(),
//! cli_io_handler_show_peers()
//!
//! Where C prints the address of a structure, one is made up which is the same
//! from one run of the command to the next.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hap_core::freq::tick;
use hap_core::time::human_time;

use super::{AppState, LearnState, Section, TableState, wire};
use crate::runtime::Shared;

/// What C shows of `last_change`: the seconds its clock starts at.
const STARTED: i64 = 4_294_946;

/// Something to print where C prints an address.
fn address<T>(of: &T) -> String {
    format!("{:p}", std::ptr::from_ref(of))
}

/// A tick as it is from now.
fn from_now(at: u32, now: u32) -> String {
    if at == 0 {
        "<NEVER>".into()
    } else if tick::is_expired(at, now) {
        "<PAST>".into()
    } else {
        human_time(at.wrapping_sub(now) as i32, 1000)
    }
}

fn status(status: i32) -> &'static str {
    match status {
        wire::CONNECTING => "CONN",
        wire::CONNECTED => "HSHK",
        wire::SUCCESS => "ESTA",
        wire::TRY_AGAIN => "RETR",
        wire::BAD_PROTOCOL => "PROT",
        wire::BAD_VERSION => "VERS",
        wire::BAD_HOST => "NAME",
        wire::BAD_PEER => "UNKN",
        _ => "NONE",
    }
}

fn head(shared: &Shared, section: &Section, out: &mut String) {
    let now = crate::stick::now(shared.clock);
    let state = section.state.lock();
    let started = (shared.local_time)(STARTED).tm;
    let _ = writeln!(
        out,
        "{}: [{:02}/{}/{:04}:{:02}:{:02}:{:02}] id={} disabled=0 flags=0x{:x} resync_timeout={} task_calls={}",
        address(section),
        started.day,
        hap_core::time::MONTHS[started.month as usize % 12],
        started.year,
        started.hour,
        started.minute,
        started.second,
        String::from_utf8_lossy(&section.name),
        state.flags,
        from_now(state.resync_timeout, now),
        state.runs,
    );
}

fn table_of(section: &Section, state: &TableState) -> String {
    String::from_utf8_lossy(&section.tables[state.at].table.settings().name).into_owned()
}

/// C: chunk_appendf() into a buffer of `tune.bufsize`: a piece which does not
/// fit is left out whole, and a shorter one after it may still get in.
struct Chunk {
    bytes: Vec<u8>,
    size: usize,
}

impl Chunk {
    fn new(size: usize) -> Chunk {
        let bytes = Vec::new();
        Chunk { bytes, size }
    }

    /// One call of chunk_appendf().
    fn append(&mut self, piece: std::fmt::Arguments<'_>) {
        let before = self.bytes.len();
        // Writing into a `Vec` cannot fail.
        let _ = self.bytes.write_fmt(piece);
        self.keep_or_drop(before);
    }

    /// The same for a piece with a value which need not be text.
    fn append_value(&mut self, piece: std::fmt::Arguments<'_>, value: &[u8]) {
        let before = self.bytes.len();
        let _ = self.bytes.write_fmt(piece);
        self.bytes.extend_from_slice(value);
        self.keep_or_drop(before);
    }

    fn keep_or_drop(&mut self, before: usize) {
        // C's end of string needs a byte too.
        if self.bytes.len() >= self.size {
            self.bytes.truncate(before);
        }
    }
}

/// The entries of a dictionary cache, four to a line.
fn list<'a>(out: &mut Chunk, values: impl Iterator<Item = &'a [u8]>) {
    for (number, value) in values.enumerate() {
        if number % 4 == 0 {
            out.append(format_args!("\n        "));
        }
        out.append_value(format_args!("  {number:3} -> "), value);
    }
}

fn peer(shared: &Shared, section: &Section, at: usize, dictionary: bool, out: &mut Vec<u8>) {
    let now = crate::stick::now(shared.clock);
    let config = &section.peers[at];
    let state = section.state.lock();
    let peer = &state.peers[at];
    let mut text = Chunk::new(shared.global.tune.bufsize as usize);
    text.append(format_args!(
        "  {}: id={}({},{}) addr={}:{} app_state={} learn_state={} last_status={}",
        address(peer),
        String::from_utf8_lossy(&config.name),
        if config.local { "local" } else { "remote" },
        if peer.session.is_some() {
            "active"
        } else {
            "inactive"
        },
        config
            .address
            .to_text(None, false)
            .map_or_else(Default::default, |t| {
                String::from_utf8_lossy(&t).into_owned()
            }),
        config.port,
        match peer.app_state {
            AppState::Stopped => "STOPPED",
            AppState::Starting => "STARTING",
            AppState::Running => "RUNNING",
            AppState::Stopping => "STOPPING",
        },
        match peer.learn_state {
            LearnState::NotAssigned => "NOTASSIGNED",
            LearnState::Assigned => "ASSIGNED",
            LearnState::Processing => "PROCESSING",
            LearnState::Finished => "FINISHED",
        },
        status(peer.status),
    ));
    let since = match peer.last_handshake {
        0 => "<NEVER>".into(),
        at => human_time(now.wrapping_sub(at) as i32, 1000),
    };
    text.append(format_args!(" last_hdshk={since}\n"));
    text.append(format_args!(
        "        reconnect={}",
        from_now(peer.reconnect, now)
    ));
    text.append(format_args!(" heartbeat={}", from_now(peer.heartbeat, now)));
    text.append(format_args!(
        " confirm={} tx_hbt={} rx_hbt={} no_hbt={} new_conn={} proto_err={} coll={}\n",
        peer.confirm,
        peer.tx_heartbeats,
        peer.rx_heartbeats,
        peer.no_heartbeats,
        peer.new_connections,
        peer.protocol_errors,
        peer.collisions,
    ));
    text.append(format_args!("        flags=0x{:x}", peer.flags));
    if let Some(session) = &peer.session {
        text.append(format_args!(
            " appctx:{} st0={} st1=0 task_calls={}",
            address(&*session.notify),
            if session.connected { 7 } else { 6 },
            session.turns,
        ));
        text.append(format_args!(" state={}", session.stream_state));
        // Only a connection which was accepted is one of this process's own.
        if let Some((from, to)) = &session.addresses {
            let xprt = if session.tls { "SSL" } else { "RAW" };
            text.append(format_args!("\n        xprt={xprt}"));
            text.append(format_args!(" src={from}"));
            text.append(format_args!(" addr={to}"));
        }
    }
    let named = |title: &str, index: Option<usize>, text: &mut Chunk| {
        if let Some(state) = index.and_then(|i| peer.tables.get(i)) {
            text.append(format_args!(
                "\n        {title}:{} id={} local_id={} remote_id={}",
                address(state),
                table_of(section, state),
                state.local_id,
                state.remote_id
            ));
        }
    };
    named("remote_table", peer.remote_table, &mut text);
    named("last_local_table", peer.last_local_table, &mut text);
    if !peer.tables.is_empty() {
        text.append(format_args!("\n        shared tables:"));
    }
    for state in &peer.tables {
        let table = &section.tables[state.at].table;
        text.append(format_args!(
            "\n          {} local_id={} remote_id={} flags=0x{:x} remote_data=0x{:x}",
            address(state),
            state.local_id,
            state.remote_id,
            state.flags,
            state.remote_data,
        ));
        text.append(format_args!(
            "\n              last_acked={} last_pushed={} last_get={} teaching_origin={} \
             update={}",
            state.last_acked,
            state.last_pushed,
            state.last_get,
            state.teaching_origin,
            state.update,
        ));
        text.append(format_args!(
            "\n              table:{} id={} update={} localupdate={} refcnt={}",
            address(&**table),
            table_of(section, state),
            table.last_update(),
            table.local_update(),
            u32::from(!section.released.load(Ordering::Acquire)),
        ));
        if !dictionary {
            text.append(format_args!(
                "\n        Dictionary cache not dumped (use \"show peers dict\")"
            ));
            continue;
        }
        text.append(format_args!("\n        TX dictionary cache:"));
        let sent = peer.dictionary.sent.iter().map_while(Option::as_ref);
        list(&mut text, sent.map(|value| &value[..]));
        text.append(format_args!("\n        RX dictionary cache:"));
        let received = peer.dictionary.received.iter();
        list(
            &mut text,
            received.map(|value| value.as_deref().unwrap_or(b"-")),
        );
    }
    text.append(format_args!("\n"));
    out.extend_from_slice(&text.bytes);
}

/// What is left to show: the sections in C's order, the last declared first.
pub(crate) struct Show {
    sections: Vec<Arc<Section>>,
    /// The section at work, and the peer of it which comes next: none for its
    /// head.
    at: usize,
    peer: Option<usize>,
    dictionary: bool,
}

impl Show {
    /// All sections, or the one of `name`. `None` if there is none of it.
    pub(crate) fn new(shared: &Shared, name: Option<&[u8]>, dictionary: bool) -> Option<Show> {
        let all = shared.peers.sections.iter().rev().cloned();
        let sections = match name {
            None => all.collect(),
            Some(name) => vec![all.into_iter().find(|s| s.name == name)?],
        };
        Some(Show {
            sections,
            at: 0,
            peer: None,
            dictionary,
        })
    }

    /// The next head or peer. False once all has been shown.
    pub(crate) fn next(&mut self, shared: &Shared, out: &mut Vec<u8>) -> bool {
        let Some(section) = self.sections.get(self.at) else {
            return false;
        };
        match self.peer {
            None => {
                let mut text = String::new();
                if self.at != 0 {
                    text.push('\n');
                }
                head(shared, section, &mut text);
                out.extend_from_slice(text.as_bytes());
                self.peer = Some(0);
            }
            Some(at) if at < section.peers.len() => {
                peer(shared, section, at, self.dictionary, out);
                self.peer = Some(at + 1);
            }
            Some(_) => {
                self.at += 1;
                self.peer = None;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Chunk;

    #[test]
    fn a_piece_which_does_not_fit_is_left_out_whole() {
        let mut chunk = Chunk::new(8);
        chunk.append(format_args!("abcde"));
        chunk.append(format_args!("fgh"));
        chunk.append_value(format_args!("f"), b"g");
        chunk.append(format_args!("h"));
        assert_eq!(chunk.bytes, b"abcdefg");
    }
}
