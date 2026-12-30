//! What a session writes: acknowledgements, table definitions, updates and the
//! control messages.
//! C: peers.c: peer_send_msgs(), peer_send_teachmsgs(),
//! peer_prepare_updatemsg(), peer_prepare_switchmsg()

use hap_core::hash::xxh64;
use hap_core::number::encode_varint;
use hap_stick::{DataType, EntryRef, KeyType, Kind};

use super::dict::ENTRIES;
use super::wire;
use super::{LearnState, Peer, PeerConfig, Section, SharedTable, flag, resync};
use crate::runtime::Shared;
use crate::trace::level;
use crate::trace::peers::{Of, event};

/// `SHTABLE_F_TEACH_STAGE*`
const STAGE1: u32 = 1;
const STAGE2: u32 = 2;

/// The buffer a session writes into, which holds `room` bytes.
pub struct Output {
    pub bytes: Vec<u8>,
    pub room: usize,
}

/// Why writing stops before all is written.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// The buffer is full: go on once it has been written out.
    Full,
    /// Enough for one turn: come again.
    Turn,
    /// A message does not fit a buffer: the session ends.
    TooLong,
}

impl Output {
    pub fn put(&mut self, message: &[u8]) -> Result<(), Stop> {
        if message.len() > self.room {
            return Err(Stop::TooLong);
        }
        if self.bytes.len() + message.len() > self.room {
            return Err(Stop::Full);
        }
        self.bytes.extend_from_slice(message);
        Ok(())
    }
}

/// How a peer is brought up to date with a table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lesson {
    /// What changes here.
    Changes,
    /// All there is after what it has acknowledged,
    Stage1,
    /// and what came before.
    Stage2,
}

/// The number of a data type as its bit in a definition.
fn bit(data: DataType) -> u64 {
    1 << data as u32
}

/// The key type as messages have it (`peer_net_key_type`).
pub(super) fn net_key_type(key_type: KeyType) -> u64 {
    match key_type {
        KeyType::Integer => 2,
        KeyType::Ip => 4,
        KeyType::Ipv6 => 5,
        KeyType::Str => 6,
        KeyType::Binary => 7,
    }
}

/// The definition of a table, which also switches to it.
fn definition(shared: &SharedTable, local_id: i32) -> Vec<u8> {
    let table = &shared.table;
    let settings = table.settings();
    let mut body = Vec::new();
    encode_varint(&mut body, local_id as i64 as u64);
    encode_varint(&mut body, shared.name.len() as u64);
    body.extend_from_slice(&shared.name);
    encode_varint(&mut body, net_key_type(settings.key_type));
    encode_varint(&mut body, settings.key_size);
    let mut data = 0;
    let mut parameters = Vec::new();
    for kind in DataType::ALL.into_iter().filter(|&d| table.stores(d)) {
        let rate = kind.kind() == Kind::Rate;
        if kind.is_array() {
            encode_varint(&mut parameters, kind as u64);
            encode_varint(&mut parameters, table.elements(kind).into());
        } else if rate {
            encode_varint(&mut parameters, kind as u64);
        }
        if rate {
            encode_varint(&mut parameters, table.period(kind).into());
        }
        data |= bit(kind);
    }
    encode_varint(&mut body, data);
    encode_varint(&mut body, i64::from(settings.expire as i32) as u64);
    body.extend_from_slice(&parameters);
    wire::frame(wire::DEFINE, &body)
}

/// What one entry is sent as.
struct Update<'a> {
    entry: &'a EntryRef,
    number: u32,
    /// The number has to be said: it does not follow the last one.
    identified: bool,
    /// With the time the entry has left.
    timed: bool,
    now: u32,
}

impl Update<'_> {
    /// Writes the message into `message`, by way of `body`, and gives the
    /// number in the dictionary it tells of for the first time.
    fn message(
        &self,
        peer: &mut Peer,
        last_pushed: u32,
        body: &mut Vec<u8>,
        message: &mut Vec<u8>,
    ) -> Option<usize> {
        let table = self.entry.table();
        let identified = self.identified
            || last_pushed == 0
            || self.number < last_pushed
            || self.number.wrapping_sub(last_pushed) != 1;
        body.clear();
        if identified {
            body.extend_from_slice(&self.number.to_be_bytes());
        }
        if self.timed {
            let left = self.entry.remaining(self.now);
            body.extend_from_slice(&left.to_be_bytes());
        }
        let key = self.entry.key();
        match table.settings().key_type {
            KeyType::Str => {
                encode_varint(body, key.len() as u64);
                body.extend_from_slice(key);
            }
            KeyType::Integer => {
                let number = key.try_into().map_or(0, u32::from_ne_bytes);
                body.extend_from_slice(&number.to_be_bytes());
            }
            _ => body.extend_from_slice(key),
        }
        let mut told = None;
        let values = self.entry.values();
        for data in DataType::ALL.into_iter().filter(|&d| table.stores(d)) {
            let elements = if data.is_array() {
                table.elements(data)
            } else {
                1
            };
            for index in 0..elements {
                match data.kind() {
                    Kind::Sint => {
                        let value = values.sint(data, index).unwrap_or(0);
                        encode_varint(body, i64::from(value) as u64);
                    }
                    Kind::Uint => {
                        let value = values.uint(data, index).unwrap_or(0);
                        encode_varint(body, value.into());
                    }
                    Kind::Ull => encode_varint(body, values.ull(data).unwrap_or(0)),
                    Kind::Rate => {
                        let counter = values.freq(data, index).unwrap_or_default();
                        encode_varint(body, self.now.wrapping_sub(counter.tick).into());
                        encode_varint(body, counter.curr.into());
                        encode_varint(body, counter.prev.into());
                    }
                    Kind::Dictionary => {
                        let Some(value) = values.server_key_shared() else {
                            encode_varint(body, 0);
                            continue;
                        };
                        let numbered = peer.dictionary.number(value);
                        debug_assert!(numbered.number < ENTRIES);
                        let mut content = Vec::new();
                        encode_varint(&mut content, numbered.number as u64 + 1);
                        if numbered.new {
                            encode_varint(&mut content, value.len() as u64);
                            content.extend_from_slice(value);
                            told = Some(numbered.number);
                        }
                        encode_varint(body, content.len() as u64);
                        body.extend_from_slice(&content);
                    }
                }
            }
        }
        let kind = match (self.timed, identified) {
            (true, true) => wire::UPDATE_TIMED,
            (true, false) => wire::INC_UPDATE_TIMED,
            (false, true) => wire::UPDATE,
            (false, false) => wire::INC_UPDATE,
        };
        wire::frame_into(message, kind, body);
        told
    }
}

/// The next entry of the lesson (`peer_teach_*_stksess_lookup`).
fn lookup(
    lesson: Lesson,
    shared: &SharedTable,
    state: &mut super::TableState,
) -> Option<(u32, EntryRef)> {
    let table = &shared.table;
    // Read before the order is looked at: a change made meanwhile has a later
    // number, and must not be taken for one which has been sent.
    let local = table.local_update();
    let next = table.update_from(state.last_pushed.wrapping_add(1));
    let found = match lesson {
        Lesson::Changes => {
            let found = next.or_else(|| {
                table
                    .first_update()
                    .filter(|(number, _)| *number != state.last_pushed)
            });
            // Further than the last change made here: beyond it.
            let beyond = |number: u32| {
                number.wrapping_sub(state.last_pushed) > local.wrapping_sub(state.last_pushed)
            };
            match found {
                Some((number, entry)) if !beyond(number) => Some((number, entry)),
                _ => {
                    state.last_pushed = local;
                    None
                }
            }
        }
        Lesson::Stage1 => {
            if next.is_none() {
                state.flags |= STAGE1;
                if let Some((first, _)) = table.first_update() {
                    state.last_pushed = first.wrapping_sub(1);
                }
            }
            next
        }
        Lesson::Stage2 => {
            let found = next.filter(|(number, _)| *number <= state.teaching_origin);
            if found.is_none() {
                state.flags |= STAGE2;
            }
            found
        }
    };
    if let Some((_, entry)) = &found {
        entry.shown_to_peer();
    }
    found
}

/// What writing for one peer goes through.
pub(super) struct Teaching<'a> {
    pub shared: &'a Shared,
    /// Which peer it is, and `peers->flags`: for the traces.
    pub at: usize,
    pub flags: u32,
    pub section: &'a Section,
    pub config: &'a PeerConfig,
    pub peer: &'a mut Peer,
    pub out: &'a mut Output,
    pub now: u32,
}

impl Teaching<'_> {
    /// The lines about the peer, of the table at `table` of it.
    fn of(&self, table: Option<usize>) -> Of<'_> {
        let of = Of::peer(self.shared, self.section, self.at, self.peer, self.flags);
        match table {
            Some(table) => of.of_table(&self.peer.tables[table]),
            None => of,
        }
    }

    /// Writes a message of which `line` speaks at the level `proto`.
    fn send(
        &mut self,
        message: &[u8],
        table: Option<usize>,
        (events, at, said): (u64, &'static str, &'static str),
    ) -> Result<(), Stop> {
        let of = self.of(table);
        let tx = event::IO | event::TX;
        of.proto(tx | events, at, said);
        of.sent();
        self.out.put(message)
    }

    /// A developer line or one of the level `proto` which names the table at
    /// `table` and is said once its message is in the buffer.
    fn written(
        &self,
        table: usize,
        level: usize,
        (events, at): (u64, &'static str),
        said: impl FnOnce(&str) -> String,
    ) {
        let of = self.of(Some(table));
        if !of.traced() {
            return;
        }
        let name = &self.section.tables[self.peer.tables[table].at].name;
        let said = said(&String::from_utf8_lossy(name));
        of.printf(level, events, at, &said);
    }

    /// Sends the updates of the table at `at` of the peer
    /// (`peer_send_teachmsgs`).
    fn lesson(&mut self, lesson: Lesson, at: usize) -> Result<(), Stop> {
        let table = self.peer.tables[at].at;
        let shared = &self.section.tables[table];
        self.of(Some(at)).devel(
            event::IO,
            "peer_send_teachmsgs",
            "src/peers.c:1703",
            "entering",
        );
        if self.peer.last_local_table != Some(at) {
            let message = definition(shared, self.peer.tables[at].local_id);
            let what = (
                event::SWITCH,
                "src/peers.c:1405",
                "send table switch message",
            );
            self.send(&message, Some(at), what)?;
            self.peer.last_local_table = Some(at);
            let place = (event::SWITCH, "src/peers.c:1713");
            self.written(at, level::DEVELOPER, place, |name| {
                format!("table switch message sent (table={name})")
            });
        }
        let timed = lesson != Lesson::Changes && self.peer.flags & flag::DOWNGRADE == 0;
        // The first message says its number.
        let mut identified = true;
        let mut sent = 0;
        // Written over for each entry.
        let (mut body, mut message) = (Vec::with_capacity(64), Vec::with_capacity(64));
        loop {
            let found = lookup(lesson, shared, &mut self.peer.tables[at]);
            let Some((number, entry)) = found else {
                self.of(Some(at)).devel(
                    event::IO,
                    "peer_send_teachmsgs",
                    "src/peers.c:1794",
                    "leaving",
                );
                return Ok(());
            };
            if self.config.shard != 0 && self.shard(shared, &entry) != self.config.shard {
                self.peer.tables[at].last_pushed = number;
                identified = true;
                continue;
            }
            let update = Update {
                entry: &entry,
                number,
                identified,
                timed,
                now: self.now,
            };
            let last_pushed = self.peer.tables[at].last_pushed;
            let told = update.message(self.peer, last_pushed, &mut body, &mut message);
            let what = (event::UPDATE, "src/peers.c:1448", "send update message");
            if let Err(stop) = self.send(&message, Some(at), what) {
                // The peer would never learn the value.
                if let Some(number) = told {
                    self.peer.dictionary.untold(number);
                }
                return Err(stop);
            }
            self.peer.tables[at].last_pushed = number;
            let place = (event::UPDATE, "src/peers.c:1777");
            self.written(at, level::DEVELOPER, place, |name| {
                format!("update message sent (table={name}, updateid={number})")
            });
            identified = false;
            sent += 1;
            if sent >= self.section.max_updates {
                return Err(Stop::Turn);
            }
        }
    }

    /// The shard of an entry (`stktable_get_key_shard`).
    fn shard(&self, shared: &SharedTable, entry: &EntryRef) -> i32 {
        entry.shard(|key| shard_of(shared.seed, self.section.shards, key) as u32) as i32
    }

    /// Writes what there is to write (`peer_send_msgs`). `peers` is the flags
    /// of the section.
    pub(super) fn messages(&mut self, peers: u32, old_processes: usize) -> Result<(), Stop> {
        let events = event::IO;
        self.of(None)
            .devel(events, "peer_send_msgs", "src/peers.c:2822", "entering");
        let written = self.write_all(peers, old_processes);
        self.of(None)
            .devel(events, "peer_send_msgs", "src/peers.c:2954", "leaving");
        written
    }

    fn write_all(&mut self, peers: u32, old_processes: usize) -> Result<(), Stop> {
        // Only a remote peer is asked here.
        if self.peer.learn_state == LearnState::Assigned {
            let what = (
                event::CTRL,
                "src/peers.c:1491",
                "send resync request message",
            );
            let message = wire::control(wire::CONTROL, wire::RESYNC_REQUEST);
            self.send(&message, None, what)?;
            self.peer.learn_state = LearnState::Processing;
            self.of(None).state(
                event::IO | event::RESYNC,
                "src/peers.c:2831",
                "Start processing resync",
            );
        }
        let tables = self.peer.tables.len();
        if tables != 0 {
            let next = |at: usize| (at + 1) % tables;
            let last = self.peer.last_local_table.unwrap_or(0);
            let stopped_at = *self.peer.stop_local_table.get_or_insert(last);
            let mut at = next(stopped_at);
            let mut turns = 0;
            loop {
                let state = &self.peer.tables[at];
                if state.last_get != state.last_acked {
                    let mut body = Vec::new();
                    encode_varint(&mut body, i64::from(state.remote_id) as u64);
                    body.extend_from_slice(&state.last_get.to_be_bytes());
                    let what = (event::ACK, "src/peers.c:1422", "send ack message");
                    self.send(&wire::frame(wire::ACK, &body), Some(at), what)?;
                    let acked = self.peer.tables[at].last_get;
                    self.peer.tables[at].last_acked = acked;
                    let place = (event::ACK, "src/peers.c:2859");
                    self.written(at, level::PROTO, place, |name| {
                        format!("ack message sent (table={name}, updateid={acked})")
                    });
                }
                if self.peer.flags & flag::TEACH_PROCESS == 0 {
                    // A process which replaces another pushes nothing before
                    // it has learnt its tables: what it counted meanwhile
                    // would overwrite the counters of the others.
                    let state = &self.peer.tables[at];
                    let local = self.section.tables[state.at].table.local_update();
                    let must_send = self.peer.learn_state == LearnState::NotAssigned
                        && (old_processes == 0 || peers & resync::STATE == resync::FINISHED)
                        && state.last_pushed != local;
                    if must_send {
                        self.of(Some(at)).proto(
                            event::IO,
                            "src/peers.c:1813",
                            "send teach process messages",
                        );
                    }
                    if must_send && let Err(stop) = self.lesson(Lesson::Changes, at) {
                        self.peer.stop_local_table = self.peer.last_local_table;
                        return Err(stop);
                    }
                } else if self.peer.flags & flag::TEACH_FINISHED == 0 {
                    for (lesson, done) in [(Lesson::Stage1, STAGE1), (Lesson::Stage2, STAGE2)] {
                        let due = self.peer.tables[at].flags & done == 0;
                        if due {
                            let (at_line, message) = match done {
                                STAGE1 => ("src/peers.c:1830", "send teach stage1 messages"),
                                _ => ("src/peers.c:1847", "send teach stage2 messages"),
                            };
                            self.of(Some(at)).proto(event::IO, at_line, message);
                        }
                        if due && let Err(stop) = self.lesson(lesson, at) {
                            self.peer.stop_local_table = self.peer.last_local_table;
                            return Err(stop);
                        }
                    }
                }
                if at == last {
                    self.peer.stop_local_table = None;
                    break;
                }
                // Where to start again from if this is interrupted.
                self.peer.stop_local_table = Some(at);
                turns += 1;
                if turns >= self.section.max_updates {
                    return Err(Stop::Turn);
                }
                at = next(at);
            }
        }
        if self.peer.flags & flag::TEACH == flag::TEACH_PROCESS {
            let kind = if peers & resync::STATE == resync::FINISHED {
                wire::RESYNC_FINISHED
            } else {
                wire::RESYNC_PARTIAL
            };
            // One line for both.
            let what = (
                event::CTRL,
                "src/peers.c:1530",
                "send full resync finish message",
            );
            self.send(&wire::control(wire::CONTROL, kind), None, what)?;
            self.peer.flags |= flag::TEACH_FINISHED;
            self.of(None).state(
                event::IO | event::RESYNC,
                "src/peers.c:2940",
                "full/partial resync finished",
            );
        }
        while self.peer.confirm != 0 {
            let what = (
                event::CTRL,
                "src/peers.c:1509",
                "send resync confirm message",
            );
            let message = wire::control(wire::CONTROL, wire::RESYNC_CONFIRM);
            self.send(&message, None, what)?;
            self.of(None).state(
                event::IO | event::RESYNC,
                "src/peers.c:2948",
                "Confirm resync is finished",
            );
            self.peer.confirm -= 1;
        }
        Ok(())
    }
}

/// The shard of `key` among `shards`, from 1, or 0 without shards.
pub(crate) fn shard_of(seed: u64, shards: i32, key: &[u8]) -> i32 {
    if shards == 0 {
        return 0;
    }
    (xxh64(key, seed) % shards as i64 as u64) as i32 + 1
}
