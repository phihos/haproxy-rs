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
    /// The message, and the number in the dictionary it tells of for the first
    /// time.
    fn message(&self, peer: &mut Peer, last_pushed: u32) -> (Vec<u8>, Option<usize>) {
        let table = self.entry.table();
        let identified = self.identified
            || last_pushed == 0
            || self.number < last_pushed
            || self.number.wrapping_sub(last_pushed) != 1;
        let mut body = Vec::new();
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
                encode_varint(&mut body, key.len() as u64);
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
                        encode_varint(&mut body, i64::from(value) as u64);
                    }
                    Kind::Uint => {
                        let value = values.uint(data, index).unwrap_or(0);
                        encode_varint(&mut body, value.into());
                    }
                    Kind::Ull => encode_varint(&mut body, values.ull(data).unwrap_or(0)),
                    Kind::Rate => {
                        let counter = values.freq(data, index).unwrap_or_default();
                        encode_varint(&mut body, self.now.wrapping_sub(counter.tick).into());
                        encode_varint(&mut body, counter.curr.into());
                        encode_varint(&mut body, counter.prev.into());
                    }
                    Kind::Dictionary => {
                        let Some(value) = values.server_key_shared() else {
                            encode_varint(&mut body, 0);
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
                        encode_varint(&mut body, content.len() as u64);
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
        (wire::frame(kind, &body), told)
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
    pub section: &'a Section,
    pub config: &'a PeerConfig,
    pub peer: &'a mut Peer,
    pub out: &'a mut Output,
    pub now: u32,
}

impl Teaching<'_> {
    /// Sends the updates of the table at `at` of the peer
    /// (`peer_send_teachmsgs`).
    fn lesson(&mut self, lesson: Lesson, at: usize) -> Result<(), Stop> {
        let table = self.peer.tables[at].at;
        let shared = &self.section.tables[table];
        if self.peer.last_local_table != Some(at) {
            let message = definition(shared, self.peer.tables[at].local_id);
            self.out.put(&message)?;
            self.peer.last_local_table = Some(at);
        }
        let timed = lesson != Lesson::Changes && self.peer.flags & flag::DOWNGRADE == 0;
        // The first message says its number.
        let mut identified = true;
        let mut sent = 0;
        loop {
            let found = lookup(lesson, shared, &mut self.peer.tables[at]);
            let Some((number, entry)) = found else {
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
            let (message, told) = update.message(self.peer, last_pushed);
            if let Err(stop) = self.out.put(&message) {
                // The peer would never learn the value.
                if let Some(number) = told {
                    self.peer.dictionary.untold(number);
                }
                return Err(stop);
            }
            self.peer.tables[at].last_pushed = number;
            identified = false;
            sent += 1;
            if sent >= self.section.max_updates {
                return Err(Stop::Turn);
            }
        }
    }

    /// The shard of an entry (`stktable_get_key_shard`).
    fn shard(&self, shared: &SharedTable, entry: &EntryRef) -> i32 {
        shard_of(shared.seed, self.section.shards, entry.key())
    }

    /// Writes what there is to write (`peer_send_msgs`). `peers` is the flags
    /// of the section.
    pub(super) fn messages(&mut self, peers: u32, old_processes: usize) -> Result<(), Stop> {
        // Only a remote peer is asked here.
        if self.peer.learn_state == LearnState::Assigned {
            self.out
                .put(&wire::control(wire::CONTROL, wire::RESYNC_REQUEST))?;
            self.peer.learn_state = LearnState::Processing;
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
                    self.out.put(&wire::frame(wire::ACK, &body))?;
                    self.peer.tables[at].last_acked = self.peer.tables[at].last_get;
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
                    if must_send && let Err(stop) = self.lesson(Lesson::Changes, at) {
                        self.peer.stop_local_table = self.peer.last_local_table;
                        return Err(stop);
                    }
                } else if self.peer.flags & flag::TEACH_FINISHED == 0 {
                    for (lesson, done) in [(Lesson::Stage1, STAGE1), (Lesson::Stage2, STAGE2)] {
                        if self.peer.tables[at].flags & done == 0
                            && let Err(stop) = self.lesson(lesson, at)
                        {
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
            self.out.put(&wire::control(wire::CONTROL, kind))?;
            self.peer.flags |= flag::TEACH_FINISHED;
        }
        while self.peer.confirm != 0 {
            self.out
                .put(&wire::control(wire::CONTROL, wire::RESYNC_CONFIRM))?;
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
