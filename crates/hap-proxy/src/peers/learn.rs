//! What a session reads: table definitions, updates, acknowledgements and the
//! control messages.
//! C: peers.c: peer_treat_updatemsg(), peer_treat_definemsg(),
//! peer_treat_switchmsg(), peer_treat_ackmsg(), peer_treat_awaited_msg()

use std::sync::Arc;

use hap_core::freq::{FreqCtr, tick};
use hap_stick::{DataType, EntryRef, Key, KeyType, KeyValue, Kind, Later, Table};

use super::dict::ENTRIES;
use super::teach::net_key_type;
use super::wire::{self, Cursor};
use super::{LearnState, Peer, Section, SharedTable, flag};

/// The message is not one of the protocol: the session ends with an error.
#[derive(Debug)]
pub struct Malformed(pub Note);

/// Where C says something about a message, and what.
pub(super) type Note = (&'static str, &'static str);

const DATA_TYPES: usize = DataType::ALL.len();

fn int(cursor: &mut Cursor<'_>, note: Note) -> Result<u64, Malformed> {
    cursor.int().ok_or(Malformed(note))
}

const NO_TABLE_ID: Note = (
    "src/peers.c:2407",
    "malformed table definition message: no table id",
);
const NO_NAME_LENGTH: Note = (
    "src/peers.c:2413",
    "malformed table definition message: no table name length",
);
const NO_NAME: Note = (
    "src/peers.c:2419",
    "malformed table definition message: no table name",
);
const DICT: Note = (
    "src/peers.c:2180",
    "malformed update message: invalid dict value",
);

/// `RESYNCREQ`: the peer asks for all there is.
pub(super) fn resync_requested(peer: &mut Peer) {
    for table in &mut peer.tables {
        table.teaching_origin = table.update;
        table.last_pushed = table.update;
        table.flags = 0;
    }
    peer.flags &= !flag::TEACH;
    peer.flags |= flag::TEACH_PROCESS | flag::RESYNC_REQUESTED;
}

/// `RESYNCFINISHED` or `RESYNCPARTIAL`: the lesson asked for is over. True if
/// the section has to hear of it.
pub(super) fn lesson_over(peer: &mut Peer, partial: bool) -> bool {
    let learning = peer.learn_state == LearnState::Processing;
    if learning {
        peer.learn_state = LearnState::Finished;
        peer.flags |= flag::WAIT_SYNC_ACK;
        if partial {
            peer.flags |= flag::LEARN_NOT_UP_TO_DATE;
        }
    }
    peer.confirm = peer.confirm.wrapping_add(1);
    learning
}

/// `RESYNCCONFIRM`: the peer has learnt what it was taught.
pub(super) fn lesson_confirmed(peer: &mut Peer) {
    for table in &mut peer.tables {
        table.update = table.teaching_origin;
        table.last_pushed = table.teaching_origin;
        table.flags = 0;
    }
    peer.flags &= !flag::TEACH;
}

/// An acknowledgement: how far the peer has got with one of our tables.
pub(super) fn acknowledgement(peer: &mut Peer, body: &[u8]) -> Result<(), Malformed> {
    if peer.flags & flag::TEACH_PROCESS != 0 {
        return Ok(());
    }
    let note = ("src/peers.c:2326", "malformed ack message: no table id");
    let mut cursor = Cursor::new(body);
    let id = int(&mut cursor, note)? as u32;
    let update = cursor.u32().ok_or(Malformed(note))?;
    if let Some(table) = peer.tables.iter_mut().find(|t| t.local_id as u32 == id) {
        table.update = update;
    }
    Ok(())
}

/// Which table the updates that follow are of.
pub(super) fn switch(peer: &mut Peer, body: &[u8]) -> Result<(), Malformed> {
    let note = (
        "src/peers.c:2365",
        "malformed table switch message: no table id",
    );
    let id = int(&mut Cursor::new(body), note)? as i32;
    // 0 is the number of the tables the peer has not defined.
    peer.remote_table = peer
        .tables
        .iter()
        .position(|t| id != 0 && t.remote_id == id);
    Ok(())
}

/// The peer says what it calls one of our tables and what it sends of it.
pub(super) fn definition(
    section: &Section,
    peer: &mut Peer,
    body: &[u8],
) -> Result<Option<Note>, Malformed> {
    let mut cursor = Cursor::new(body);
    let id = int(&mut cursor, NO_TABLE_ID)? as i32;
    let name_length = int(&mut cursor, NO_NAME_LENGTH)? as i32;
    peer.remote_table = None;
    if name_length == 0 || (name_length > 0 && name_length as usize >= cursor.left()) {
        return Err(Malformed(NO_NAME));
    }
    // One below zero, as `int` takes a huge number, names no table.
    let name = match usize::try_from(name_length) {
        Ok(length) => Some(cursor.bytes(length).ok_or(Malformed(NO_NAME))?),
        Err(_) => None,
    };
    let mut found = None;
    for (at, state) in peer.tables.iter_mut().enumerate() {
        if state.remote_id == id {
            state.remote_id = 0;
        }
        if found.is_none() && name.is_some_and(|name| section.tables[state.at].name == name) {
            found = Some(at);
        }
    }
    let Some(at) = found else {
        return Ok(Some((
            "src/peers.c:2434",
            "ignore table definition message: table not found",
        )));
    };
    let table = &section.tables[peer.tables[at].at].table;
    let note = (
        "src/peers.c:2446",
        "malformed table definition message: no table type",
    );
    if cursor.left() == 0 {
        return Err(Malformed((
            "src/peers.c:2440",
            "malformed table definition message: truncated message",
        )));
    }
    let key_type = int(&mut cursor, note)? as i32;
    // `PEER_KT_TYPES`
    if !(0..8).contains(&key_type) {
        return Ok(Some((
            "src/peers.c:2452",
            "ignore table definition message: unknown table type",
        )));
    }
    let note = (
        "src/peers.c:2458",
        "malformed table definition message: no key length",
    );
    let key_size = int(&mut cursor, note)? as i32;
    let note = (
        "src/peers.c:2464",
        "malformed table definition message: no data type",
    );
    let data = int(&mut cursor, note)?;
    let settings = table.settings();
    if net_key_type(settings.key_type) != key_type as u64
        || settings.key_size != i64::from(key_size) as u64
    {
        return Ok(Some((
            "src/peers.c:2471",
            "ignore table definition message: no key/type match",
        )));
    }
    let stored = DataType::ALL
        .into_iter()
        .filter(|&d| data & (1 << d as u32) != 0);
    // With the expiry come the parameters of the data types.
    if cursor.int().is_some() {
        for kind in stored {
            let rate = kind.kind() == Kind::Rate;
            if !kind.is_array() && !rate {
                continue;
            }
            let Some(said) = cursor.int() else {
                if kind.is_array() {
                    return Ok(Some((
                        "src/peers.c:2494",
                        "ignore table definition message: missing meta data for array",
                    )));
                }
                return Ok(Some((
                    "src/peers.c:2531",
                    "ignore table definition message: missing data for frqp",
                )));
            };
            if said != kind as u64 {
                if kind.is_array() {
                    return Ok(Some((
                        "src/peers.c:2501",
                        "ignore table definition message: meta data mismatch type",
                    )));
                }
                return Ok(Some((
                    "src/peers.c:2538",
                    "ignore table definition message: meta data mismatch",
                )));
            }
            if kind.is_array() {
                let Some(elements) = cursor.int() else {
                    return Ok(Some((
                        "src/peers.c:2509",
                        "ignore table definition message: missing array size meta data for array",
                    )));
                };
                peer.tables[at].remote_elements[kind as usize] = elements as u32;
            }
            if rate && cursor.int().is_none() {
                if kind.is_array() {
                    return Ok(Some((
                        "src/peers.c:2518",
                        "ignore table definition message: missing period for frqp",
                    )));
                }
                return Ok(Some((
                    "src/peers.c:2546",
                    "ignore table definition message: mismatch period for frqp",
                )));
            }
        }
    } else if { stored }.any(DataType::is_array) {
        return Ok(Some((
            "src/peers.c:2565",
            "ignore table definition message: missing array size meta data for array",
        )));
    }
    peer.tables[at].remote_data = data;
    peer.tables[at].remote_id = id;
    peer.remote_table = Some(at);
    Ok(None)
}

/// What an update says of its data.
struct Data<'a> {
    /// The bits of the data types sent.
    sent: u64,
    elements: &'a [u32; DATA_TYPES],
}

/// Reads one update from `cursor` and writes it into `entry`. `other` is set
/// for the table which `write-to` names, which only takes what is no count.
fn learn_data(
    peer_dictionary: &mut [Option<Arc<[u8]>>],
    data: &Data<'_>,
    cursor: &mut Cursor<'_>,
    entry: &EntryRef,
    receive_only: bool,
    other: bool,
    now: u32,
) -> Result<(), Malformed> {
    let note = |line, message| (line, message);
    let sint = note(
        "src/peers.c:2037",
        "malformed update message: invalid integer data",
    );
    let uint = note(
        "src/peers.c:2050",
        "malformed update message: invalid unsigned integer data",
    );
    let ull = note(
        "src/peers.c:2063",
        "malformed update message: invalid unsigned long data",
    );
    let rate = |at| (at, "malformed update message: invalid freq_ctr data");
    let data_value = note(
        "src/peers.c:2116",
        "malformed update message: invalid data value",
    );
    let bufsize = entry.table().settings().bufsize as u64;
    let mut values = entry.values_mut();
    // Only those which are there, lowest bit first, which is the order of the
    // types: this is run for every entry of a lesson.
    let mut sent = data.sent;
    while sent != 0 {
        let Some(&kind) = DataType::ALL.get(sent.trailing_zeros() as usize) else {
            break;
        };
        sent &= sent - 1;
        // What only one process can count is taken by a table which only
        // receives. A `write-to` table takes what cannot be added up.
        let as_is = matches!(
            kind,
            DataType::ServerId | DataType::Gpt0 | DataType::ServerKey | DataType::Gpt
        );
        let ignore = (kind == DataType::ConnCur && !receive_only) || (other && !as_is);
        let elements = if kind.is_array() {
            data.elements[kind as usize]
        } else {
            1
        };
        for index in 0..elements {
            let array = kind.is_array();
            let value = int(
                cursor,
                match kind.kind() {
                    _ if array => data_value,
                    Kind::Sint => sint,
                    Kind::Uint => uint,
                    Kind::Ull => ull,
                    Kind::Rate => rate("src/peers.c:2084"),
                    Kind::Dictionary => (DICT.0, DICT.1),
                },
            )?;
            match kind.kind() {
                Kind::Sint => {
                    if !ignore {
                        values.set_sint(kind, index, value as i32);
                    }
                }
                Kind::Uint => {
                    if !ignore {
                        values.set_uint(kind, index, value as u32);
                    }
                }
                Kind::Ull => {
                    if !ignore {
                        values.set_ull(kind, value);
                    }
                }
                Kind::Rate => {
                    // How long ago its period started.
                    let start = tick::add(now, (value as u32).wrapping_neg()) & !1;
                    let current = int(cursor, rate("src/peers.c:2092"))? as u32;
                    let previous = int(cursor, rate("src/peers.c:2098"))? as u32;
                    if !ignore {
                        let counter = FreqCtr {
                            tick: start,
                            curr: current,
                            prev: previous,
                        };
                        values.set_freq(kind, index, counter);
                    }
                }
                Kind::Dictionary => {
                    // 0 says there is no value.
                    if value == 0 {
                        continue;
                    }
                    if value > cursor.left() as u64 {
                        return Err(Malformed(DICT));
                    }
                    let start = cursor.position();
                    let content = cursor.bytes(value as usize).ok_or(Malformed(DICT))?;
                    let mut content = Cursor::new(content);
                    let number = int(&mut content, DICT)?;
                    if number == 0 || number > ENTRIES as u64 {
                        return Err(Malformed(DICT));
                    }
                    let slot = &mut peer_dictionary[number as usize - 1];
                    let mut back = 0;
                    if content.left() != 0 {
                        let length = int(&mut content, DICT)?;
                        // A length of all ones names nothing and steps back
                        // by one byte.
                        let text = if length == u64::MAX {
                            back = 1;
                            &[]
                        } else if length > content.left() as u64 || length + 1 >= bufsize {
                            return Err(Malformed(DICT));
                        } else {
                            content.bytes(length as usize).ok_or(Malformed(DICT))?
                        };
                        // A C string.
                        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
                        *slot = Some(text[..end].into());
                    }
                    // What the value does not use is read as what follows.
                    cursor.seek(start + content.position() - back);
                    if let Some(found) = slot
                        && !ignore
                    {
                        values.set_server_key(Some(found.clone()));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The bytes of the key of an update, as `table` keeps them.
fn key_of<'a>(
    table: &Table,
    cursor: &mut Cursor<'a>,
    number: &'a mut [u8; 4],
) -> Result<&'a [u8], Malformed> {
    let settings = table.settings();
    match settings.key_type {
        KeyType::Str => {
            let note = (
                "src/peers.c:1937",
                "malformed update message: invalid string length",
            );
            let length = int(cursor, note)? as u32;
            let most = u64::from(length).min(settings.key_size.saturating_sub(1)) as usize;
            let room = settings.bufsize.saturating_sub(settings.message_size) as usize;
            let most = most.min(room);
            let start = cursor.position();
            let note = (
                "src/peers.c:1945",
                "malformed update message: invalid string (too big)",
            );
            let text = cursor.bytes(most).ok_or(Malformed(note))?;
            // Past what the message says it is, not only past what is kept.
            cursor.seek(start);
            cursor.skip(length as usize);
            let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
            Ok(&text[..end])
        }
        KeyType::Integer => {
            let note = (
                "src/peers.c:1958",
                "malformed update message: invalid integer (too big)",
            );
            *number = cursor.u32().ok_or(Malformed(note))?.to_ne_bytes();
            Ok(number)
        }
        _ => {
            let note = (
                "src/peers.c:1970",
                "malformed update message: invalid key (too big)",
            );
            cursor
                .bytes(settings.key_size as usize)
                .ok_or(Malformed(note))
        }
    }
}

/// The entry of `key` in the table a `write-to` names.
fn written_to(table: &Arc<Table>, key: &[u8], now: u32) -> Option<EntryRef> {
    if table.settings().key_type == KeyType::Str {
        table.entry(&table.key(KeyValue::Str(key))?, now)
    } else {
        let mut key = key.to_vec();
        key.resize(table.settings().key_size as usize, 0);
        table.entry(&Key::from_bytes(&key), now)
    }
}

/// An update of an entry of the table the peer has switched to. `identified`
/// if it says its number, `timed` if it says how long the entry has left.
pub(super) fn update(
    section: &Section,
    peer: &mut Peer,
    identified: bool,
    timed: bool,
    body: &[u8],
    now: u32,
    later: &mut Vec<Later>,
) -> Result<Option<Note>, Malformed> {
    let Some(at) = peer.remote_table else {
        return Ok(Some((
            "src/peers.c:1882",
            "ignore update message: no remote table",
        )));
    };
    let shared: &SharedTable = &section.tables[peer.tables[at].at];
    let table = &shared.table;
    let mut cursor = Cursor::new(body);
    let number = if identified {
        let note = (
            "src/peers.c:1892",
            "malformed update message: message too small",
        );
        cursor.u32().ok_or(Malformed(note))?
    } else {
        peer.tables[at].last_get.wrapping_add(1)
    };
    if peer.learn_state != LearnState::Processing {
        peer.tables[at].last_get = number;
    }
    let configured = table.settings().expire;
    let expire = if timed {
        let note = (
            "src/peers.c:1910",
            "malformed update message: wrong expiration size",
        );
        cursor.u32().ok_or(Malformed(note))?.min(configured)
    } else {
        configured
    };
    let mut integer = [0; 4];
    let until = tick::add(now, expire);
    let Some(entry) =
        table.entry_from_peer(now, until, || key_of(table, &mut cursor, &mut integer))?
    else {
        return Ok(Some((
            "src/peers.c:1928",
            "ignore update message: failed to get a new sticky session",
        )));
    };
    let start = cursor.position();
    let elements = peer.tables[at].remote_elements;
    let data = Data {
        sent: peer.tables[at].remote_data,
        elements: &elements,
    };
    let dictionary = &mut peer.dictionary.received;
    if let Err(error) = learn_data(
        dictionary,
        &data,
        &mut cursor,
        &entry,
        shared.receive_only,
        false,
        now,
    ) {
        later.extend(entry.touch_remote_later());
        return Err(error);
    }
    let other = shared
        .write_to
        .as_ref()
        .filter(|to| !Arc::ptr_eq(to, table))
        .and_then(|to| written_to(to, entry.key(), now));
    // C orders what it learns in a task of its own, which runs once the
    // session yields.
    let mut learnt = |entry: &EntryRef| {
        entry.expire_at(tick::add(now, expire));
        later.extend(entry.touch_remote_later());
        // At least the peer which sent it has it.
        entry.shown_to_peer();
    };
    learnt(&entry);
    if let Some(other) = other {
        cursor.seek(start);
        let result = learn_data(
            dictionary,
            &data,
            &mut cursor,
            &other,
            shared.receive_only,
            true,
            now,
        );
        if result.is_err() {
            later.extend(other.touch_remote_later());
            return result.map(|()| None);
        }
        learnt(&other);
    }
    Ok(None)
}

/// The messages of the stick tables.
pub(super) fn table_message(
    section: &Section,
    peer: &mut Peer,
    kind: u8,
    body: &[u8],
    now: u32,
    later: &mut Vec<Later>,
) -> Result<Option<Note>, Malformed> {
    match kind {
        wire::UPDATE => update(section, peer, true, false, body, now, later),
        wire::INC_UPDATE => update(section, peer, false, false, body, now, later),
        wire::UPDATE_TIMED => update(section, peer, true, true, body, now, later),
        wire::INC_UPDATE_TIMED => update(section, peer, false, true, body, now, later),
        wire::DEFINE => definition(section, peer, body),
        wire::SWITCH => switch(peer, body).map(|()| None),
        wire::ACK => acknowledgement(peer, body).map(|()| None),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_of_a_data_type_is_its_place() {
        for (at, kind) in DataType::ALL.into_iter().enumerate() {
            assert_eq!(kind as usize, at);
        }
    }

    #[test]
    fn what_a_lesson_taught_and_was_not_acknowledged_before_it_is_sent_again() {
        let mut peer = Peer::new(1);
        peer.tables[0].update = 7;
        peer.tables[0].last_pushed = 1000;
        resync_requested(&mut peer);
        assert_eq!(peer.tables[0].last_pushed, 7);
        // The lesson goes to the end, and the acknowledgements of it which come
        // meanwhile count for nothing.
        peer.tables[0].last_pushed = 1000;
        assert!(acknowledgement(&mut peer, &[1, 0, 0, 3, 232]).is_ok());
        lesson_confirmed(&mut peer);
        // What changed up to 1000 is told once more, without the time it has
        // left, so that it lives its whole `expire` again.
        assert_eq!((peer.tables[0].update, peer.tables[0].last_pushed), (7, 7));
    }
}
