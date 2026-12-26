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
pub struct Malformed;

const DATA_TYPES: usize = DataType::ALL.len();

fn int(cursor: &mut Cursor<'_>) -> Result<u64, Malformed> {
    cursor.int().ok_or(Malformed)
}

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
    let mut cursor = Cursor::new(body);
    let id = int(&mut cursor)? as u32;
    let update = cursor.u32().ok_or(Malformed)?;
    if let Some(table) = peer.tables.iter_mut().find(|t| t.local_id as u32 == id) {
        table.update = update;
    }
    Ok(())
}

/// Which table the updates that follow are of.
pub(super) fn switch(peer: &mut Peer, body: &[u8]) -> Result<(), Malformed> {
    let id = int(&mut Cursor::new(body))? as i32;
    // 0 is the number of the tables the peer has not defined.
    peer.remote_table = peer
        .tables
        .iter()
        .position(|t| id != 0 && t.remote_id == id);
    Ok(())
}

/// The peer says what it calls one of our tables and what it sends of it.
pub(super) fn definition(section: &Section, peer: &mut Peer, body: &[u8]) -> Result<(), Malformed> {
    let mut cursor = Cursor::new(body);
    let id = int(&mut cursor)? as i32;
    let name_length = int(&mut cursor)? as i32;
    peer.remote_table = None;
    if name_length == 0 || (name_length > 0 && name_length as usize >= cursor.left()) {
        return Err(Malformed);
    }
    // One below zero, as `int` takes a huge number, names no table.
    let name = match usize::try_from(name_length) {
        Ok(length) => Some(cursor.bytes(length).ok_or(Malformed)?),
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
        return Ok(());
    };
    let table = &section.tables[peer.tables[at].at].table;
    let key_type = int(&mut cursor)? as i32;
    // `PEER_KT_TYPES`
    if !(0..8).contains(&key_type) {
        return Ok(());
    }
    let key_size = int(&mut cursor)? as i32;
    let data = int(&mut cursor)?;
    let settings = table.settings();
    if net_key_type(settings.key_type) != key_type as u64
        || settings.key_size != i64::from(key_size) as u64
    {
        return Ok(());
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
            if cursor.int() != Some(kind as u64) {
                return Ok(());
            }
            if kind.is_array() {
                let Some(elements) = cursor.int() else {
                    return Ok(());
                };
                peer.tables[at].remote_elements[kind as usize] = elements as u32;
            }
            if rate && cursor.int().is_none() {
                return Ok(());
            }
        }
    } else if { stored }.any(DataType::is_array) {
        return Ok(());
    }
    peer.tables[at].remote_data = data;
    peer.tables[at].remote_id = id;
    peer.remote_table = Some(at);
    Ok(())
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
    let bufsize = entry.table().settings().bufsize as u64;
    let mut values = entry.values_mut();
    for kind in DataType::ALL {
        if data.sent & (1 << kind as u32) == 0 {
            continue;
        }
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
            let value = int(cursor)?;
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
                    let current = int(cursor)? as u32;
                    let previous = int(cursor)? as u32;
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
                        return Err(Malformed);
                    }
                    let start = cursor.position();
                    let content = cursor.bytes(value as usize).ok_or(Malformed)?;
                    let mut content = Cursor::new(content);
                    let number = int(&mut content)?;
                    if number == 0 || number > ENTRIES as u64 {
                        return Err(Malformed);
                    }
                    let slot = &mut peer_dictionary[number as usize - 1];
                    let mut back = 0;
                    if content.left() != 0 {
                        let length = int(&mut content)?;
                        // A length of all ones names nothing and steps back
                        // by one byte.
                        let text = if length == u64::MAX {
                            back = 1;
                            &[]
                        } else if length > content.left() as u64 || length + 1 >= bufsize {
                            return Err(Malformed);
                        } else {
                            content.bytes(length as usize).ok_or(Malformed)?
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
            let length = int(cursor)? as u32;
            let most = u64::from(length).min(settings.key_size.saturating_sub(1)) as usize;
            let room = settings.bufsize.saturating_sub(settings.message_size) as usize;
            let most = most.min(room);
            let start = cursor.position();
            let text = cursor.bytes(most).ok_or(Malformed)?;
            // Past what the message says it is, not only past what is kept.
            cursor.seek(start);
            cursor.skip(length as usize);
            let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
            Ok(&text[..end])
        }
        KeyType::Integer => {
            *number = cursor.u32().ok_or(Malformed)?.to_ne_bytes();
            Ok(number)
        }
        _ => cursor.bytes(settings.key_size as usize).ok_or(Malformed),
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
) -> Result<(), Malformed> {
    let Some(at) = peer.remote_table else {
        return Ok(());
    };
    let shared: &SharedTable = &section.tables[peer.tables[at].at];
    let table = &shared.table;
    let mut cursor = Cursor::new(body);
    let number = if identified {
        cursor.u32().ok_or(Malformed)?
    } else {
        peer.tables[at].last_get.wrapping_add(1)
    };
    if peer.learn_state != LearnState::Processing {
        peer.tables[at].last_get = number;
    }
    let configured = table.settings().expire;
    let expire = if timed {
        cursor.u32().ok_or(Malformed)?.min(configured)
    } else {
        configured
    };
    let mut integer = [0; 4];
    let until = tick::add(now, expire);
    let Some(entry) =
        table.entry_from_peer(now, until, || key_of(table, &mut cursor, &mut integer))?
    else {
        return Ok(());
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
            return result;
        }
        learnt(&other);
    }
    Ok(())
}

/// The messages of the stick tables.
pub(super) fn table_message(
    section: &Section,
    peer: &mut Peer,
    kind: u8,
    body: &[u8],
    now: u32,
    later: &mut Vec<Later>,
) -> Result<(), Malformed> {
    match kind {
        wire::UPDATE => update(section, peer, true, false, body, now, later),
        wire::INC_UPDATE => update(section, peer, false, false, body, now, later),
        wire::UPDATE_TIMED => update(section, peer, true, true, body, now, later),
        wire::INC_UPDATE_TIMED => update(section, peer, false, true, body, now, later),
        wire::DEFINE => definition(section, peer, body),
        wire::SWITCH => switch(peer, body),
        wire::ACK => acknowledgement(peer, body),
        _ => Ok(()),
    }
}
