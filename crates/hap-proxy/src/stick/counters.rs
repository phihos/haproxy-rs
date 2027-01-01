//! What a session and a stream track, one slot for each stick counter.
//! C: stream.h: stream_track_stkctr, stream_store_counters; session.h

use std::cell::OnceCell;

use hap_stick::{EntryRef, Event};

use super::now;
use crate::runtime::counters::Clock;

/// One tracked entry.
struct Tracked {
    entry: EntryRef,
    /// Tracked once another backend than the frontend had the stream
    /// (`STKCTR_TRACK_BACKEND`).
    backend: bool,
}

/// The slots which need no allocation of their own: the default of
/// `tune.stick-counters`.
const IN_PLACE: usize = 3;

/// The slots of a session, or those a stream has of its own. Every stream of a
/// process with a table has them, so as many as there usually are lie in place
/// (C takes them from a pool). An entry is held until they are dropped, which
/// counts the end of the connection (`conn_cur`).
#[derive(Default)]
pub(crate) struct Slots {
    count: usize,
    first: [OnceCell<Tracked>; IN_PLACE],
    more: Box<[OnceCell<Tracked>]>,
    /// That of whoever has tracked first; there is one for the process.
    clock: OnceCell<Clock>,
}

impl Drop for Slots {
    fn drop(&mut self) {
        let Some(&clock) = self.clock.get() else {
            return;
        };
        for slot in self.first.iter_mut().chain(&mut self.more) {
            if let Some(Tracked { entry, .. }) = slot.take() {
                let now = now(clock);
                entry.count(Event::ConnectionEnd, now);
                entry.release(now);
            }
        }
    }
}

impl Slots {
    pub(super) fn new(count: usize) -> Slots {
        Slots {
            count,
            more: (IN_PLACE..count).map(|_| OnceCell::new()).collect(),
            first: Default::default(),
            clock: OnceCell::new(),
        }
    }

    fn slot(&self, number: usize) -> Option<&OnceCell<Tracked>> {
        match number.checked_sub(IN_PLACE) {
            _ if number >= self.count => None,
            None => self.first.get(number),
            Some(at) => self.more.get(at),
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn get(&self, number: usize) -> Option<&EntryRef> {
        Some(&self.slot(number)?.get()?.entry)
    }

    /// Whether the entry of `number` was tracked in the backend.
    fn backend(&self, number: usize) -> bool {
        let slot = self.slot(number).and_then(OnceCell::get);
        slot.is_some_and(|tracked| tracked.backend)
    }

    /// Takes `entry` into slot `number`, which counts a connection; a slot in
    /// use keeps what it has (`stream_track_stkctr`).
    pub(super) fn track(&self, number: usize, entry: EntryRef, backend: bool, clock: Clock) {
        let Some(slot) = self.slot(number) else {
            return;
        };
        if slot.get().is_none() {
            entry.count(Event::Connection, now(clock));
            let _ = self.clock.set(clock);
            let _ = slot.set(Tracked { entry, backend });
        }
    }

    /// Counts `event` on every entry, as what happens to the session outside a
    /// stream does (`session_inc_*`, `session_add_glitch_ctr`).
    pub fn count(&self, event: Event, clock: Clock) {
        let entries = (0..self.len()).filter_map(|number| self.get(number));
        entries.for_each(|entry| entry.count(event, now(clock)));
    }

    /// Counts `event` for a stream of the session with the slots `session`:
    /// on its own entry of a number, or else on the session's (`stream_inc_*`).
    pub fn count_with(&self, session: &Slots, event: Event, clock: Clock) {
        for number in 0..self.len().max(session.len()) {
            if let Some(entry) = self.get(number).or_else(|| session.get(number)) {
                entry.count(event, now(clock));
            }
        }
    }

    /// The request a backend's rules start to look at
    /// (`stream_inc_be_http_req_ctr`).
    pub fn count_backend_request(&self, clock: Clock) {
        for number in 0..self.len() {
            if self.backend(number)
                && let Some(entry) = self.get(number)
            {
                entry.count(Event::HttpReq, now(clock));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hap_stick::{DataType, KeyType, KeyValue, Settings, Store, Table};

    #[test]
    fn the_streams_own_entry_hides_the_sessions_and_all_are_let_go() {
        let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 10);
        settings.stores = [DataType::ConnCur, DataType::ConnCnt, DataType::HttpReqCnt]
            .map(Store::one)
            .to_vec();
        let table = Table::new(settings);
        let clock = Clock::new();
        let entry = |key: &[u8]| {
            let key = table.key(KeyValue::Str(key)).expect("a key");
            table.entry(&key, 1).expect("room")
        };
        let (session, stream) = (Slots::new(3), Slots::new(3));
        session.track(0, entry(b"a"), false, clock);
        stream.track(1, entry(b"a"), true, clock);
        // In use, out of range.
        stream.track(1, entry(b"b"), false, clock);
        stream.track(3, entry(b"b"), false, clock);
        stream.count_with(&session, Event::HttpReq, clock);
        stream.count_backend_request(clock);
        let a = entry(b"a");
        let read = |data| a.values().uint(data, 0);
        assert_eq!(read(DataType::HttpReqCnt), Some(3));
        assert_eq!(read(DataType::ConnCnt), Some(2));
        assert_eq!(read(DataType::ConnCur), Some(2));
        assert_eq!(a.holders(), 3);
        drop((session, stream));
        assert_eq!(read(DataType::ConnCur), Some(0));
        assert_eq!(a.holders(), 1);
    }

    #[test]
    fn a_slot_past_those_in_place_is_tracked_and_let_go() {
        let mut settings = Settings::new(b"t".to_vec(), KeyType::Str, 10);
        settings.stores = vec![Store::one(DataType::ConnCur)];
        let table = Table::new(settings);
        let key = table.key(KeyValue::Str(b"a")).expect("a key");
        let entry = || table.entry(&key, 1).expect("room");
        let slots = Slots::new(5);
        slots.track(4, entry(), false, Clock::new());
        slots.track(5, entry(), false, Clock::new());
        assert!(slots.get(4).is_some() && slots.get(5).is_none());
        assert!(Slots::new(2).get(2).is_none());
        let a = entry();
        assert_eq!(a.values().uint(DataType::ConnCur, 0), Some(1));
        drop(slots);
        assert_eq!(a.values().uint(DataType::ConnCur, 0), Some(0));
        assert_eq!(a.holders(), 1);
    }
}
