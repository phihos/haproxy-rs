//! What a session and a stream track, one slot for each stick counter.
//! C: stream.h: stream_track_stkctr, stream_store_counters; session.h

use std::cell::OnceCell;

use hap_stick::{EntryRef, Event};

use super::now;
use crate::runtime::counters::Clock;

/// One tracked entry, held until the slot is dropped, which counts the end of
/// the connection (`conn_cur`).
struct Tracked {
    /// `None` only while it is being dropped.
    entry: Option<EntryRef>,
    /// Tracked once another backend than the frontend had the stream
    /// (`STKCTR_TRACK_BACKEND`).
    backend: bool,
    clock: Clock,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take() {
            let now = now(self.clock);
            entry.count(Event::ConnectionEnd, now);
            entry.release(now);
        }
    }
}

/// The slots of a session, or those a stream has of its own.
#[derive(Default)]
pub(crate) struct Slots(Box<[OnceCell<Tracked>]>);

impl Slots {
    pub(super) fn new(count: usize) -> Slots {
        Slots((0..count).map(|_| OnceCell::new()).collect())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn get(&self, number: usize) -> Option<&EntryRef> {
        self.0.get(number)?.get()?.entry.as_ref()
    }

    /// Whether the entry of `number` was tracked in the backend.
    fn backend(&self, number: usize) -> bool {
        let slot = self.0.get(number).and_then(OnceCell::get);
        slot.is_some_and(|tracked| tracked.backend)
    }

    /// Takes `entry` into slot `number`, which counts a connection; a slot in
    /// use keeps what it has (`stream_track_stkctr`).
    pub(super) fn track(&self, number: usize, entry: EntryRef, backend: bool, clock: Clock) {
        let Some(slot) = self.0.get(number) else {
            return;
        };
        if slot.get().is_none() {
            entry.count(Event::Connection, now(clock));
            let _ = slot.set(Tracked {
                entry: Some(entry),
                backend,
                clock,
            });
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
}
