//! What is counted on an entry, shared by the fetches, the converters and the
//! rules.
//! C: stick_table.h: stkctr_inc_*(), stream.h: stream_start_counters(),
//! stick_table.c: smp_fetch_inc_gpc*() and the sc-* actions

use crate::entry::EntryRef;
use crate::settings::DataType as D;

/// Something that happens to the client of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A connection starts to be tracked (`stream_start_counters`).
    Connection,
    /// It stops being tracked.
    ConnectionEnd,
    Session,
    HttpReq,
    HttpErr,
    HttpFail,
    Glitches(u32),
    BytesIn(u64),
    BytesOut(u64),
}

/// A general purpose counter or tag by name or by element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    /// `gpc0` or `gpt0`, else element 0 of the array.
    Zero,
    /// `gpc1`, else element 1 of the array.
    One,
    /// An element of `gpc` or `gpt` only.
    Element(u32),
}

impl Counter {
    /// The data type and element of the counter itself or of its array.
    fn place(self, table: &crate::Table, named: [D; 2], array: D) -> Option<(D, u32)> {
        let (name, index) = match self {
            Counter::Zero => (Some(named[0]), 0),
            Counter::One => (Some(named[1]), 1),
            Counter::Element(index) => (None, index),
        };
        match name {
            Some(name) if table.stores(name) => Some((name, 0)),
            _ => (index < table.elements(array)).then_some((array, index)),
        }
    }
}

impl EntryRef {
    /// Counts `event`. The entry is kept alive if the table stores anything
    /// which it changes, and in any case for a new connection; a new session
    /// does not do that.
    pub fn count(&self, event: Event, now: u32) {
        // Each request counts events of which the table may store nothing,
        // and those take no lock.
        if !self.is_counted(event) {
            return;
        }
        let mut values = self.values_mut();
        let changed = match event {
            Event::Connection => {
                values.add_uint(D::ConnCur, 0, 1);
                values.add_uint(D::ConnCnt, 0, 1);
                values.add_rate(D::ConnRate, 0, now, 1);
                true
            }
            Event::ConnectionEnd => values.uint(D::ConnCur, 0).is_some_and(|current| {
                values.set_uint(D::ConnCur, 0, current.saturating_sub(1));
                true
            }),
            // C: session_count_new() does not touch the entry.
            Event::Session => {
                values.add_uint(D::SessCnt, 0, 1);
                values.add_rate(D::SessRate, 0, now, 1);
                false
            }
            Event::HttpReq | Event::HttpErr | Event::HttpFail | Event::Glitches(_) => {
                let (count, rate, n) = match event {
                    Event::HttpReq => (D::HttpReqCnt, D::HttpReqRate, 1),
                    Event::HttpErr => (D::HttpErrCnt, D::HttpErrRate, 1),
                    Event::HttpFail => (D::HttpFailCnt, D::HttpFailRate, 1),
                    Event::Glitches(n) => (D::GlitchCnt, D::GlitchRate, n),
                    _ => return,
                };
                let counted = values.add_uint(count, 0, n).is_some();
                values.add_rate(rate, 0, now, n).is_some() || counted
            }
            Event::BytesIn(bytes) | Event::BytesOut(bytes) => {
                let (count, rate) = match event {
                    Event::BytesIn(_) => (D::BytesInCnt, D::BytesInRate),
                    _ => (D::BytesOutCnt, D::BytesOutRate),
                };
                let total = values.ull(count);
                if let Some(total) = total {
                    values.set_ull(count, total.wrapping_add(bytes));
                }
                // The rate counts in units of `brates-factor` bytes.
                let factor = u64::from(self.table().settings().bytes_rate_factor.max(1));
                let units = (bytes.wrapping_add(factor - 1) / factor) as u32;
                values.add_rate(rate, 0, now, units).is_some() || total.is_some()
            }
        };
        drop(values);
        if changed {
            self.touch(now);
        }
    }

    /// Whether [`EntryRef::count`] changes a value or keeps the entry alive.
    fn is_counted(&self, event: Event) -> bool {
        let stores = |a, b| self.table().stores(a) || self.table().stores(b);
        match event {
            Event::Connection => true,
            Event::ConnectionEnd => self.table().stores(D::ConnCur),
            Event::Session => stores(D::SessCnt, D::SessRate),
            Event::HttpReq => stores(D::HttpReqCnt, D::HttpReqRate),
            Event::HttpErr => stores(D::HttpErrCnt, D::HttpErrRate),
            Event::HttpFail => stores(D::HttpFailCnt, D::HttpFailRate),
            Event::Glitches(_) => stores(D::GlitchCnt, D::GlitchRate),
            Event::BytesIn(_) => stores(D::BytesInCnt, D::BytesInRate),
            Event::BytesOut(_) => stores(D::BytesOutCnt, D::BytesOutRate),
        }
    }

    /// `inc_gpc*`: one more event for the counter and its rate. Returns what
    /// the fetches give: the counter, else the events of the rate's current
    /// period, `None` if the table stores neither.
    pub fn increment(&self, counter: Counter, now: u32) -> Option<u32> {
        let [rate, count] = self.gpc_places(counter);
        if rate.is_none() && count.is_none() {
            return None;
        }
        let mut values = self.values_mut();
        let current = rate.and_then(|(data, index)| values.add_rate(data, index, now, 1));
        let total = count.and_then(|(data, index)| values.add_uint(data, index, 1));
        drop(values);
        self.touch(now);
        total.or(current)
    }

    /// `sc-add-gpc`. The entry is kept alive even when `n` is 0.
    pub fn add(&self, index: u32, n: u32, now: u32) {
        let [rate, count] = self.gpc_places(Counter::Element(index));
        if rate.is_none() && count.is_none() {
            return;
        }
        if n != 0 {
            let mut values = self.values_mut();
            if let Some((data, index)) = rate {
                values.add_rate(data, index, now, n);
            }
            if let Some((data, index)) = count {
                values.add_uint(data, index, n);
            }
        }
        self.touch(now);
    }

    /// Where the rate and the count of `counter` are.
    fn gpc_places(&self, counter: Counter) -> [Option<(D, u32)>; 2] {
        let table = self.table();
        [
            counter.place(table, [D::Gpc0Rate, D::Gpc1Rate], D::GpcRate),
            counter.place(table, [D::Gpc0, D::Gpc1], D::Gpc),
        ]
    }

    /// The counter `gpc0`, `gpc1` or an element of `gpc`, `None` if it is not
    /// stored.
    pub fn gpc(&self, counter: Counter) -> Option<u32> {
        let (data, index) = counter.place(self.table(), [D::Gpc0, D::Gpc1], D::Gpc)?;
        self.values().uint(data, index)
    }

    /// Its rate.
    pub fn gpc_rate(&self, counter: Counter, now: u32) -> Option<u32> {
        let rates = [D::Gpc0Rate, D::Gpc1Rate];
        let (data, index) = counter.place(self.table(), rates, D::GpcRate)?;
        self.values().rate(data, index, now)
    }

    /// Sets the counter to 0 and returns what it was, `None` if it is not
    /// stored. The rate is left as it is.
    pub fn clear(&self, counter: Counter, now: u32) -> Option<u32> {
        let (data, index) = counter.place(self.table(), [D::Gpc0, D::Gpc1], D::Gpc)?;
        let mut values = self.values_mut();
        let was = values.uint(data, index)?;
        values.set_uint(data, index, 0);
        drop(values);
        self.touch(now);
        Some(was)
    }

    /// The tag `gpt0` or an element of `gpt`; there is no `gpt1`.
    pub fn gpt(&self, counter: Counter) -> Option<u32> {
        let (data, index) = self.gpt_place(counter)?;
        self.values().uint(data, index)
    }

    /// `sc-set-gpt`
    pub fn set_gpt(&self, counter: Counter, value: u32, now: u32) {
        if let Some((data, index)) = self.gpt_place(counter) {
            self.values_mut().set_uint(data, index, value);
            self.touch(now);
        }
    }

    fn gpt_place(&self, counter: Counter) -> Option<(D, u32)> {
        match counter {
            Counter::One => None,
            _ => counter.place(self.table(), [D::Gpt0, D::Gpt0], D::Gpt),
        }
    }

    /// `src_updt_conn_cnt`: one more connection counted, `None` if the table
    /// does not count them.
    pub fn increment_connections(&self, now: u32) -> Option<u32> {
        let count = self.values_mut().add_uint(D::ConnCnt, 0, 1)?;
        self.touch(now);
        Some(count)
    }
}
