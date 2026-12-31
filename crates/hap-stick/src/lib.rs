//! Stick tables: keys, the data an entry holds, expiry and eviction, shared by
//! all threads.
//! C: stick_table.c, stick_table-t.h
//!
//! A [`Table`] is made from [`Settings`]. An [`EntryRef`] holds one entry,
//! which nothing evicts or expires while it is held. Time is passed in as a
//! tick (`hap_core::freq::tick`).
//!
//! ```
//! use hap_stick::{DataType, Event, KeyType, KeyValue, Settings, Store, Table};
//!
//! let mut settings = Settings::new(b"web".to_vec(), KeyType::Str, 1000);
//! settings.expire = 60_000;
//! let rate = Store { data: DataType::HttpReqRate, elements: 1, period: 10_000 };
//! settings.stores = vec![Store::one(DataType::HttpReqCnt), rate];
//! let table = Table::new(settings);
//!
//! let now = 1_000;
//! // `track-sc0`: the stream holds the entry for as long as it likes, and
//! // several streams and counters may hold the same one.
//! let key = table.key(KeyValue::Str(b"client")).expect("a string");
//! let tracked = table.entry(&key, now).expect("room in the table");
//! tracked.count(Event::HttpReq, now);
//!
//! // Another thread reads it.
//! let seen = table.lookup(&key).expect("still there");
//! assert_eq!(seen.values().uint(DataType::HttpReqCnt, 0), Some(1));
//! assert_eq!(seen.values().rate(DataType::HttpReqRate, 0, now), Some(1));
//! drop(seen);
//!
//! // `show table` and peers walk the entries while others change the table.
//! let mut at = table.walk(None);
//! while let Some(entry) = at {
//!     assert_eq!(entry.key(), b"client");
//!     at = table.walk(Some(&entry));
//! }
//!
//! // The stream ends.
//! tracked.release(now);
//! // The owner of the table removes what has expired, and is told when to
//! // come again.
//! assert_eq!(table.expire(now + 60_000), Some(now + 120_000));
//! assert_eq!(table.used(), 0);
//! ```

mod entry;
mod key;
mod keys;
mod ops;
mod settings;
mod sorted;
mod sync;
mod table;
mod values;

pub use entry::EntryRef;
pub use key::{Key, KeyValue};
pub use ops::{Counter, Event};
pub use settings::{DataType, KeyType, Kind, ServerKeyType, Settings, Store};
pub use sync::Later;
pub use table::{Cursor, Expiry, NewEntry, Table, Walked};
pub use values::{Data, Values};
