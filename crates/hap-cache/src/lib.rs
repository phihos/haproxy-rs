//! The HTTP cache: what may be stored and served, the keys, and the store with
//! its limits and eviction. It does no I/O: the caller gives the messages and
//! the time, in seconds since the epoch.
//! C: cache.c, shctx.c

mod date;
mod hints;
mod policy;
mod store;
#[cfg(test)]
mod tests;
mod vary;

pub use hints::{Hints, link_hints};
pub use policy::{Lifetime, Txn, last_modified, lifetime, not_modified, stored_age};
pub use store::{
    Body, Cache, ENTRY_SIZE, Found, Hit, Meta, Miss, Position, Settings, Shown, Stored, Writer,
};
pub use vary::{SECONDARY_KEY_LEN, SecondaryKey, has_vary, reduce, set_encoding, signature};
