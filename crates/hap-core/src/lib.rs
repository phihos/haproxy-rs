//! Foundations shared by every crate: versions, the feature table, parsing of
//! addresses, numbers, times and sizes, hashes, encodings, dates, "did you
//! mean" fingerprints and keyword argument lists. Nothing here does I/O.

pub mod addr;
pub mod anon;
pub mod args;
pub mod base64;
pub mod cbor;
pub mod crypt;
pub mod dump;
pub mod encode;
pub mod env;
pub mod features;
pub mod fingerprint;
pub mod freq;
pub mod hash;
pub mod inflate;
pub mod ip;
pub mod netns;
pub mod number;
pub mod slots;
pub mod slz;
pub mod term_events;
pub mod text;
pub mod time;
pub mod units;
pub mod varint;
pub mod version;
