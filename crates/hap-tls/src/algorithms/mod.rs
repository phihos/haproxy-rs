//! The algorithm lists of OpenSSL: which a configuration may write, what
//! each selects and in which order, and what of it rustls has.
//!
//! OpenSSL decides what `-c` accepts, so every name of the reference's build
//! is known here, whether rustls can do it or not.

mod ciphers;
mod dh;
mod groups;
mod list;
mod property;
mod sigalgs;
mod suites;
pub mod support;
mod tables;
#[cfg(test)]
mod tests;

pub use ciphers::{Cipher, parse as ciphers};
pub(crate) use dh::decode as dh_decode;
pub use dh::{Parameters as DhParameters, parameters as dh_parameters};
pub use groups::{Groups, parse as groups};
pub use property::parse as property_query;
pub use sigalgs::parse as sigalgs;
pub use suites::parse as ciphersuites;
