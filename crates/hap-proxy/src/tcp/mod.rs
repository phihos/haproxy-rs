//! `mode tcp` and the `tcp-request` and `tcp-response` rules.
//!
//! - [`handshake`]: a new connection, before it is a session: connection
//!   rules, PROXY protocol, session rules.
//! - [`rules`]: running a list of rules.
//! - [`content`]: content rules of HTTP streams.
//! - [`stream`]: the stream of a `mode tcp` frontend.
//! - [`prefetch`]: the request the HTTP fetches see in such a stream.
//! - [`pipe`]: the two connections of such a stream.
//! - [`header`]: the PROXY protocol header sent to a server.

pub mod content;
mod filtering;
pub mod handshake;
pub mod header;
pub mod pipe;
pub mod prefetch;
pub mod rules;
mod service;
pub mod stream;
#[cfg(test)]
mod tests;
