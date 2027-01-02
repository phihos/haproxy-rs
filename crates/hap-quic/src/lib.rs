//! QUIC (RFC 9000, 9001, 9369) as C has it in `quic_*.c`, without sockets and
//! clocks: bytes and times in, packets and values out. Everything that is read
//! here comes unauthenticated from the network.
//!
//! - [`packet`]: the headers of all packets, coalesced datagrams, packet
//!   numbers, header protection, and the assembly of packets to send.
//! - [`frame`]: every frame, parsed and built.
//! - [`transport_params`]: the transport parameters and their checks.
//! - [`cid`]: connection IDs, their sequence numbers and reset tokens.
//! - [`token`]: the tokens of Retry packets and of NEW_TOKEN frames.
//! - [`stateless`]: the packets a server sends without a connection.
//! - [`ack`]: the ranges of packet numbers to acknowledge.
//! - [`amplification`]: what may be sent to an address not yet validated.
//! - [`qmux`]: the records and frames of QMux, QUIC's streams over TCP.
//!
//! What must be the same in every process of a cluster (tokens, reset tokens)
//! comes from [`ClusterSecret`]; random bytes and the time are the caller's.

pub mod ack;
pub mod amplification;
#[cfg(test)]
mod c_compare;
pub mod cid;
pub mod connection;
pub mod error;
pub mod frame;
pub mod id_map;
pub mod packet;
pub mod qmux;
#[cfg(test)]
mod recorded;
pub mod recovery;
mod secret;
pub mod stateless;
pub mod streams;
pub mod token;
pub mod transport_params;
pub use hap_core::varint;
mod version;

pub use cid::Cid;
pub use error::ConnectionError;
pub use hap_tls::quic::Side;
pub use secret::ClusterSecret;
pub use version::Version;

/// The smallest datagram a server takes an Initial packet from, and the size
/// which datagrams with Initial packets are padded to.
pub const INITIAL_DATAGRAM_MIN: usize = 1200;
