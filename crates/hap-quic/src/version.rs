//! The versions C speaks (`quic_versions`).

use hap_tls::quic;

/// A version of a long header which C knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Version {
    Draft29,
    V1,
    V2,
}

impl Version {
    /// All of them, in the order in which C lists them on the wire.
    pub const ALL: [Version; 3] = [Version::Draft29, Version::V1, Version::V2];

    pub fn from_wire(wire: u32) -> Option<Self> {
        match quic::version(wire)? {
            quic::Version::V1Draft => Some(Self::Draft29),
            quic::Version::V2 => Some(Self::V2),
            _ => Some(Self::V1),
        }
    }

    /// The version field.
    pub fn wire(self) -> u32 {
        match self {
            Self::Draft29 => 0xff00_001d,
            Self::V1 => 0x0000_0001,
            Self::V2 => 0x6b33_43cf,
        }
    }

    /// What `hap_tls::quic` and `rustls::quic` call it.
    pub fn tls(self) -> quic::Version {
        match self {
            Self::Draft29 => quic::Version::V1Draft,
            Self::V1 => quic::Version::V1,
            Self::V2 => quic::Version::V2,
        }
    }
}
