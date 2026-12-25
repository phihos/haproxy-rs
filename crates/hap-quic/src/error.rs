//! The errors a connection is closed with (`quic_frame-t.h`).

pub const NO_ERROR: u64 = 0x00;
pub const INTERNAL_ERROR: u64 = 0x01;
pub const CONNECTION_REFUSED: u64 = 0x02;
pub const FLOW_CONTROL_ERROR: u64 = 0x03;
pub const STREAM_LIMIT_ERROR: u64 = 0x04;
pub const STREAM_STATE_ERROR: u64 = 0x05;
pub const FINAL_SIZE_ERROR: u64 = 0x06;
pub const FRAME_ENCODING_ERROR: u64 = 0x07;
pub const TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
pub const CONNECTION_ID_LIMIT_ERROR: u64 = 0x09;
pub const PROTOCOL_VIOLATION: u64 = 0x0a;
pub const INVALID_TOKEN: u64 = 0x0b;
pub const APPLICATION_ERROR: u64 = 0x0c;
pub const CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;
pub const KEY_UPDATE_ERROR: u64 = 0x0e;
pub const AEAD_LIMIT_REACHED: u64 = 0x0f;
pub const NO_VIABLE_PATH: u64 = 0x10;
/// Plus the TLS alert.
pub const CRYPTO_ERROR: u64 = 0x100;

/// What a CONNECTION_CLOSE frame says (`struct quic_err`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionError {
    pub code: u64,
    /// The code is one of the application protocol.
    pub application: bool,
}

impl ConnectionError {
    pub fn transport(code: u64) -> Self {
        Self {
            code,
            application: false,
        }
    }

    pub fn tls(alert: u8) -> Self {
        Self::transport(CRYPTO_ERROR | u64::from(alert))
    }

    pub fn application(code: u64) -> Self {
        Self {
            code,
            application: true,
        }
    }
}
