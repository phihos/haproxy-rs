//! The HTTP/3 counters of a proxy. C: h3_stats.c

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use super::frame_type;

/// Names and descriptions of the columns of the `h3` module, in order.
pub const COLUMNS: [(&str, &str); 27] = [
    ("h3_data", "Total number of DATA frames received"),
    ("h3_headers", "Total number of HEADERS frames received"),
    (
        "h3_cancel_push",
        "Total number of CANCEL_PUSH frames received",
    ),
    (
        "h3_push_promise",
        "Total number of PUSH_PROMISE frames received",
    ),
    (
        "h3_max_push_id",
        "Total number of MAX_PUSH_ID frames received",
    ),
    ("h3_goaway", "Total number of GOAWAY frames received"),
    ("h3_settings", "Total number of SETTINGS frames received"),
    ("h3_no_error", "Total number of H3_NO_ERROR errors received"),
    (
        "h3_general_protocol_error",
        "Total number of H3_GENERAL_PROTOCOL_ERROR errors received",
    ),
    (
        "h3_internal_error",
        "Total number of H3_INTERNAL_ERROR errors received",
    ),
    (
        "h3_stream_creation_error",
        "Total number of H3_STREAM_CREATION_ERROR errors received",
    ),
    (
        "h3_closed_critical_stream",
        "Total number of H3_CLOSED_CRITICAL_STREAM errors received",
    ),
    (
        "h3_frame_unexpected",
        "Total number of H3_FRAME_UNEXPECTED errors received",
    ),
    (
        "h3_frame_error",
        "Total number of H3_FRAME_ERROR errors received",
    ),
    (
        "h3_excessive_load",
        "Total number of H3_EXCESSIVE_LOAD errors received",
    ),
    ("h3_id_error", "Total number of H3_ID_ERROR errors received"),
    (
        "h3_settings_error",
        "Total number of H3_SETTINGS_ERROR errors received",
    ),
    (
        "h3_missing_settings",
        "Total number of H3_MISSING_SETTINGS errors received",
    ),
    (
        "h3_request_rejected",
        "Total number of H3_REQUEST_REJECTED errors received",
    ),
    (
        "h3_request_cancelled",
        "Total number of H3_REQUEST_CANCELLED errors received",
    ),
    (
        "h3_request_incomplete",
        "Total number of H3_REQUEST_INCOMPLETE errors received",
    ),
    (
        "h3_message_error",
        "Total number of H3_MESSAGE_ERROR errors received",
    ),
    (
        "h3_connect_error",
        "Total number of H3_CONNECT_ERROR errors received",
    ),
    (
        "h3_version_fallback",
        "Total number of H3_VERSION_FALLBACK errors received",
    ),
    // sic
    (
        "pack_decompression_failed",
        "Total number of QPACK_DECOMPRESSION_FAILED errors received",
    ),
    (
        "qpack_encoder_stream_error",
        "Total number of QPACK_ENCODER_STREAM_ERROR errors received",
    ),
    (
        "qpack_decoder_stream_error",
        "Total number of QPACK_DECODER_STREAM_ERROR errors received",
    ),
];

/// The counters, in the order of [`COLUMNS`].
#[derive(Debug, Default)]
pub struct Counters([AtomicU64; 27]);

impl Counters {
    pub fn values(&self) -> [u64; 27] {
        std::array::from_fn(|i| self.0[i].load(Relaxed))
    }

    pub fn clear(&self) {
        for counter in &self.0 {
            counter.store(0, Relaxed);
        }
    }

    fn add(&self, at: usize) {
        if let Some(counter) = self.0.get(at) {
            counter.fetch_add(1, Relaxed);
        }
    }

    /// C: h3_inc_frame_type_cnt, which takes the type as an `int`
    pub(super) fn frame(&self, kind: u64) {
        let at = match u64::from(kind as u32) {
            frame_type::DATA => 0,
            frame_type::HEADERS => 1,
            frame_type::CANCEL_PUSH => 2,
            frame_type::PUSH_PROMISE => 3,
            frame_type::MAX_PUSH_ID => 4,
            frame_type::GOAWAY => 5,
            frame_type::SETTINGS => 6,
            _ => return,
        };
        self.add(at);
    }

    /// The code of a CONNECTION_CLOSE of the application which the peer sent.
    /// C: h3_inc_err_cnt, which takes it as an `int`
    pub fn peer_error(&self, code: u64) {
        let at = match code as u32 {
            code @ 0x100..=0x110 => 7 + (code - 0x100),
            code @ 0x200..=0x202 => 24 + (code - 0x200),
            _ => return,
        };
        self.add(at as usize);
    }
}
