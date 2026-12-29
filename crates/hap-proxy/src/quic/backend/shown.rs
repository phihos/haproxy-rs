//! What `show sess` says of a connection to a QUIC or QMux server.

use std::cell::RefCell;

use super::Conn;
use crate::cli::muxes::{Carrier, Shown, Which};

impl Carrier for RefCell<Conn> {
    fn shown(&self, which: Which) -> Option<Shown> {
        let conn = self.try_borrow().ok()?;
        let at = std::ptr::from_ref(self).addr();
        // QC_CF_IS_BACK and QC_CF_CONN_SHUT
        let shut = conn.h3.goaway_received().is_some();
        let flags = 0x4 | if shut { 0x10 } else { 0 };
        let streams = conn.quic.streams_ref();
        Some(crate::quic::shown::shown(
            which,
            streams,
            (flags, conn.attached),
            at,
        ))
    }
}
