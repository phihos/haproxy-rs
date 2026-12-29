//! What `show sess` says of a QUIC or QMux connection and one of its streams.
//! C: mux_quic.c: qcm_strm_show_sd

use std::cell::RefCell;

use hap_quic::streams::{Mux as Streams, State};

use super::conn::Conn;
use crate::cli::muxes::{Carrier, Shown, Which};
use crate::stream::registry::Mux;

impl Carrier for RefCell<Conn> {
    fn shown(&self, which: Which) -> Option<Shown> {
        let conn = self.try_borrow().ok()?;
        let at = std::ptr::from_ref(self).addr();
        // QC_CF_CONN_SHUT
        let shut = conn
            .app
            .as_ref()
            .is_some_and(|app| app.h3.goaway_received().is_some());
        let attached = conn.app.as_ref().map_or(0, |app| app.attached);
        let flags = if shut { 0x10 } else { 0 };
        let streams = conn.quic.streams_ref();
        Some(shown(which, streams, (flags, attached), at))
    }
}

/// `%#x`
fn hex(value: u32) -> String {
    match value {
        0 => "0".to_owned(),
        value => format!("{value:#x}"),
    }
}

pub(super) fn shown(
    which: Which,
    streams: &Streams,
    (flags, attached): (u32, usize),
    at: usize,
) -> Shown {
    let stream = match which {
        Which::Id(id) => streams.dump_stream(id),
        Which::OfFd => None,
    };
    let stream = stream.map(|stream| {
        let state = match stream.state {
            State::Idle => "IDL",
            State::Open => "OPN",
            State::HalfClosedLocal => "HCL",
            State::HalfClosedRemote => "HCR",
            State::Closed => "CLO",
        };
        // The request it serves is a whole one (QC_SF_HREQ_RECV).
        format!(
            ".flg={} .id={} .st={state} .ctx={:#x}, .err=0/0",
            hex(stream.flags | 0x100),
            stream.id,
            at + 0x40,
        )
    });
    let connection = format!(
        ".flg={} .nbsc={attached} .nbhreq={attached}, .task={at:#x}",
        hex(flags)
    );
    Shown {
        mux: Mux::Quic,
        fd: -1,
        of: (0, 0),
        stream,
        connection: vec![connection],
    }
}
