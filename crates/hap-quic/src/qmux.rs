//! QMux (draft-ietf-quic-qmux): the frames of QUIC's streams on a reliable
//! byte stream, as C has it in `xprt_qmux.c` and `qcm_qmux.c`. Without
//! sockets: bytes in, parameters, frames and bytes out.
//!
//! Each direction is a sequence of records, a variable-length integer length
//! and that many bytes of frames. The first record of each side starts with a
//! QX_TRANSPORT_PARAMETERS frame. There are no packets, so no
//! acknowledgements and no retransmissions: what is sent counts as
//! acknowledged, and there is no congestion control. The streams and their
//! flow control are those of QUIC ([`crate::streams`]).

#[cfg(test)]
mod tests;

use crate::frame::{Frame, QX_TRANSPORT_PARAMETERS};
use crate::transport_params::TransportParameters;
use crate::varint;

/// The connection's receive window.
const MAX_DATA: u64 = 1_638_400;

/// The transport parameters HAProxy announces (`xprt_qmux_init()`): `bidi` is
/// the number of streams the peer may open.
pub fn local_parameters(bufsize: u32, bidi: u64) -> TransportParameters {
    let stream = crate::transport_params::stream_rx_bufsize(bufsize);
    TransportParameters {
        max_idle_timeout: 30,
        initial_max_data: MAX_DATA,
        initial_max_stream_data_bidi_local: stream,
        initial_max_stream_data_bidi_remote: stream,
        initial_max_stream_data_uni: stream,
        initial_max_streams_bidi: bidi,
        initial_max_streams_uni: 3,
        ..TransportParameters::default()
    }
}

/// The bytes a record's length takes: always as many as the longest record of
/// a buffer of `bufsize` bytes needs (`quic_int_cap_length()`).
pub fn length_size(bufsize: usize) -> usize {
    varint::size(varint::cap_length(bufsize) as u64)
}

/// The longest frame which [`put_record`] may be given.
pub fn frame_room(bufsize: usize) -> usize {
    bufsize.saturating_sub(length_size(bufsize))
}

/// Appends a record which holds `frames`.
pub fn put_record(out: &mut Vec<u8>, bufsize: usize, frames: &[u8]) {
    let size = length_size(bufsize);
    let prefix = (size.trailing_zeros() as u64) << (size * 8 - 2);
    let length = (prefix | frames.len() as u64).to_be_bytes();
    out.extend_from_slice(&length[length.len() - size..]);
    out.extend_from_slice(frames);
}

/// Appends the record a connection starts with. C sends all seven parameters,
/// whatever their values, and writes the length of the list in eight bytes.
pub fn put_parameters(out: &mut Vec<u8>, bufsize: u32, params: &TransportParameters) {
    let mut list = Vec::new();
    for (id, value) in [
        (0x01, params.max_idle_timeout),
        (0x04, params.initial_max_data),
        (0x05, params.initial_max_stream_data_bidi_local),
        (0x06, params.initial_max_stream_data_bidi_remote),
        (0x07, params.initial_max_stream_data_uni),
        (0x08, params.initial_max_streams_bidi),
        (0x09, params.initial_max_streams_uni),
    ] {
        varint::put(&mut list, id);
        varint::put(&mut list, varint::size(value) as u64);
        varint::put(&mut list, value);
    }
    let mut frame = Vec::new();
    varint::put(&mut frame, QX_TRANSPORT_PARAMETERS);
    frame.extend_from_slice(&(0xc000_0000_0000_0000 | list.len() as u64).to_be_bytes());
    frame.append(&mut list);
    // C builds it in a small buffer, of any size a two byte length.
    put_record(out, bufsize as usize, &frame);
}

/// A record which may not be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invalid;

/// Where the frames of the record at the start of `data` are, `None` if its
/// length has not all arrived. The record itself need not have.
///
/// The `first` record holds the transport parameters and may not be empty nor
/// longer than the buffer with its length (`conn_recv_qmux()`); later ones
/// may be empty and are held to the buffer alone (`qcc_qmux_recv()`).
pub fn record(data: &[u8], bufsize: usize, first: bool) -> Result<Option<(usize, usize)>, Invalid> {
    let mut rest = data;
    let Some(length) = varint::get(&mut rest) else {
        return Ok(None);
    };
    let prefix = data.len() - rest.len();
    let limit = if first {
        bufsize.saturating_sub(prefix)
    } else {
        bufsize
    };
    let length = usize::try_from(length).map_err(|_| Invalid)?;
    if length > limit || first && length == 0 {
        return Err(Invalid);
    }
    Ok(Some((prefix, length)))
}

/// The transport parameters at the start of the first record, which is left
/// with the frames behind them.
pub fn parameters(record: &mut &[u8]) -> Result<TransportParameters, Invalid> {
    if varint::get(record) != Some(QX_TRANSPORT_PARAMETERS) {
        return Err(Invalid);
    }
    crate::frame::qx_transport_parameters(record).ok_or(Invalid)
}

/// The next frame of a record, which is left with what follows. A frame which
/// QMux does not have is as bad as a broken one (`qmux_is_frm_valid()`,
/// `qmux_parse_frm()`).
pub fn frame<'a>(record: &mut &'a [u8]) -> Result<Frame<'a>, Invalid> {
    crate::frame::qmux_frame(record).ok_or(Invalid)
}
