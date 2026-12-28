//! The boundary to the streams (the MUX of C): the connection knows packets,
//! acknowledgements and losses, the implementor knows what stream data is.

use crate::error::ConnectionError;
use crate::frame::Frame;
use crate::transport_params::TransportParameters;

/// Why a frame about streams was not taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    /// The packet is not acknowledged, so the peer sends it again
    /// (`qcc_recv()` failing).
    NotAcknowledged,
    /// Close the connection.
    Close(ConnectionError),
}

/// The streams of one connection.
pub trait Streams {
    /// What a sent packet carried: comes back acknowledged or lost.
    type Record: Clone + std::fmt::Debug + 'static;

    /// The time of what follows, in milliseconds.
    fn set_time(&mut self, _now_ms: u32) {}

    /// The peer's transport parameters are known: the flow control limits.
    fn peer_parameters(&mut self, peer: &TransportParameters);

    /// The congestion window, which bounds what is kept to be sent; told
    /// before anything is sent.
    fn congestion_window(&mut self, _bytes: u64) {}

    /// A STREAM, RESET_STREAM, STOP_SENDING, MAX_DATA, MAX_STREAM_DATA or
    /// MAX_STREAMS frame.
    fn receive(&mut self, frame: &Frame<'_>) -> Result<(), Refused>;

    /// Whether [`fill_lost`](Self::fill_lost) has something to send.
    fn has_lost(&self) -> bool;

    /// Appends what was lost and is queued again, like [`fill`](Self::fill).
    /// Pacing does not hold it back.
    fn fill_lost(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>);

    /// Whether [`fill`](Self::fill) has new data to send now.
    fn wants_to_send(&self) -> bool;

    /// Whether [`fill_ends`](Self::fill_ends) has something to send.
    fn wants_to_send_ends(&self) -> bool;

    /// What [`fill`](Self::fill) puts first and pacing does not hold back:
    /// flow control, RESET_STREAM and STOP_SENDING. `true` if the packet takes
    /// no stream data behind it.
    fn fill_ends(
        &mut self,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Self::Record>,
    ) -> bool;

    /// Appends whole frames of new data, at most `room` bytes, to `out` and a
    /// record for each to `records`.
    fn fill(&mut self, room: usize, out: &mut Vec<u8>, records: &mut Vec<Self::Record>);

    /// The same for a probe: the frames of `record` again, without what has
    /// been acknowledged since (`qc_dup_pkt_frms()`). Their records are lost
    /// silently, only acknowledgements are reported for them.
    fn resend(
        &mut self,
        record: &Self::Record,
        room: usize,
        out: &mut Vec<u8>,
        records: &mut Vec<Self::Record>,
    );

    /// Whether all of `record` is acknowledged.
    fn is_acked(&self, record: &Self::Record) -> bool;

    fn acked(&mut self, record: Self::Record);

    /// Queue `record` to be sent again. `false`: it was lost too often
    /// (`tune.quic.*.cc.max-frame-loss`), which closes the connection.
    fn lost(&mut self, record: Self::Record) -> bool;
}
