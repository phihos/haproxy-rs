//! The frames of the peer (`qcc_recv()` and its siblings).

use super::buffer::{self, AddError, RxBuf};
use super::send::Control;
use super::watch::tell_holding;
use super::{Mux, Step, Stream};
use crate::connection::Refused;
use crate::error::{
    ConnectionError, FINAL_SIZE_ERROR, FLOW_CONTROL_ERROR, FRAME_ENCODING_ERROR,
    PROTOCOL_VIOLATION, STREAM_LIMIT_ERROR, STREAM_STATE_ERROR,
};
use crate::frame::{self, Frame};
use crate::transport_params::stream_rx_bufsize;

/// Which frame asks for a stream, which decides about the streams of one
/// direction.
#[derive(Clone, Copy, Eq, PartialEq)]
enum About {
    /// STREAM and RESET_STREAM, about what we receive.
    Receiving,
    /// MAX_STREAM_DATA and STOP_SENDING, about what we send.
    Sending,
}

impl Mux {
    pub(super) fn receive_frame(&mut self, frame: &Frame<'_>) -> Result<(), Refused> {
        // MAX_DATA alone is taken after an error.
        if let Frame::MaxData { max } = *frame {
            self.receive_max_data(max);
            return Ok(());
        }
        if self.error.is_some() {
            return Err(Refused::NotAcknowledged);
        }
        match *frame {
            Frame::Stream(frame) => self.receive_stream(frame),
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => self.receive_reset(id, code, final_size),
            Frame::StopSending { id, code } => self.receive_stop_sending(id, code),
            Frame::MaxStreamData { id, max } => self.receive_max_stream_data(id, max),
            Frame::MaxStreams { bidirectional, max } => {
                if max > 1 << 60 {
                    self.tell(Step::InvalidMaxStreams, None);
                    return Err(self.fail(FRAME_ENCODING_ERROR));
                }
                self.tell(Step::MaxStreams, None);
                // C opens no unidirectional streams after the first ones.
                if bidirectional && max > self.remote.streams_bidi {
                    self.remote.streams_bidi = max;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The stream of a frame (`qcc_get_qcs()`), opening it and those before it
    /// if it is the peer's. `Ok(false)` if it is over.
    fn lookup(&mut self, id: u64, about: About) -> Result<bool, Refused> {
        let local = self.is_local(id);
        let uni = id & 2 != 0;
        if uni
            && match about {
                About::Sending => !local,
                About::Receiving => local,
            }
        {
            let step = match about {
                About::Sending => Step::ReceiveOnly,
                About::Receiving => Step::SendOnly,
            };
            self.tell(step, Some(id));
            return Err(self.fail(STREAM_STATE_ERROR));
        }
        if self.streams.contains_key(&id) {
            return Ok(true);
        }
        let next = match (local, uni) {
            (true, false) => self.next_bidi,
            (true, true) => self.next_uni,
            (false, false) => self.largest_bidi_remote,
            (false, true) => self.largest_uni_remote,
        };
        if id < next {
            return Ok(false);
        }
        if local {
            self.tell(Step::LocalNotCreated, Some(id));
            return Err(self.fail(STREAM_STATE_ERROR));
        }
        let limit = if uni {
            self.local.streams_uni
        } else {
            self.local.streams_bidi
        };
        if id >= limit.saturating_mul(4) {
            self.tell(Step::StreamLimit, None);
            return Err(self.fail(STREAM_LIMIT_ERROR));
        }
        let mut new = next;
        while new <= id {
            self.insert(new);
            let step = if new < id {
                Step::InitIntermediary
            } else {
                Step::InitRemote
            };
            self.tell(step, Some(new));
            self.event(new, |e| e.opened = true);
            new += 4;
        }
        if uni {
            self.largest_uni_remote = new;
        } else {
            self.largest_bidi_remote = new;
        }
        Ok(true)
    }

    fn receive_stream(&mut self, frame: frame::Stream<'_>) -> Result<(), Refused> {
        let id = frame.id;
        if !self.lookup(id, About::Receiving)? {
            let end = frame.offset.checked_add(frame.data.len() as u64);
            return self.credit_released(id, end, frame.fin, false);
        }
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        let length = frame.data.len() as u64;
        let Some(last) = frame.offset.checked_add(length) else {
            return Err(self.fail(FLOW_CONTROL_ERROR));
        };
        if (stream.flags.size_known && last > stream.offset_max)
            || (frame.fin && last < stream.offset_max)
        {
            self.tell(Step::FinalSize, Some(id));
            return Err(self.fail(FINAL_SIZE_ERROR));
        }
        if stream.closed_remote()
            || last < stream.offset
            || (last == stream.offset && (!frame.fin || stream.flags.size_known))
        {
            return Ok(());
        }
        tell_holding!(self, stream, id, return Ok(()), {
            self.tell(Step::Receiving, Some(id));
            self.opening(id);
        });
        stream.open();
        if last > stream.offset_max {
            let more = last - stream.offset_max;
            stream.offset_max = last;
            self.local.received = self.local.received.saturating_add(more);
            if last > stream.max_data || self.local.received > self.local.max_data {
                self.tell(Step::FlowControl, Some(id));
                return Err(self.fail(FLOW_CONTROL_ERROR));
            }
        }

        let mut offset = frame.offset;
        let mut data = frame.data;
        if offset < stream.offset {
            data = data
                .get((stream.offset - offset) as usize..)
                .unwrap_or_default();
            offset = stream.offset;
        }
        let standalone_fin = data.is_empty() && frame.fin;

        let size = stream_rx_bufsize(self.settings.bufsize).max(1);
        while !data.is_empty() {
            let found = buffer::last_upto(&stream.buffers, offset)
                .filter(|&at| stream.buffers.get(at).is_some_and(|b| offset < b.end));
            let at = match found {
                Some(at) => at,
                None => {
                    let aligned = offset - offset % size;
                    let end = aligned.saturating_add(size);
                    buffer::put(&mut stream.buffers, RxBuf::new(aligned, end));
                    stream.buffers_most = stream.buffers_most.max(stream.buffers.len());
                    stream.buffers.partition_point(|b| b.base < aligned)
                }
            };
            let Some(buffer) = stream.buffers.get_mut(at) else {
                break;
            };
            let fits = (data.len() as u64).min(buffer.end - offset) as usize;
            let head = stream.offset.max(buffer.base);
            match buffer.add(head, offset, &data[..fits]) {
                Ok(()) => {}
                // A buffer made for it stays, empty.
                Err(AddError::Gap) => {
                    self.gap_limit += 1;
                    return Err(Refused::NotAcknowledged);
                }
                Err(AddError::Data) => {
                    self.tell(Step::Overlap, Some(id));
                    return Err(self.fail(PROTOCOL_VIOLATION));
                }
            }
            offset += fits as u64;
            data = &data[fits..];
        }

        if frame.fin {
            stream.flags.size_known = true;
        }
        self.close_if_complete(id);
        self.received_data(id, standalone_fin);
        Ok(())
    }

    /// Closes the receiving side once all up to the known size is there
    /// without a gap in the current buffer.
    fn close_if_complete(&mut self, id: u64) {
        let Some(stream) = self.streams.get(&id) else {
            return;
        };
        if stream.flags.size_known
            && stream.offset_max == stream.offset + stream.ready().len() as u64
        {
            self.close_remote(id);
        }
    }

    /// Tells the application, or drops the data if it does not want it.
    fn received_data(&mut self, id: u64, standalone_fin: bool) {
        loop {
            let Some(stream) = self.streams.get(&id) else {
                return;
            };
            let ready = stream.ready().len();
            let aborted = stream.flags.read_aborted;
            if ready == 0 {
                if standalone_fin && stream.closed_remote() {
                    // C drops an empty buffer once it has told of the end.
                    self.drop_empty_buffer(id);
                    if !aborted {
                        self.event(id, |e| e.readable = true);
                    }
                }
                return;
            }
            if !aborted {
                self.event(id, |e| e.readable = true);
                return;
            }
            self.consumed(id, ready);
        }
    }

    fn drop_empty_buffer(&mut self, id: u64) {
        if let Some(stream) = self.streams.get_mut(&id)
            && let Some(first) = stream.buffers.first()
            && first.base <= stream.offset
            && first.is_empty()
        {
            stream.buffers.remove(0);
        }
    }

    /// `ready` bytes of the current buffer are read (`qcc_decode_qcs()` after
    /// `rcv_buf`).
    pub(super) fn consumed(&mut self, id: u64, length: usize) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let Some(buffer) = stream.buffers.first_mut() else {
            return;
        };
        if stream.offset < buffer.base || length == 0 {
            return;
        }
        let length = length.min(buffer.ready(stream.offset).len()) as u64;
        stream.offset += length;
        buffer.advance(stream.offset);
        let empty = buffer.is_empty();
        self.account(id, length);

        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if !empty {
            return;
        }
        stream.buffers.remove(0);
        if stream.flags.size_known && !stream.buffers.is_empty() {
            let ready = stream.ready().len() as u64;
            if ready != 0 && stream.offset + ready == stream.offset_max {
                self.close_remote(id);
            }
        }
    }

    /// The credit for consumed data (`qcs_consume()`).
    fn account(&mut self, id: u64, length: u64) {
        let size = stream_rx_bufsize(self.settings.bufsize).max(1);
        if let Some(stream) = self.streams.get_mut(&id)
            && !stream.flags.size_known
        {
            let window = stream.max_data - stream.max_data_base;
            let read = stream.offset.saturating_sub(stream.max_data_base);
            // With less than two buffers, at half the window; else for each
            // buffer's worth.
            let more = if window < size * 2 {
                if read * 2 >= window { read } else { 0 }
            } else {
                read - read % size
            };
            if more != 0 {
                stream.max_data += more;
                stream.max_data_base += more;
                let max = stream.max_data;
                let pending = stream
                    .max_data_frame
                    .and_then(|number| self.control.iter_mut().find(|(n, _)| *n == number));
                match pending {
                    Some((_, frame)) => *frame = Control::MaxStreamData { id, max },
                    None => {
                        stream.max_data_frame = Some(self.control_count);
                        self.queue_control(Control::MaxStreamData { id, max });
                    }
                }
            }
        }
        self.account_connection(length);
    }

    /// `qcc_account_for_conn_fctl()`
    pub(super) fn account_connection(&mut self, length: u64) {
        let local = &mut self.local;
        local.consumed = local.consumed.saturating_add(length);
        if local.max_data.saturating_sub(local.consumed) < local.max_data_init / 2 {
            local.max_data = local.consumed.saturating_add(local.max_data_init);
            let max = local.max_data;
            self.queue_control(Control::MaxData { max });
        }
    }

    fn receive_max_data(&mut self, max: u64) {
        self.tell(Step::MaxData, None);
        let was = self.credit.soft_blocked();
        if let Some((unblocked, _)) = self.credit.raise(max) {
            if unblocked {
                self.wake_credit_waiters();
            }
            if was && !self.credit.real_blocked() {
                self.tell(Step::ResettingFrames, None);
                self.pending.clear();
            }
        }
    }

    fn receive_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), Refused> {
        if !self.lookup(id, About::Sending)? {
            return Ok(());
        }
        self.tell(Step::MaxStreamData, Some(id));
        if let Some(stream) = self.streams.get_mut(&id) {
            let was = stream.credit.soft_blocked();
            if let Some((unblocked, _)) = stream.credit.raise(max) {
                if was && !stream.credit.real_blocked() {
                    self.pending.clear();
                    self.tell(Step::ResettingFrames, Some(id));
                }
                if unblocked {
                    self.writable(id);
                }
            }
        }
        Ok(())
    }

    fn receive_reset(&mut self, id: u64, code: u64, final_size: u64) -> Result<(), Refused> {
        if id & 2 != 0 && self.is_local(id) {
            self.tell(Step::ResetSendOnly, Some(id));
            return Err(self.fail(STREAM_STATE_ERROR));
        }
        if !self.lookup(id, About::Receiving)? {
            return self.credit_released(id, Some(final_size), true, true);
        }
        self.tell(Step::ReceiveReset, Some(id));
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        if stream.closed_remote() {
            return Ok(());
        }
        tell_holding!(self, stream, id, return Ok(()), self.opening(id));
        stream.open();
        if let Some(code) = stream.critical {
            self.tell(Step::ResetRejected, Some(id));
            return Err(self.fail_application(code));
        }
        if stream.offset_max > final_size
            || (stream.flags.size_known && stream.offset_max != final_size)
        {
            self.tell(Step::ResetFinalSize, Some(id));
            return Err(self.fail(FINAL_SIZE_ERROR));
        }
        // What the peer had sent but never arrived counts for the connection.
        let more = final_size - stream.offset_max;
        if final_size > stream.max_data
            || self.local.received.saturating_add(more) > self.local.max_data
        {
            self.tell(Step::ResetFlowControl, Some(id));
            return Err(self.fail(FLOW_CONTROL_ERROR));
        }
        self.local.received += more;
        stream.flags.size_known = true;
        stream.flags.received_reset = true;
        self.close_remote(id);

        let Some(stream) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        if !stream.flags.read_aborted {
            stream.left = stream.ready().to_vec();
        }
        stream.buffers.clear();
        let unread = final_size - stream.offset;
        stream.offset_max = final_size;
        let gone = !stream.attached && stream.send_at.is_none() && stream.purge_at.is_none();
        self.account_connection(unread);
        // Nothing more in either direction.
        if gone && let Some(mut stream) = self.streams.get_mut(&id) {
            tell_holding!(self, stream, id, return Ok(()), {
                self.tell(Step::ClosingLocal, Some(id))
            });
            Self::close_local(stream, id);
            self.queue_purge(id, Step::PurgeReset);
        }
        self.event(id, |e| e.reset = Some(code));
        Ok(())
    }

    fn receive_stop_sending(&mut self, id: u64, code: u64) -> Result<(), Refused> {
        if !self.lookup(id, About::Sending)? {
            return Ok(());
        }
        self.tell(Step::ReceiveStopSending, Some(id));
        let Some(mut stream) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        if stream.closed_local() {
            self.tell(Step::IgnoreStopSending, Some(id));
            return Ok(());
        }
        tell_holding!(self, stream, id, return Ok(()), self.opening(id));
        stream.open();
        if let Some(code) = stream.critical {
            self.tell(Step::StopRejected, Some(id));
            return Err(self.fail_application(code));
        }
        self.event(id, |e| e.stop_sending = Some(code));
        self.reset_stream(id, code);
        Ok(())
    }

    fn fail_application(&mut self, code: u64) -> Refused {
        let error = ConnectionError::application(code);
        self.error.get_or_insert(error);
        Refused::Close(error)
    }
}

impl Stream {
    /// The data which can be read now.
    pub(super) fn ready(&self) -> &[u8] {
        match self.buffers.first() {
            Some(buffer) if buffer.base <= self.offset => buffer.ready(self.offset),
            _ => &[],
        }
    }
}
