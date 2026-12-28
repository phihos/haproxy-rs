//! What `show quic` says of the streams: those the mux has (`qcc_show_quic()`) and the descriptors of
//! what they send, which may outlive them (`dump_quic_stream()`).

use super::{Mux, State};

/// The buffers of one direction: how many there are and the most there were.
#[derive(Clone, Copy, Debug)]
pub struct Buffers {
    pub count: usize,
    pub most: usize,
    /// The bytes which the send buffers hold.
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Received {
    pub buffers: Buffers,
    pub offset: u64,
    /// The end of what has arrived and the limit which the peer was told.
    pub highest: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Sent {
    /// None before anything was sent.
    pub buffers: Option<Buffers>,
    pub real: u64,
    pub soft: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct StreamDump {
    pub id: u64,
    /// The `QC_SF_*` flags.
    pub flags: u32,
    pub state: State,
    /// The application holds it.
    pub attached: bool,
    /// Not for a unidirectional stream of ours, nor the other way round.
    pub received: Option<Received>,
    pub sent: Option<Sent>,
}

/// What is kept of what a stream sends (`struct qc_stream_desc`).
#[derive(Clone, Copy, Debug)]
pub struct Descriptor {
    pub id: u64,
    /// `QC_SD_FL_*`
    pub flags: u32,
    /// When it was made, in milliseconds.
    pub born: u32,
    pub buffers: Buffers,
    /// The stream, unless it has let go.
    pub stream: Option<StreamDump>,
}

impl Mux {
    /// The bytes of send buffers which count against the window.
    pub fn buffered(&self) -> u64 {
        self.in_flight
    }

    /// What the connection has sent, soft and real, and may send, then the
    /// bytes of its send buffers and the window they count against.
    pub fn totals(&self) -> [u64; 5] {
        let credit = &self.credit;
        [
            credit.soft,
            credit.real,
            credit.limit,
            self.in_flight,
            self.window,
        ]
    }

    fn sent_buffers(&self, id: u64) -> Option<Buffers> {
        self.tx.get(&id).map(super::tx::TxStream::buffers)
    }

    pub fn dump_stream(&self, id: u64) -> Option<StreamDump> {
        let stream = self.streams.get(&id)?;
        let flags = &stream.flags;
        let bits = [
            flags.size_known,
            flags.fin,
            flags.blocked_room,
            flags.detached,
            flags.unrestricted,
            false,
            flags.read_aborted,
            flags.to_reset,
            false,
            flags.to_stop_sending,
            false,
            flags.received_reset,
        ];
        let flags = bits
            .iter()
            .enumerate()
            .fold(0, |all, (bit, &set)| all | u32::from(set) << bit);
        let local = self.is_local(id);
        let uni = id & 2 != 0;
        Some(StreamDump {
            id,
            flags,
            state: stream.state,
            attached: stream.attached,
            received: (!uni || !local).then_some(Received {
                buffers: Buffers {
                    count: stream.buffers.len(),
                    most: stream.buffers_most,
                    bytes: 0,
                },
                offset: stream.offset,
                highest: stream.offset_max,
                limit: stream.max_data,
            }),
            sent: (!uni || local).then_some(Sent {
                buffers: self.sent_buffers(id),
                real: stream.credit.real,
                soft: stream.credit.soft,
                limit: stream.credit.limit,
            }),
        })
    }

    /// The streams, by their IDs.
    pub fn dump_streams(&self) -> Vec<StreamDump> {
        self.streams
            .keys()
            .filter_map(|&id| self.dump_stream(id))
            .collect()
    }

    /// The descriptors of the bidirectional streams, by their IDs.
    pub fn dump_descriptors(&self) -> Vec<Descriptor> {
        self.tx
            .iter()
            .filter(|&(&id, _)| id & 2 == 0)
            .map(|(&id, desc)| Descriptor {
                id,
                flags: u32::from(desc.released()) | u32::from(desc.wait_fin) << 1,
                born: desc.born,
                buffers: desc.buffers(),
                stream: self.dump_stream(id).filter(|_| !desc.released()),
            })
            .collect()
    }
}
