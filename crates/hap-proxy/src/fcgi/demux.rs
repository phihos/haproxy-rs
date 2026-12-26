//! The records an application sends.
//! C: mux_fcgi.c: fcgi_process_demux and the handlers of each type

use hap_http::fcgi::{HEADER, Header, decode_param, end_request_status, kind};

use hap_core::number::str2ui_unchecked;

use super::{Conn, Phase};

/// The record being read, whose header has been taken.
#[derive(Debug, Clone, Copy)]
pub(super) struct Record {
    header: Header,
    /// Bytes of content and of padding still to come.
    content: usize,
    padding: usize,
}

/// What C keeps of a buffer for its own use, which a stream's input does not
/// get (`HTX_BUF_OVERHEAD`).
const OVERHEAD: usize = 56;

/// What one STDERR record, or a part of it, says for the logs.
fn line(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&c| if c.is_ascii_control() { b'.' } else { c })
        .collect()
}

impl Conn {
    /// Takes `len` bytes of the padding and content left of `record`, which
    /// is forgotten with its last one.
    fn skip(&mut self, mut record: Record, input: &mut Vec<u8>) -> bool {
        let content = record.content.min(input.len());
        record.content -= content;
        input.drain(..content);
        let padding = record.padding.min(input.len());
        record.padding -= padding;
        input.drain(..padding);
        let done = record.content == 0 && record.padding == 0;
        self.record = (!done).then_some(record);
        done
    }

    /// Drops a record which is of no use: once it is all there, or the buffer
    /// is full of it, what there is of it goes (`ignore_record`).
    fn ignore(&mut self, record: Record, input: &mut Vec<u8>) -> bool {
        if input.len() < record.content + record.padding && input.len() < self.bufsize {
            return false;
        }
        self.skip(record, input)
    }

    /// Goes through `input` as far as it can. What the application wrote to
    /// STDERR is added to `errors`.
    pub(super) fn demux(&mut self, input: &mut Vec<u8>, errors: &mut Vec<Vec<u8>>) {
        self.held_up = false;
        while self.phase != Phase::Closed {
            let record = match self.record {
                Some(record) => record,
                None => {
                    let Some(header) = Header::decode(input) else {
                        break;
                    };
                    input.drain(..HEADER);
                    let record = Record {
                        header,
                        content: usize::from(header.len),
                        padding: usize::from(header.padding),
                    };
                    self.record = Some(record);
                    if self.phase == Phase::Values {
                        let answer =
                            matches!(header.kind, kind::GET_VALUES_RESULT | kind::UNKNOWN_TYPE);
                        if header.id != 0 || !answer {
                            self.garble();
                            break;
                        }
                        self.phase = Phase::Open;
                        self.writable.notify_waiters();
                    }
                    record
                }
            };
            if !self.handle(record, input, errors) {
                break;
            }
        }
    }

    /// One record; false if it cannot be gone on with.
    fn handle(&mut self, record: Record, input: &mut Vec<u8>, errors: &mut Vec<Vec<u8>>) -> bool {
        let Header { id, kind, .. } = record.header;
        let management = matches!(kind, kind::GET_VALUES_RESULT | kind::UNKNOWN_TYPE);
        if id == 0 && !management {
            self.close();
            return false;
        }
        if id != 0 && self.streams.get(&id).is_none_or(|s| s.closed) {
            return self.ignore(record, input);
        }
        let total = record.content + record.padding;
        // A record is waited for as a whole unless the buffer is full of it.
        let whole = input.len() >= total || input.len() >= self.bufsize;
        match kind {
            kind::GET_VALUES_RESULT => {
                if total > self.bufsize {
                    self.garble();
                    return false;
                }
                if input.len() < total {
                    return false;
                }
                self.values(&input[..record.content]);
                self.phase != Phase::Closed && self.skip(record, input)
            }
            kind::STDOUT | kind::STDERR | kind::END_REQUEST if id == 0 => self.skip(record, input),
            kind::STDOUT => self.stdout(record, input, whole),
            kind::STDERR => {
                if record.content != 0 {
                    if !whole {
                        return false;
                    }
                    let most = record.content.min(self.bufsize.saturating_sub(2));
                    let taken = most.min(input.len());
                    if taken == 0 {
                        return false;
                    }
                    errors.push(line(&input[..taken]));
                    input.drain(..taken);
                    let record = Record {
                        content: record.content - taken,
                        ..record
                    };
                    self.record = Some(record);
                    return record.content != 0 || self.skip(record, input);
                }
                self.skip(record, input)
            }
            kind::END_REQUEST => {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return self.skip(record, input);
                };
                if total <= self.bufsize && input.len() < total {
                    return false;
                }
                let status = input
                    .get(..record.content)
                    .filter(|_| total <= self.bufsize)
                    .and_then(end_request_status);
                let Some(status) = status else {
                    // It stays here until the stream has gone.
                    stream.error = true;
                    stream.news = true;
                    stream.readable.notify_one();
                    self.held_up = true;
                    return false;
                };
                stream.received_end = true;
                stream.closed = true;
                stream.news = true;
                stream.status = status;
                stream.readable.notify_one();
                self.skip(record, input)
            }
            _ => self.ignore(record, input),
        }
    }

    fn stdout(&mut self, record: Record, input: &mut Vec<u8>, whole: bool) -> bool {
        let capacity = self.bufsize.saturating_sub(OVERHEAD);
        let Some(stream) = self.streams.get_mut(&record.header.id) else {
            return self.skip(record, input);
        };
        if stream.received_end {
            return self.skip(record, input);
        }
        if record.header.len == 0 {
            if !whole {
                return false;
            }
            let done = self.skip(record, input);
            if done && let Some(stream) = self.streams.get_mut(&record.header.id) {
                stream.received_end = true;
                stream.news = true;
                stream.readable.notify_one();
            }
            return done;
        }
        if record.content == 0 {
            return self.skip(record, input);
        }
        if !whole {
            return false;
        }
        let room = capacity.saturating_sub(stream.rx.len());
        let taken = record.content.min(input.len()).min(room);
        if taken == 0 {
            self.held_up = room == 0;
            return false;
        }
        if stream.rx.is_empty() {
            stream.taken = 0;
        }
        stream.rx.extend_from_slice(&input[..taken]);
        stream.news = true;
        input.drain(..taken);
        stream.readable.notify_one();
        let record = Record {
            content: record.content - taken,
            ..record
        };
        self.record = Some(record);
        if record.content != 0 {
            // Either the record goes on, or the stream has no more room.
            self.held_up = stream.rx.len() >= capacity;
            return false;
        }
        self.skip(record, input)
    }

    /// The content of GET_VALUES_RESULT.
    /// C: fcgi_conn_handle_values_result
    fn values(&mut self, mut content: &[u8]) {
        while !content.is_empty() {
            let Some((taken, name, value)) = decode_param(content) else {
                self.garble();
                return;
            };
            content = &content[taken..];
            if name.eq_ignore_ascii_case(b"FCGI_MPXS_CONNS") {
                self.mpxs = value == b"1";
            } else if name.eq_ignore_ascii_case(b"FCGI_MAX_REQS") {
                self.limit = str2ui_unchecked(value);
            }
        }
        if !self.mpxs {
            self.limit = 1;
        }
        self.writable.notify_waiters();
    }
}
