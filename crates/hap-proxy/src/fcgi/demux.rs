//! The records an application sends.
//! C: mux_fcgi.c: fcgi_process_demux and the handlers of each type

use crate::cli::errors::BUFFER_OVERHEAD;
use crate::h1::spare;
use hap_http::fcgi::{HEADER, Header, decode_param, end_request_status, kind};

use hap_core::number::str2ui_unchecked;

use super::{Conn, Phase};
use crate::trace::fcgi as ft;

/// The record being read, whose header has been taken.
#[derive(Debug, Clone, Copy)]
pub(super) struct Record {
    header: Header,
    /// Bytes of content and of padding still to come.
    content: usize,
    padding: usize,
}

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
        let id = Some(record.header.id);
        self.trace(&ft::RECEIVING_IGNORED_RECORD, id);
        self.trace(&ft::SWITCHING_TO_RECORD_P_2792, id);
        let done = self.skip(record, input);
        if done {
            self.trace(&ft::SWITCHING_TO_RECORD_H_2806, None);
        }
        done
    }

    /// Goes through `input` as far as it can. What the application wrote to
    /// STDERR is added to `errors`.
    pub(super) fn demux(&mut self, input: &mut Vec<u8>, errors: &mut Vec<Vec<u8>>) {
        self.held_up = false;
        if self.phase == Phase::Closed && !input.is_empty() {
            self.trace(&ft::END_OF_CONNECTION_REPORTED, None);
        }
        while self.phase != Phase::Closed {
            let record = match self.record {
                Some(record) => record,
                None => {
                    let values = self.phase == Phase::Values;
                    if !input.is_empty() {
                        let site = if values {
                            &ft::RECEIVING_RECORD_HEADER
                        } else {
                            &ft::RECEIVING_RECORD_HEADER_2691
                        };
                        self.trace(site, None);
                    }
                    let Some(header) = Header::decode(input) else {
                        break;
                    };
                    input.drain(..HEADER);
                    let record = Record {
                        header,
                        content: usize::from(header.len),
                        padding: usize::from(header.padding),
                    };
                    self.current = header.id.into();
                    self.record = Some(record);
                    if self.phase == Phase::Values {
                        let answer =
                            matches!(header.kind, kind::GET_VALUES_RESULT | kind::UNKNOWN_TYPE);
                        if header.id != 0 || !answer {
                            self.trace(&ft::UNEXPECTED_RECORD_TYPE_OR_FLAGS, None);
                            self.trace(&ft::SWITCHING_TO_CLOSED_2666, None);
                            self.garble();
                            break;
                        }
                        self.phase = Phase::Open;
                        self.writable.notify_waiters();
                    }
                    self.trace(&ft::RECORD_HEADER_RCVD_SWITCHING_TO_RECORD_D, None);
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
            self.trace(&ft::APPLICATION_RECORD_WITH_SID_0, None);
            self.trace(&ft::SWITCHING_TO_CLOSED_2734, None);
            self.close();
            return false;
        }
        if id != 0 && self.streams.get(&id).is_none_or(|s| s.closed) {
            return self.ignore(record, input);
        }
        let taking = match kind {
            kind::GET_VALUES_RESULT => Some((&ft::RECEIVING_GET_VALUES_RESULT_RECORD, None)),
            kind::STDOUT => Some((&ft::RECEIVING_STDOUT_RECORD, Some(id))),
            kind::STDERR => Some((&ft::RECEIVING_STDERR_RECORD, Some(id))),
            kind::END_REQUEST => Some((&ft::RECEIVING_END_REQUEST_RECORD, Some(id))),
            _ => None,
        };
        if let Some((site, id)) = taking {
            self.trace(site, id);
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
                if self.phase == Phase::Closed {
                    self.trace(&ft::SWITCHING_TO_CLOSED_1736, None);
                    return false;
                }
                self.trace(&ft::GET_VALUES_RESULT_RECORD_RCVD, None);
                self.trace(&ft::SWITCHING_TO_RECORD_H, None);
                self.skip(record, input)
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
                    self.trace(&ft::STDERR_RECORD_RCVD, Some(id));
                    errors.push(line(&input[..taken]));
                    input.drain(..taken);
                    let record = Record {
                        content: record.content - taken,
                        ..record
                    };
                    self.record = Some(record);
                    if record.content != 0 {
                        return true;
                    }
                    let done = self.skip(record, input);
                    if done {
                        self.trace(&ft::SWITCHING_TO_RECORD_H_2569, Some(id));
                    }
                    return done;
                }
                let done = self.skip(record, input);
                if done {
                    self.trace(&ft::SWITCHING_TO_RECORD_H_2569, Some(id));
                }
                done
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
                    let site = if total > self.bufsize {
                        &ft::END_REQUEST_RECORD_TOO_LARGE
                    } else {
                        &ft::END_REQUEST_RECORD_DECODING_FAILURE
                    };
                    self.trace(site, Some(id));
                    self.trace(&ft::SWITCHING_TO_ERROR, Some(id));
                    let Some(stream) = self.streams.get_mut(&id) else {
                        return false;
                    };
                    // It stays here until the stream has gone.
                    stream.error = true;
                    stream.news = true;
                    stream.readable.notify_one();
                    self.held_up = true;
                    // The reference closes the connection once the stream has
                    // left: nothing behind the record can be read.
                    self.keep_conn = false;
                    return false;
                };
                stream.received_end = true;
                stream.news = true;
                stream.status = status;
                stream.readable.notify_one();
                self.trace(&ft::END_OF_SCRIPT_REPORTED, Some(id));
                self.trace(&ft::END_REQUEST_RECORD_RCVD, Some(id));
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.closed = true;
                }
                self.trace(&ft::SWITCHING_TO_CLOSED, Some(id));
                let done = self.skip(record, input);
                self.trace(&ft::SWITCHING_TO_RECORD_H_2625, Some(id));
                done
            }
            _ => self.ignore(record, input),
        }
    }

    fn stdout(&mut self, record: Record, input: &mut Vec<u8>, whole: bool) -> bool {
        let id = record.header.id;
        let capacity = self.bufsize.saturating_sub(BUFFER_OVERHEAD);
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
                self.trace(&ft::SWITCHING_TO_RECORD_P, Some(id));
                self.trace(&ft::STDOUT_RECORD_RCVD_2508, Some(id));
                self.trace(&ft::STDOUT_DATA_FULLY_SEND_SWITCHING_TO_RECORD_H, Some(id));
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
            // The room of a buffer read into before: it never takes more.
            if stream.rx.capacity() == 0 {
                stream.rx = spare::take(spare::Use::Read);
                stream.rx.reserve(self.bufsize);
            }
        }
        // Where the stream has nothing and much is its own, the buffers change places
        // and what is not goes back, which is less to copy.
        if stream.rx.is_empty() && taken > self.bufsize / 2 {
            std::mem::swap(&mut stream.rx, input);
            input.extend_from_slice(&stream.rx[taken..]);
            stream.rx.truncate(taken);
        } else {
            stream.rx.extend_from_slice(&input[..taken]);
            input.drain(..taken);
        }
        stream.news = true;
        stream.readable.notify_one();
        let record = Record {
            content: record.content - taken,
            ..record
        };
        let full = stream.rx.len() >= capacity;
        self.record = Some(record);
        self.trace(&ft::STDOUT_RECORD_RCVD, Some(id));
        if full {
            self.trace(&ft::FSTRM_RXBUF_FULL, Some(id));
        }
        if record.content != 0 {
            // Either the record goes on, or the stream has no more room.
            self.held_up = full;
            return false;
        }
        let done = self.skip(record, input);
        if done {
            self.trace(&ft::SWITCHING_TO_RECORD_H_2472, Some(id));
        }
        done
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
