//! The client's frames, one after the other.
//! C: mux_h2.c: h2_process_demux, h2_frame_check_vs_state and the h2c_handle_*
//! functions

use hap_core::term_events::event;
use hap_http::h1::{Hardening, LiveHardening, Options};
use hap_http::h2::{
    Direction, FrameHeader, MsgFlags, PREFACE, check_frame, check_setting, flag, frame_type,
    padding_length, setting, settings,
};
use hap_http::header_list::{Checks, TrailerError, trailers_to_message};
use hap_http::message::Message;
use smallvec::SmallVec;

use super::backend::receive;
use super::conn::{Conn, ErrorCode, Flags, H2s, Lookup, OTHER_ERR, Phase, Received, State, Turn};
use crate::runtime::Shared;
use crate::runtime::counters::h2;
use crate::server::idle::Place;
use crate::trace::h2 as h2t;

const HEADER: usize = hap_http::h2::FRAME_HEADER_SIZE;

/// What a request head becomes.
pub struct Head {
    pub sid: u32,
    pub message: Message,
    pub hardening: (Hardening, Hardening),
}

/// What reading the frames calls for beyond the connection's state.
#[derive(Default)]
pub struct Events {
    pub new: SmallVec<[Head; 1]>,
    /// Lines of the session to log for errors of the connection
    /// (`h2_sess_log_conn`) and of streams (`h2_sess_log_strm`).
    pub logs: u32,
    pub stream_logs: u32,
    /// Requests of a client which never became a stream, and errors of it
    /// without a request, which its session counts.
    pub refused: u32,
    pub errors: u32,
    /// The preface was refused, and whether anything of it had arrived.
    pub bad_preface: Option<bool>,
    /// The multiplexer's events as they were when the lines were asked for.
    pub term: hap_core::term_events::TermLog,
    /// More frames are buffered; the rest of the thread gets a turn first.
    pub yielded: bool,
}

/// The settings requests are converted with.
pub struct Parsing {
    pub options: Options,
    /// The `http-hardening` profile, whose checks each head is read with as
    /// they are then.
    pub hardening: LiveHardening,
    /// `option accept-unsafe-violations-in-http-request`
    pub relaxed: bool,
    /// `tune.maxrewrite`
    pub max_rewrite: usize,
    pub capacity: usize,
}

impl Parsing {
    /// Those of the responses of the server at `place`.
    /// The options with the checks of the profile as it is now.
    pub(super) fn current(&self) -> Options {
        Options {
            hardening: self.hardening.get(),
            ..self.options
        }
    }

    pub fn server(shared: &Shared, place: Place) -> Parsing {
        let backend = &shared.proxies[place.backend];
        let profile = backend.servers[place.server].settings.hardening.as_ref();
        Parsing {
            hardening: profile.unwrap_or(&shared.global.hardening_trusted).clone(),
            options: crate::h1::response_options(
                shared.server_parser,
                backend,
                backend.servers[place.server].settings.hardening.as_ref(),
                &shared.global,
            ),
            relaxed: false,
            max_rewrite: shared.global.tune.max_rewrite.max(0) as usize,
            capacity: shared.message_capacity(),
        }
    }
}

/// The frame being worked on.
#[derive(Debug, Clone, Copy)]
struct Current {
    ft: u8,
    flags: u8,
    sid: u32,
    /// Payload not consumed yet, padding included.
    left: usize,
    pad: usize,
    /// The frame has been looked at; only its bytes remain to be dropped.
    skip: bool,
    /// It was refused with a stream error, which is said again each time
    /// more of it arrives (`H2_CS_FRAME_E`).
    refused: Option<ErrorCode>,
}

/// The bytes read from the client and what is left of them to do.
#[derive(Default)]
pub struct Demux {
    pub buffer: Vec<u8>,
    frame: Option<Current>,
    /// A HEADERS frame waits until a stream of the application is gone
    /// (`H2_CF_DEM_TOOMANY`).
    pub too_many: bool,
    /// A frame is all there and waits until a stream has taken what it holds.
    pub held_up: bool,
    /// The last run stopped for want of input, or in error, and not with
    /// frames still to be taken (`H2_CF_DEM_SHORT_READ`): only then does the
    /// end of the input end the connection (`H2_CF_END_REACHED`).
    pub exhausted: bool,
    /// The frame at hand waits for a stream to leave or to take what it holds
    /// (`H2_CF_DEM_BLOCK_ANY`).
    pub blocked: bool,
    /// The end of the input was there with the last bytes of it, which C reads
    /// in one: the demultiplexer has one run with both.
    pub ended_with_data: bool,
    /// The header block being joined, and whether its last frame is in.
    block: Vec<u8>,
    joining: bool,
    ended: bool,
    /// How much of the frame and of its stream there was when it was last
    /// counted.
    counted: Option<(usize, usize)>,
    /// Which run this is: what one brought has not been taken by anybody.
    runs: u64,
}

enum Step {
    /// The frame is dealt with.
    Done,
    /// More bytes are needed, or room for them.
    Wait,
    /// Nothing more is to be read.
    Stop,
}

/// What a header block came to.
enum HeaderBlock {
    Incomplete,
    Complete { fragments: u32 },
}

impl Demux {
    pub fn new(received: Vec<u8>) -> Demux {
        Demux {
            buffer: received,
            ..Demux::default()
        }
    }

    /// Whether bytes wait to be made sense of. Those of a payload which is
    /// being dropped do not.
    pub fn in_frame(&self) -> bool {
        self.joining || !self.buffer.is_empty()
    }

    /// Whether a frame has been begun and not been dealt with
    /// (`H2_CF_DEM_IN_PROGRESS`).
    pub fn in_progress(&self) -> bool {
        self.frame.is_some() || self.joining
    }

    /// Takes in all complete frames of the buffer. `closed` is whether the
    /// client has closed its side.
    pub fn run(&mut self, conn: &mut Conn, parsing: &Parsing, closed: bool, events: &mut Events) {
        if conn.phase >= Phase::Error {
            self.exhausted = true;
            return;
        }
        self.held_up = false;
        // C runs no demultiplexer while one of these stands, even with nothing
        // left for it: nothing then says that the input was all there was.
        self.blocked = self.too_many && !std::mem::take(&mut self.ended_with_data);
        self.exhausted = false;
        self.runs += 1;
        conn.untold = None;
        // C: h2_process runs the demultiplexer only with something to take.
        let looks = !self.buffer.is_empty();
        if looks {
            conn.trace(&h2t::IN_DEMUX, None);
        }
        let mut at = 0;
        if conn.phase == Phase::Preface {
            // C looks with something to look at, or an end of the input.
            if !self.buffer.is_empty() || closed {
                conn.trace(&h2t::EXPECTING_PREFACE, None);
            }
            let have = &self.buffer[..self.buffer.len().min(PREFACE.len())];
            // C: `b_isteq` compares nothing until all of it could be there.
            let whole = have.len() == PREFACE.len();
            if whole && have != PREFACE || !whole && closed {
                conn.trace(&h2t::IN_RECV_PREFACE, None);
                conn.glitch(1);
                conn.fail(ErrorCode::ProtocolError);
                if conn.traced() {
                    conn.trace(&h2t::I_O_ERROR_OR_SHORT_READ_ON_PREFACE, None);
                    conn.trace(&h2t::OUT_RECV_PREFACE, None);
                }
                conn.phase = Phase::Failed;
                conn.trace(&h2t::FAILED_TO_RECEIVE_PREFACE, None);
                events.bad_preface = Some(!self.buffer.is_empty());
                events.logs += 1;
                self.exhausted = true;
                return;
            }
            if have.len() < PREFACE.len() {
                self.exhausted = true;
                if looks {
                    conn.trace(&h2t::OUT_DEMUX, None);
                }
                return;
            }
            if conn.traced() {
                conn.trace(&h2t::IN_RECV_PREFACE, None);
                conn.trace(&h2t::IN_SEND_SETTINGS, None);
            }
            let settings = conn.config.settings();
            conn.out.extend_from_slice(&settings);
            conn.preface_seen = true;
            if conn.traced() {
                conn.trace(&h2t::OUT_SEND_SETTINGS, None);
                conn.trace(&h2t::OUT_RECV_PREFACE, None);
                conn.trace(&h2t::RECEIVED_PREFACE, None);
                conn.trace(&h2t::SWITCHING_TO_SETTINGS1, None);
            }
            conn.phase = Phase::Settings;
            at = PREFACE.len();
        }
        if looks && conn.phase == Phase::Settings {
            conn.trace(&h2t::EXPECTING_SETTINGS, None);
        }
        let old_window = conn.peer_window;
        let mut frames = conn.config.frames_at_once;
        let mut resets = conn.config.rst_at_once;
        let mut resumed = self.frame.is_some();
        loop {
            // Where nothing more is to come, the frames which ask for no
            // answer are taken while output waits too, as C takes them.
            let full = conn.output_full() && !(closed && self.asks_no_answer(at));
            if conn.phase >= Phase::Error || full {
                if at < self.buffer.len() && conn.phase >= Phase::Error {
                    conn.trace(&h2t::END_OF_CONNECTION_REPORTED, None);
                }
                self.blocked |= full && at < self.buffer.len();
                break;
            }
            // C: h2_process_demux looks at nothing without a byte of input, so
            // a frame begun before waits for the next of them.
            if at == self.buffer.len() && self.frame.is_some_and(|f| f.left != 0) && resumed {
                break;
            }
            resumed = false;
            let step = match self.frame {
                Some(current) => self.payload(conn, parsing, &mut at, current, events),
                None => self.header(conn, &mut at, events),
            };
            match step {
                Step::Done => {}
                Step::Wait | Step::Stop => break,
            }
            // What follows is for the other side of a reversed connection.
            if conn.turn == Turn::Now {
                break;
            }
            if self.frame.is_none() && at < self.buffer.len() {
                if conn.current_type == frame_type::RST_STREAM && resets != 0 {
                    resets -= 1;
                    if resets == 0 {
                        events.yielded = true;
                        break;
                    }
                }
                if frames != 0 {
                    frames -= 1;
                    if frames == 0 {
                        events.yielded = true;
                        break;
                    }
                }
            }
        }
        // C's loop ends where it finds nothing left.
        let out_of_input = at == self.buffer.len() && conn.phase < Phase::Error;
        self.exhausted = conn.phase >= Phase::Error
            || !self.blocked && !events.yielded && conn.turn != Turn::Now;
        self.buffer.drain(..at);
        if looks && out_of_input {
            conn.trace(&h2t::NO_MORE_RX_DATA, None);
        }
        // The updates which are due go out ahead of a GOAWAY.
        if conn.phase < Phase::Failed {
            if conn.update_stream_window() {
                if conn.traced() {
                    conn.trace(&h2t::SENDING_STREAM_WINDOW_UPDATE_FRAME, None);
                    conn.trace(&h2t::IN_STRM_WU, None);
                    conn.trace(&h2t::IN_WINDOW_UPDATE, None);
                }
                conn.send_stream_window();
                if conn.traced() {
                    conn.trace(&h2t::OUT_WINDOW_UPDATE, None);
                    conn.trace(&h2t::OUT_STRM_WU, None);
                }
            }
            if conn.unacked != 0 {
                if conn.traced() {
                    conn.trace(&h2t::SENDING_WINDOW_UPDATE_FRAME, None);
                    conn.trace(&h2t::IN_CONN_WU, None);
                    conn.trace(&h2t::IN_WINDOW_UPDATE, None);
                }
                conn.send_connection_window();
                if conn.traced() {
                    conn.trace(&h2t::OUT_WINDOW_UPDATE, None);
                    conn.trace(&h2t::OUT_CONN_WU, None);
                }
            }
        }
        if old_window != conn.peer_window {
            conn.trace(&h2t::NOTIFYING_STREAMS_ABOUT_SFCTL_INCREASE, None);
            for stream in conn.streams.values() {
                stream.writable.notify_one();
            }
        }
        if looks {
            conn.trace(&h2t::OUT_DEMUX, None);
        }
    }

    /// Whether the frame at `at`, or the one begun, has C say nothing back.
    fn asks_no_answer(&self, at: usize) -> bool {
        let next = match self.frame {
            Some(frame) => Some((frame.ft, frame.flags)),
            None => FrameHeader::parse(&self.buffer[at..]).map(|h| (h.ft, h.flags)),
        };
        next.is_some_and(|(ft, flags)| {
            !matches!(ft, frame_type::SETTINGS | frame_type::PING) || flags & flag::ACK != 0
        })
    }

    fn header(&mut self, conn: &mut Conn, at: &mut usize, events: &mut Events) -> Step {
        let rest = &self.buffer[*at..];
        if conn.phase == Phase::Open && !rest.is_empty() {
            conn.trace(&h2t::EXPECTING_FRAME_HEADER, None);
        }
        let Some(header) = FrameHeader::parse(rest) else {
            return Step::Wait;
        };
        let log_alone = |conn: &Conn, events: &mut Events| {
            if conn.streams.is_empty() {
                events.logs += 1;
            }
        };
        if conn.phase == Phase::Settings {
            // Nothing is said before the settings are in.
            let error = if header.sid != 0
                || header.ft != frame_type::SETTINGS
                || header.flags & flag::ACK != 0
            {
                Some(ErrorCode::ProtocolError)
            } else if header.len as usize > conn.config.bufsize {
                Some(ErrorCode::FrameSizeError)
            } else {
                None
            };
            if let Some(error) = error {
                conn.glitch(1);
                conn.trace(
                    if error == ErrorCode::ProtocolError {
                        &h2t::UNEXPECTED_FRAME_TYPE_OR_FLAGS
                    } else {
                        &h2t::INVALID_SETTINGS_FRAME_LENGTH
                    },
                    None,
                );
                if error == ErrorCode::ProtocolError {
                    conn.count(h2::CONNECTION_ERRORS);
                }
                conn.fail(error);
                conn.phase = Phase::Failed;
                events.logs += 1;
                return Step::Stop;
            }
            // The first SETTINGS is counted ahead of its frame too.
            conn.count(h2::SETTINGS_RECEIVED);
        } else {
            if header.len as usize > conn.config.bufsize {
                conn.glitch(1);
                conn.trace(&h2t::INVALID_FRAME_LENGTH, None);
                conn.count(h2::CONNECTION_ERRORS);
                conn.fail(ErrorCode::FrameSizeError);
                log_alone(conn, events);
                return Step::Stop;
            }
            if conn.update_stream_window() && conn.current != header.sid {
                conn.trace(
                    &h2t::SENDING_STREAM_WINDOW_UPDATE_FRAME_ON_STREAM_SWITCH,
                    None,
                );
                conn.send_stream_window();
            }
        }
        let mut length = header.len;
        let mut pad = 0;
        let mut skipped = HEADER;
        if frame_type::is_padded(header.ft) && header.flags & flag::PADDED != 0 {
            if length < 1 {
                conn.glitch(1);
                conn.trace(&h2t::INVALID_PADDED_FRAME_LENGTH, None);
                conn.count(h2::CONNECTION_ERRORS);
                conn.fail(ErrorCode::FrameSizeError);
                events.logs += 1;
                return Step::Stop;
            }
            let Some(&first) = rest.get(HEADER) else {
                return Step::Wait;
            };
            let padding = match padding_length(header, first) {
                Ok(n) => n,
                Err(error) => {
                    conn.glitch(1);
                    conn.trace(&h2t::INVALID_PADDING_LENGTH, None);
                    conn.count(h2::CONNECTION_ERRORS);
                    conn.fail(error);
                    events.logs += 1;
                    return Step::Stop;
                }
            };
            length -= 1;
            pad = padding as usize;
            skipped += 1;
            if header.ft == frame_type::DATA {
                conn.received_data(1);
            }
        }
        *at += skipped;
        conn.current = header.sid;
        conn.current_type = header.ft;
        if conn.untold.is_some_and(|sid| sid != header.sid) {
            conn.untold = None;
        }
        // Any other frame of a stream brings it back to C's attention.
        if header.ft != frame_type::HEADERS
            && let Some(stream) = conn.streams.get_mut(&header.sid)
            && stream.unheard
        {
            stream.unheard = false;
            stream.readable.notify_one();
        }
        self.counted = None;
        self.frame = Some(Current {
            ft: header.ft,
            flags: header.flags,
            sid: header.sid,
            left: length as usize,
            pad,
            skip: false,
            refused: None,
        });
        conn.trace(&h2t::RCVD_FRAME_HEADER_SWITCHING_TO_FRAME_P_STATE, None);
        let checked = FrameHeader {
            len: length,
            ..header
        };
        let direction = if conn.config.back {
            Direction::Response
        } else {
            Direction::Request
        };
        if let Err(error) = check_frame(checked, direction, conn.config.bufsize as u32) {
            conn.glitch(1);
            conn.trace(&h2t::RECEIVED_INVALID_FRAME_HEADER, None);
            conn.count(h2::CONNECTION_ERRORS);
            conn.fail(error);
            events.logs += 1;
            return Step::Stop;
        }
        if header.ft == frame_type::HEADERS {
            conn.idle_start = tokio::time::Instant::now();
        }
        Step::Done
    }

    /// The bytes of the current frame which are there.
    fn drop_frame(&mut self, at: &mut usize, mut current: Current) -> Step {
        let take = current.left.min(self.buffer.len() - *at);
        *at += take;
        current.left -= take;
        if current.left == 0 {
            self.frame = None;
            Step::Done
        } else {
            current.skip = true;
            self.frame = Some(current);
            Step::Wait
        }
    }

    fn payload(
        &mut self,
        conn: &mut Conn,
        parsing: &Parsing,
        at: &mut usize,
        current: Current,
        events: &mut Events,
    ) -> Step {
        if current.skip {
            if let Some(code) = current.refused
                && *at < self.buffer.len()
            {
                let still = conn.streams.contains_key(&current.sid);
                let code = if still { code } else { ErrorCode::StreamClosed };
                conn.rst(current.sid, code);
            }
            return self.dropped(conn, at, current);
        }
        let sid = current.sid;
        let lookup = conn.lookup(sid);
        conn.trace(&h2t::IN_CHECK, Some(sid));
        if let Err(stream_error) = self.check_state(conn, current, lookup, events) {
            conn.trace(&h2t::STREAM_ERROR_REPORTED, Some(sid));
            return match stream_error {
                Some(code) => self.reset_stream(conn, at, current, code),
                None => Step::Stop,
            };
        }
        if conn.traced() {
            conn.trace(&h2t::OUT_CHECK, Some(sid));
            if let Some(site) = h2t::receiving(current.ft) {
                conn.trace(site, Some(sid));
            }
            for site in h2t::entering(current.ft, conn.config.back) {
                conn.trace(site, Some(sid));
            }
        }
        let available = self.buffer.len() - *at;
        let whole = available >= current.left;
        let counted = match current.ft {
            frame_type::SETTINGS => Some(h2::SETTINGS_RECEIVED),
            frame_type::DATA => Some(h2::DATA_RECEIVED),
            frame_type::RST_STREAM => Some(h2::RST_RECEIVED),
            frame_type::GOAWAY => Some(h2::GOAWAY_RECEIVED),
            _ => None,
        };
        if let Some(what) = counted {
            self.count_pass(conn, what, (available.min(current.left), 0));
        }
        match current.ft {
            frame_type::SETTINGS => {
                if current.flags & flag::ACK != 0 {
                    if current.left != 0 {
                        return self.fail(conn, ErrorCode::FrameSizeError, events);
                    }
                    return self.dropped(conn, at, current);
                }
                if !whole {
                    return Step::Wait;
                }
                let payload = self.buffer[*at..*at + current.left].to_vec();
                for (id, value) in settings(&payload) {
                    let refused = check_setting(id, value).err();
                    match id {
                        setting::INITIAL_WINDOW_SIZE => {
                            if refused.is_some() {
                                conn.glitch(1);
                                conn.trace(&h2t::NEGATIVE_INITIAL_WINDOW_SIZE, None);
                                return self.fail(conn, ErrorCode::FlowControlError, events);
                            }
                            // C: a connection to a server does not wait for its SETTINGS
                            // in a state of its own.
                            if (conn.phase != Phase::Settings || conn.config.back)
                                && value < conn.peer_window
                                && conn.glitch(1)
                            {
                                conn.trace(&h2t::GLITCH_LIMIT_REACHED_ON_SETTINGS_FRAME, None);
                                return self.fail(conn, ErrorCode::EnhanceYourCalm, events);
                            }
                            conn.peer_window = value;
                        }
                        _ if refused.is_some() => {
                            conn.glitch(1);
                            conn.trace(
                                if id == setting::MAX_FRAME_SIZE {
                                    &h2t::MAX_FRAME_SIZE_OUT_OF_RANGE
                                } else {
                                    &h2t::ENABLE_PUSH_OUT_OF_RANGE
                                },
                                None,
                            );
                            conn.count(h2::CONNECTION_ERRORS);
                            return self.fail(conn, ErrorCode::ProtocolError, events);
                        }
                        setting::MAX_FRAME_SIZE => conn.peer_frame_size = value,
                        setting::HEADER_TABLE_SIZE => conn.table_size_update = true,
                        setting::ENABLE_CONNECT_PROTOCOL if value == 1 => conn.peer_connect = true,
                        setting::MAX_CONCURRENT_STREAMS => {
                            if let Some(server) = &mut conn.server {
                                server.set_limit(value);
                            }
                        }
                        _ => {}
                    }
                }
                conn.phase = Phase::Open;
                conn.trace(&h2t::SENDING_SETTINGS_ACK_FRAME, None);
                conn.settings_ack();
                if conn.turn == Turn::Asked {
                    conn.turn = Turn::Now;
                }
                self.dropped(conn, at, current)
            }
            frame_type::PING => {
                if !whole {
                    return Step::Wait;
                }
                if current.flags & flag::ACK == 0 {
                    let mut payload = [0; 8];
                    payload.copy_from_slice(&self.buffer[*at..*at + 8]);
                    conn.trace(&h2t::SENDING_PING_ACK_FRAME, Some(sid));
                    conn.frame(frame_type::PING, flag::ACK, 0, &payload);
                } else {
                    conn.trace(&h2t::RECEIVING_PING_ACK_FRAME, None);
                    conn.ping.answered();
                }
                self.dropped(conn, at, current)
            }
            frame_type::WINDOW_UPDATE => {
                if !whole {
                    return Step::Wait;
                }
                let increment = self.word(*at) & 0x7fff_ffff;
                if let Some(code) = window_update(conn, sid, increment) {
                    return match code {
                        Ok(code) => self.reset_stream(conn, at, current, code),
                        Err(code) => {
                            // Not for a window grown past its limit.
                            if code == ErrorCode::ProtocolError {
                                conn.count(h2::CONNECTION_ERRORS);
                            }
                            conn.fail(code);
                            Step::Stop
                        }
                    };
                }
                self.dropped(conn, at, current)
            }
            frame_type::CONTINUATION => {
                conn.glitch(1);
                conn.trace(&h2t::RECEIVED_UNEXPECTED_CONTINUATION_FRAME, Some(sid));
                conn.count(h2::CONNECTION_ERRORS);
                self.fail(conn, ErrorCode::ProtocolError, events)
            }
            frame_type::HEADERS => self.headers(conn, parsing, at, current, events),
            frame_type::DATA => {
                let step = self.data(conn, parsing, at, current);
                if conn.traced() {
                    conn.trace(&h2t::OUT_TRANSFER, Some(sid));
                    conn.trace(&h2t::OUT_DATA, Some(sid));
                }
                step
            }
            frame_type::PRIORITY => {
                if !whole {
                    return Step::Wait;
                }
                if self.word(*at) & 0x7fff_ffff == sid {
                    conn.glitch(1);
                    conn.trace(&h2t::PRIORITY_DEPENDS_ON_ITSELF, None);
                    conn.count(h2::CONNECTION_ERRORS);
                    conn.fail(ErrorCode::ProtocolError);
                    return Step::Stop;
                }
                self.dropped(conn, at, current)
            }
            frame_type::RST_STREAM => {
                if !whole {
                    return Step::Wait;
                }
                let code = self.word(*at);
                conn.trace_reset(sid, code);
                if !reset_received(conn, sid, code) {
                    return Step::Stop;
                }
                self.dropped(conn, at, current)
            }
            frame_type::GOAWAY => {
                if !whole {
                    return Step::Wait;
                }
                if conn.config.back {
                    let last = self.word(*at) & 0x7fff_ffff;
                    receive::goaway(conn, last, self.word(*at + 4));
                    conn.note(event::RESET_RECEIVED);
                    return self.dropped(conn, at, current);
                }
                conn.error = ErrorCode::from_code(self.word(*at + 4)).unwrap_or(conn.error);
                conn.note(event::RESET_RECEIVED);
                if conn.last_sid.is_none() {
                    conn.last_sid = Some(conn.max_id);
                }
                self.dropped(conn, at, current)
            }
            _ => self.dropped(conn, at, current),
        }
    }

    /// [`Self::drop_frame`] of a frame which has been dealt with: C says as it
    /// turns to the next one. Not of HEADERS and DATA, after which it says
    /// nothing.
    fn dropped(&mut self, conn: &Conn, at: &mut usize, current: Current) -> Step {
        if conn.traced() && !current.skip {
            match current.ft {
                frame_type::SETTINGS => {
                    conn.trace(&h2t::OUT_SETTINGS, None);
                    if current.flags & flag::ACK == 0 && conn.traced() {
                        conn.trace(&h2t::IN_ACK_SETTINGS, None);
                        conn.trace(&h2t::OUT_ACK_SETTINGS, None);
                    }
                }
                frame_type::WINDOW_UPDATE => conn.trace(&h2t::OUT_WU, None),
                frame_type::PRIORITY => conn.trace(&h2t::OUT_PRIORITY, None),
                frame_type::RST_STREAM => conn.trace(&h2t::OUT_RST, Some(current.sid)),
                frame_type::GOAWAY => conn.trace(&h2t::OUT_GOAWAY, None),
                _ => {}
            }
        }
        let step = self.drop_frame(at, current);
        if self.frame.is_none() {
            conn.trace(&h2t::SWITCHING_TO_FRAME_H, None);
        }
        step
    }

    /// Counts a frame as C does, which counts each pass over one that is not
    /// dealt with: here each pass which finds more of it, or its stream with
    /// less left to take.
    fn count_pass(&mut self, conn: &mut Conn, what: usize, found: (usize, usize)) {
        if self.counted != Some(found) {
            self.counted = Some(found);
            conn.count(what);
        }
    }

    fn word(&self, at: usize) -> u32 {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(&self.buffer[at..at + 4]);
        u32::from_be_bytes(bytes)
    }

    /// A connection error which C logs for the session.
    fn fail(&mut self, conn: &mut Conn, code: ErrorCode, events: &mut Events) -> Step {
        conn.fail(code);
        events.logs += 1;
        Step::Stop
    }

    /// Answers a stream error with RST_STREAM and drops the rest of the frame
    /// (`h2c_send_rst_stream`).
    fn reset_stream(
        &mut self,
        conn: &mut Conn,
        at: &mut usize,
        current: Current,
        code: ErrorCode,
    ) -> Step {
        if conn
            .streams
            .get(&current.sid)
            .is_some_and(|s| s.state == State::Error)
        {
            conn.trace(&h2t::STREAM_ERROR_SWITCHING_TO_FRAME_E, Some(current.sid));
        }
        conn.trace(&h2t::SENDING_RST_STREAM_FRAME, Some(current.sid));
        let code = reset(conn, current.sid, current.ft, code);
        let refused = (current.ft != frame_type::RST_STREAM).then_some(code);
        self.dropped(conn, at, Current { refused, ..current })
    }

    /// Whether the frame may come in the state of its stream. The error is
    /// that of the stream, `None` one of the connection.
    fn check_state(
        &self,
        conn: &mut Conn,
        current: Current,
        lookup: Lookup,
        events: &mut Events,
    ) -> Result<(), Option<ErrorCode>> {
        use frame_type::{CONTINUATION, DATA, HEADERS, PRIORITY, PUSH_PROMISE, RST_STREAM};
        let Current { ft, sid, left, .. } = current;
        let head = matches!(ft, HEADERS | PUSH_PROMISE | CONTINUATION);
        let harmless = matches!(ft, RST_STREAM | PRIORITY | frame_type::WINDOW_UPDATE);
        // A dummy stream stands for those which are gone: reset by the
        // client (`h2_closed_stream`).
        let (state, flags) = match lookup {
            Lookup::Idle => {
                // A server opens no streams.
                if ft != HEADERS && ft != PRIORITY || conn.config.back && ft == HEADERS {
                    conn.glitch(1);
                    conn.trace(
                        if ft == HEADERS || ft == PRIORITY {
                            &h2t::INVALID_FRAME_TYPE_FOR_IDLE_STATE_BACK
                        } else {
                            &h2t::INVALID_FRAME_TYPE_FOR_IDLE_STATE
                        },
                        Some(sid),
                    );
                    conn.count(h2::CONNECTION_ERRORS);
                    conn.fail(ErrorCode::ProtocolError);
                    events.logs += u32::from(conn.open == 0);
                    return Err(None);
                }
                return Ok(());
            }
            Lookup::Gone => (
                State::Closed,
                Flags {
                    reset_received: true,
                    ..Flags::default()
                },
            ),
            Lookup::Live => conn
                .streams
                .get(&sid)
                .map_or((State::Closed, Flags::default()), |s| (s.state, s.flags)),
        };
        if state == State::HalfClosedRemote && !harmless {
            conn.glitch(1);
            if head {
                conn.trace(&h2t::INVALID_FRAME_TYPE_FOR_HREM_STATE, Some(sid));
                conn.count(h2::CONNECTION_ERRORS);
                conn.fail(ErrorCode::ProtocolError);
                return Err(None);
            }
            stream_error(conn, sid, ErrorCode::StreamClosed);
            return Err(Some(ErrorCode::StreamClosed));
        }
        if state == State::Closed && sid != 0 {
            // The head of a server's response is decoded however late.
            if head && !(conn.config.back && (flags.reset_sent || lookup == Lookup::Gone)) {
                conn.glitch(1);
                conn.fail(ErrorCode::StreamClosed);
                return Err(None);
            }
            if flags.reset_received && !harmless && !(conn.config.back && head) {
                if ft == DATA {
                    conn.unacked = conn.unacked.saturating_add(left as u32);
                }
                conn.glitch(1);
                stream_error(conn, sid, ErrorCode::StreamClosed);
                return Err(Some(ErrorCode::StreamClosed));
            }
            if lookup == Lookup::Live && !flags.reset_sent && !harmless {
                conn.glitch(1);
                conn.fail(ErrorCode::StreamClosed);
                return Err(None);
            }
        }
        Ok(())
    }

    fn data(
        &mut self,
        conn: &mut Conn,
        parsing: &Parsing,
        at: &mut usize,
        current: Current,
    ) -> Step {
        let back = conn.config.back;
        let sid = current.sid;
        let length = current.left - current.pad.min(current.left);
        // With the whole frame the stream can take it all.
        if self.buffer.len() - *at < current.left {
            return Step::Wait;
        }
        // Held data is bounded by the receive buffers of the connection. A
        // server which keeps to its windows is never held up.
        let budget = conn.config.rx_buffers as usize * conn.config.buffer_payload as usize;
        let within = back
            && conn
                .streams
                .get(&sid)
                .is_none_or(|s| s.received_offset + length as u64 <= s.advertised);
        if conn.held != 0 && conn.held + length > budget && !within {
            self.held_up = back;
            self.blocked = true;
            return Step::Wait;
        }
        let end = current.flags & flag::END_STREAM != 0;
        let failure = match conn.streams.get(&sid) {
            Some(s) if !matches!(s.state, State::Open | State::HalfClosedLocal) => {
                Some(ErrorCode::StreamClosed)
            }
            Some(s) if back && !s.flags.headers_received => {
                conn.glitch(1);
                conn.trace(
                    &h2t::UNEXPECTED_DATA_FRAME_BEFORE_THE_MESSAGE_HEADERS,
                    Some(sid),
                );
                Some(ErrorCode::ProtocolError)
            }
            Some(s) if s.flags.content_length && length as u64 > s.body_len => {
                conn.glitch(1);
                conn.trace(&h2t::DATA_FRAME_LARGER_THAN_CONTENT_LENGTH, Some(sid));
                Some(ErrorCode::ProtocolError)
            }
            Some(s)
                if !back && s.flags.tunnel_aborted && s.flags.end_sent && (length != 0 || !end) =>
            {
                conn.trace(&h2t::REQUEST_DATA_FRAME_FOR_ABORTED_TUNNEL, Some(sid));
                Some(ErrorCode::Cancel)
            }
            Some(_) => None,
            None => Some(ErrorCode::StreamClosed),
        };
        if let Some(code) = failure {
            if code == ErrorCode::ProtocolError {
                conn.count(h2::STREAM_ERRORS);
            }
            // The connection's window has taken it all the same.
            conn.unacked = conn.unacked.saturating_add(current.left as u32);
            stream_error(conn, sid, code);
            return self.reset_stream(conn, at, current, code);
        }
        conn.received_data(current.left as u32);
        // C: h2_rcv_buf, b_xfer: a buffer which the payload of a frame fills is
        // handed on as it is. Only a full one: what is held stays near what it is long.
        let whole =
            *at == 0 && self.buffer.len() == length && length >= conn.config.bufsize / 4 * 3;
        let mut current = current;
        let data = if whole {
            // Nothing is left of the frame to drop.
            current.left = 0;
            std::mem::take(&mut self.buffer)
        } else {
            self.buffer[*at..*at + length].to_vec()
        };
        if let Some(stream) = conn.streams.get_mut(&sid) {
            stream.data_framed = true;
            stream.body_len = stream.body_len.saturating_sub(length as u64);
            if length != 0 {
                stream.rx.length += length;
                stream.data_read = self.runs;
                conn.held += length;
                // Small pieces are joined, so that what is held costs what it
                // is long.
                match stream.rx.data.back_mut() {
                    Some(last) if back && last.len() + length <= conn.config.bufsize => {
                        last.extend_from_slice(&data);
                    }
                    _ => stream.rx.data.push_back(data),
                }
            }
            stream.readable.notify_one();
        }
        if end {
            let short = conn.streams.get(&sid).is_some_and(|s| {
                s.flags.content_length && s.body_len != 0 && !(back && s.flags.bodyless_response)
            });
            // A response cut short never ends its message.
            if !(back && short) {
                if !back
                    && length == 0
                    && !short
                    && let Some(s) = conn.streams.get_mut(&sid)
                {
                    // C moves what has arrived into the request's buffer
                    // whenever the stream has had a turn.
                    let room = parsing.capacity.saturating_sub(parsing.max_rewrite);
                    let taken = s.rx.data.is_empty() || s.data_read != self.runs;
                    s.bare_end = s.started && !s.flags.tunnel && taken && s.rx.length < room;
                }
                conn.end_received(sid);
            }
            if short {
                conn.glitch(1);
                conn.trace(&h2t::ES_ON_DATA_FRAME_BEFORE_CONTENT_LENGTH, Some(sid));
                conn.count(h2::STREAM_ERRORS);
                if let Some(stream) = conn.streams.get_mut(&sid) {
                    stream.seen.cut = true;
                    let taken = stream.flags.headers_received && stream.rx.heads.is_empty();
                    stream.seen.late = taken && !stream.seen.held;
                }
                stream_error(conn, sid, ErrorCode::ProtocolError);
                return self.reset_stream(conn, at, current, ErrorCode::ProtocolError);
            }
        }
        self.drop_frame(at, current)
    }

    /// The payload of HEADERS and of the CONTINUATION frames which follow
    /// (`h2c_dec_hdrs`). What has arrived of them is taken off the buffer and
    /// joined, so that their headers take no room.
    fn header_block(
        &mut self,
        conn: &mut Conn,
        at: &mut usize,
        current: Current,
    ) -> Result<HeaderBlock, ErrorCode> {
        if !self.joining {
            if self.buffer.len() - *at < current.left {
                return Ok(HeaderBlock::Incomplete);
            }
            let length = current.left - current.pad.min(current.left);
            self.block.clear();
            self.block
                .extend_from_slice(&self.buffer[*at..*at + length]);
            *at += current.left;
            self.joining = true;
            self.ended = current.flags & flag::END_HEADERS != 0;
        }
        // Counted anew each time more has arrived, as C does.
        let mut fragments = 0;
        while !self.ended {
            conn.trace(&h2t::EH_MISSING_EXPECTING_CONTINUATION_FRAME, None);
            let rest = &self.buffer[*at..];
            let Some(next) = FrameHeader::parse(rest) else {
                return Ok(HeaderBlock::Incomplete);
            };
            if next.ft != frame_type::CONTINUATION || next.sid != current.sid {
                conn.glitch(1);
                conn.trace(
                    if next.ft != frame_type::CONTINUATION {
                        &h2t::NOT_A_CONTINUATION_FRAME
                    } else {
                        &h2t::CONTINUATION_ON_DIFFERENT_STREAM_ID
                    },
                    None,
                );
                conn.count(h2::CONNECTION_ERRORS);
                return Err(ErrorCode::ProtocolError);
            }
            if next.len as usize > conn.config.bufsize {
                conn.glitch(1);
                conn.trace(&h2t::TOO_LARGE_CONTINUATION_FRAME, None);
                return Err(ErrorCode::FrameSizeError);
            }
            let Some(payload) = rest.get(HEADER..HEADER + next.len as usize) else {
                return Ok(HeaderBlock::Incomplete);
            };
            self.ended = next.flags & flag::END_HEADERS != 0;
            self.block.extend_from_slice(payload);
            *at += HEADER + next.len as usize;
            fragments += 1;
            conn.trace(&h2t::WAITING_FOR_NEXT_CONTINUATION_FRAME, None);
        }
        self.joining = false;
        Ok(HeaderBlock::Complete { fragments })
    }

    fn headers(
        &mut self,
        conn: &mut Conn,
        parsing: &Parsing,
        at: &mut usize,
        current: Current,
        events: &mut Events,
    ) -> Step {
        let sid = current.sid;
        let back = conn.config.back;
        let arrived = self.block.len() + self.buffer.len() - *at;
        // A server's next head waits until the last one has been taken, and
        // its trailers until the data has: HEADERS are not flow controlled,
        // and a stream holds no more than one (`H2_CF_DEM_SFULL`).
        let waits = conn
            .streams
            .get(&sid)
            .filter(|s| back && s.state < State::Error && !s.asked)
            .map_or(0, |s| s.rx.heads.len() + s.rx.length);
        if waits != 0 {
            self.count_pass(conn, h2::HEADERS_RECEIVED, (arrived, waits));
            self.held_up = true;
            self.blocked = true;
            if let Some(stream) = conn.streams.get_mut(&sid) {
                stream.seen.held = true;
                // A block which is all there is looked at before the
                // stream of the proxy gets on with the data.
                stream.behind = stream.flags.headers_received
                    && current.flags & flag::END_HEADERS != 0
                    && self.buffer.len() - *at >= current.left;
            }
            return Step::Wait;
        }
        if back && let Some(stream) = conn.streams.get_mut(&sid) {
            (stream.behind, stream.asked) = (false, false);
        }
        let exists = sid <= conn.max_id;
        // Trailers go into the stream's buffer once the data is out of it
        // (`H2_CF_DEM_SFULL`). What fits the buffer of the request is out of
        // it whether the stream has come to forward it or not, as soon as the
        // stream has looked at its request.
        let room = parsing.capacity.saturating_sub(parsing.max_rewrite);
        if exists
            && !back
            && let Some(s) = conn.streams.get_mut(&sid)
        {
            // The stream of a CONNECT has had no turn since data which this
            // very read brought, and C takes no trailers before it has.
            if s.flags.tunnel && s.data_read == self.runs && s.settled {
                s.settled = false;
                s.readable.notify_one();
            }
            s.unparsed =
                s.state < State::Error && s.rx.length != 0 && (!s.settled || s.rx.length > room);
            if s.unparsed {
                self.blocked = true;
                conn.trace(&h2t::WAITING_FOR_ROOM_IN_H2C_RXBUF, None);
                let left = conn.streams.get(&sid).map_or(0, |s| s.rx.length);
                self.count_pass(conn, h2::HEADERS_RECEIVED, (arrived, left));
                return Step::Wait;
            }
        }
        self.count_pass(conn, h2::HEADERS_RECEIVED, (arrived, 0));
        if !exists {
            if sid & 1 == 0 {
                conn.glitch(1);
                conn.trace(&h2t::HEADERS_ON_INVALID_STREAM_ID, None);
                events.logs += 1;
                conn.count(h2::CONNECTION_ERRORS);
                conn.fail(ErrorCode::ProtocolError);
                events.refused += u32::from(!back);
                return Step::Stop;
            }
            if self.too_many {
                self.blocked = true;
                return Step::Wait;
            }
            let most = conn.config.max_total_streams;
            if most != 0 && conn.total_streams >= most.saturating_add(conn.config.streams) {
                conn.glitch(1);
                conn.trace(&h2t::STREAM_LIMIT_VIOLATED, None);
                events.logs += 1;
                conn.count(h2::CONNECTION_ERRORS);
                conn.fail(ErrorCode::EnhanceYourCalm);
                events.refused += u32::from(!back);
                return Step::Stop;
            }
        }
        // What cannot be decoded counts as a request refused, or an error of
        // one whose trailers these are.
        let undecoded = |events: &mut Events| match () {
            () if back => {}
            () if exists => events.errors += 1,
            () => events.refused += 1,
        };
        let fragments = match self.header_block(conn, at, current) {
            Ok(HeaderBlock::Complete { fragments }) => fragments,
            Ok(HeaderBlock::Incomplete) => {
                // A block which fills the buffer can never be complete.
                let joined = if self.joining { self.block.len() } else { 0 };
                if joined + (self.buffer.len() - *at) >= conn.config.bufsize {
                    self.seen(conn, sid);
                    conn.fail(ErrorCode::InternalError);
                    events.logs += 1;
                    undecoded(events);
                    trace_undecoded(conn, sid, exists);
                    return Step::Stop;
                }
                return Step::Wait;
            }
            Err(error) => {
                self.seen(conn, sid);
                conn.fail(error);
                events.logs += 1;
                undecoded(events);
                trace_undecoded(conn, sid, exists);
                return Step::Stop;
            }
        };
        let block = std::mem::take(&mut self.block);
        // However the frames arrived, a block has to fit in one buffer.
        if block.len() >= conn.config.bufsize {
            self.seen(conn, sid);
            conn.fail(ErrorCode::InternalError);
            events.logs += 1;
            undecoded(events);
            trace_undecoded(conn, sid, exists);
            return Step::Stop;
        }
        let mut fields = &block[..];
        if current.flags & flag::PRIORITY != 0 {
            let error = if fields.len() < 5 {
                Some(ErrorCode::FrameSizeError)
            } else if u32::from_be_bytes([fields[0], fields[1], fields[2], fields[3]]) == sid {
                Some(ErrorCode::ProtocolError)
            } else {
                None
            };
            if let Some(error) = error {
                conn.glitch(1);
                conn.trace(
                    if error == ErrorCode::FrameSizeError {
                        &h2t::TOO_SHORT_PRIORITY_FRAME
                    } else {
                        &h2t::PRIORITY_FRAME_REFERENCING_ITSELF
                    },
                    None,
                );
                self.seen(conn, sid);
                events.logs += 1;
                if error == ErrorCode::ProtocolError {
                    conn.count(h2::CONNECTION_ERRORS);
                }
                conn.fail(error);
                undecoded(events);
                trace_undecoded(conn, sid, exists);
                return Step::Stop;
            }
            fields = &fields[5..];
        }
        let list_size = 2 * parsing.options.max_headers;
        let Ok(list) = conn.decoder.decode(fields, list_size, conn.config.bufsize) else {
            conn.glitch(1);
            conn.trace(&h2t::FAILED_TO_DECOMPRESS_HPACK, None);
            self.seen(conn, sid);
            events.logs += 1;
            conn.fail(ErrorCode::CompressionError);
            undecoded(events);
            trace_undecoded(conn, sid, exists);
            return Step::Stop;
        };
        conn.trace(&h2t::OUT_DEC_HDRS, None);
        self.frame = None;
        let end = current.flags & flag::END_STREAM != 0;
        let options = parsing.current();
        let mut checks = Checks::new(&options);
        if back {
            receive::headers(conn, parsing, sid, &list, current.flags);
        } else if exists {
            trailer_block(conn, sid, &list, end, &mut checks, parsing, events);
        } else {
            self.request(conn, parsing, sid, &list, end, &mut checks, events);
        }
        conn.trace(
            if back {
                &h2t::OUT_BCK_HEADERS
            } else {
                &h2t::OUT_FRT_HEADERS
            },
            Some(sid),
        );
        // Many fragments of little data each are suspicious.
        let length = block.len();
        drop(list);
        // The next block of the connection takes its memory, a usual one's.
        if block.capacity() <= 1024 {
            self.block = block;
            self.block.clear();
        }
        if fragments > 4
            && fragments as usize > length / 1024
            && conn.glitch(fragments.div_ceil(16))
        {
            return Step::Stop;
        }
        let most = conn.config.max_total_streams;
        if most != 0 && conn.total_streams >= most {
            conn.limit_streams();
        }
        Step::Done
    }

    /// Counts a new stream id (`h2c_frt_handle_headers`).
    fn seen(&self, conn: &mut Conn, sid: u32) {
        if sid > conn.max_id {
            conn.max_id = sid;
            conn.total_streams += 1;
        }
    }

    /// A HEADERS frame which opens a stream (`h2c_frt_handle_headers`).
    #[allow(clippy::too_many_arguments)]
    fn request(
        &mut self,
        conn: &mut Conn,
        parsing: &Parsing,
        sid: u32,
        list: &[hap_http::header_list::Header<'_>],
        end: bool,
        checks: &mut Checks<'_>,
        events: &mut Events,
    ) {
        let mut flags = MsgFlags::default();
        if !end {
            flags.set(MsgFlags::BODY);
        }
        if conn.config.websocket {
            flags.set(MsgFlags::EXT_CONN_OK);
        }
        let mut body_len = 0;
        let mut message = Message::new(parsing.capacity);
        let converted = hap_http::h2::request(
            list,
            &mut message,
            &mut flags,
            &mut body_len,
            parsing.relaxed,
            checks,
        );
        let tunnel = flags.has(MsgFlags::BODY_TUNNEL);
        let declared = !end && flags.has(MsgFlags::BODY_CL);
        // A request line which cannot be is refused by the stream with a 400,
        // not reset.
        let malformed = converted.is_ok_and(|r| r.parsing_error);
        let ok = converted.is_ok()
            && message.free() >= parsing.max_rewrite
            && !(end && flags.has(MsgFlags::BODY_CL) && body_len > 0);
        // The glitch is counted ahead of the stream id, which from here on is
        // that of a stream however it ends.
        if !ok {
            conn.glitch(1);
        }
        self.seen(conn, sid);
        if !ok {
            conn.count(h2::STREAM_ERRORS);
            events.stream_logs += 1;
            events.refused += 1;
            let why = if converted.is_ok() && end && flags.has(MsgFlags::BODY_CL) && body_len > 0 {
                &h2t::ES_ON_HEADERS_BEFORE_END_OF_CONTENT_LENGTH
            } else {
                &h2t::DECOMPRESSED_HEADERS_TOO_LARGE_OR_INVALID
            };
            if conn.traced() {
                conn.trace(why, None);
                conn.trace(&h2t::RCVD_UNPARSABLE_REQUEST, Some(sid));
            }
            if conn.phase < Phase::Error {
                reject(conn, sid, ErrorCode::ProtocolError);
            }
            return;
        }
        if conn.traced() {
            let head = message.blocks().next();
            if conn.traced() {
                conn.trace_head(&h2t::RCVD_REQUEST, Some(sid), head);
                conn.trace(&h2t::IN_FRT_STREAM_NEW, None);
            }
        }
        if conn.open >= conn.config.streams {
            conn.glitch(1);
            conn.trace(
                &h2t::HEADERS_FRAME_CAUSING_MAX_CONCURRENT_STREAMS_TO_BE_EXCEEDED,
                None,
            );
            events.stream_logs += 1;
            events.refused += 1;
            conn.trace(&h2t::REFUSED_REQ, Some(sid));
            reject(conn, sid, ErrorCode::RefusedStream);
            return;
        }
        if end || tunnel {
            message.set_eom();
        }
        let stream = H2s {
            state: State::Open,
            flags: Flags {
                tunnel,
                extended_connect: flags.has(MsgFlags::EXT_CONNECT),
                content_length: declared,
                bodyless_response: flags.has(MsgFlags::BODYLESS_RSP),
                ..Flags::default()
            },
            error: ErrorCode::NoError,
            abort: None,
            window: 0,
            body_len: if declared { body_len } else { u64::MAX },
            declared: None,
            hardening: Default::default(),
            received_offset: 0,
            advertised: u64::from(conn.config.initial_window),
            rx: Received::default(),
            started: false,
            settled: false,
            unparsed: false,
            overtaken: false,
            left_over: false,
            bare_end: false,
            data_read: 0,
            gone: false,
            errored: false,
            malformed,
            unheard: false,
            data_framed: false,
            behind: false,
            asked: false,
            seen: Default::default(),
            upgrade: Vec::new(),
            readable: Default::default(),
            writable: Default::default(),
        };
        conn.streams.insert(sid, Box::new(stream));
        conn.open += 1;
        conn.count(h2::OPEN_STREAMS);
        conn.count(h2::STREAMS);
        conn.attached += 1;
        if conn.traced() {
            conn.trace(&h2t::IN_NEW, Some(sid));
            conn.trace(&h2t::OUT_NEW, Some(sid));
            conn.trace(&h2t::CREATED_NEW_FRONT_STREAM, Some(sid));
            conn.trace(&h2t::OUT_FRT_STREAM_NEW, Some(sid));
        }
        if end {
            conn.end_received(sid);
        } else {
            conn.count_receiving(sid);
        }
        if conn.attached > conn.config.streams {
            self.too_many = true;
        }
        events.new.push(Head {
            sid,
            message,
            hardening: (checks.found, checks.fixed),
        });
    }
}

/// A later HEADERS frame of a stream: its trailers.
fn trailer_block(
    conn: &mut Conn,
    sid: u32,
    list: &[hap_http::header_list::Header<'_>],
    end: bool,
    checks: &mut Checks<'_>,
    parsing: &Parsing,
    events: &mut Events,
) {
    let Some(stream) = conn.streams.get(&sid).filter(|s| s.state < State::Error) else {
        conn.glitch(1);
        events.stream_logs += 1;
        let code = match conn.streams.get(&sid) {
            Some(s) if s.state == State::Error => s.error,
            _ => ErrorCode::ProtocolError,
        };
        conn.trace(&h2t::RCVD_TRAILERS_ON_CLOSED_STREAM, Some(sid));
        reject(conn, sid, code);
        return;
    };
    // A tunnel's request has ended with its head: nothing else may follow
    // but what goes through it. C counts these twice.
    if stream.flags.tunnel || stream.flags.tunnel_aborted {
        conn.count(h2::STREAM_ERRORS);
        conn.trace(&h2t::RCVD_TRAILERS_ON_A_TUNNELED_STREAM, None);
        refuse_trailers(conn, sid, events);
        return;
    }
    if !end {
        conn.glitch(1);
        if conn.traced() {
            conn.trace(&h2t::MISSING_EH_ON_TRAILERS_FRAME, None);
            conn.trace(&h2t::UNRECOVERABLE_ERROR_DECODING_TRAILERS, None);
        }
        events.logs += 1;
        conn.count(h2::CONNECTION_ERRORS);
        conn.fail(ErrorCode::ProtocolError);
        return;
    }
    let short = stream.flags.content_length && stream.body_len != 0;
    let mut message = Message::new(parsing.capacity);
    if let Err(why) = trailers_to_message(list, &mut message, false, checks) {
        if let Some(site) = match why {
            TrailerError::Name => Some(&h2t::INVALID_CHARACTER_IN_TRAILER_NAME),
            TrailerError::Value => Some(&h2t::INVALID_CHARACTER_IN_TRAILER_VALUE),
            TrailerError::Pseudo => Some(&h2t::PSEUDO_HEADER_FIELD_IN_TRAILERS),
            TrailerError::Forbidden => Some(&h2t::FORBIDDEN_TRAILER_NAME),
            TrailerError::TooMany | TrailerError::TooLarge => None,
        } {
            conn.trace(site, None);
        }
        if let Some(stream) = conn.streams.get_mut(&sid) {
            stream.malformed = true;
        }
        refuse_trailers(conn, sid, events);
        return;
    }
    if short {
        conn.trace(&h2t::ES_ON_HEADERS_BEFORE_END_OF_CONTENT_LENGTH, None);
        refuse_trailers(conn, sid, events);
        return;
    }
    if let Some(stream) = conn.streams.get_mut(&sid) {
        stream.rx.trailers = Some(message);
    }
    conn.end_received(sid);
}

/// Trailers which cannot be taken: the stream is reset, with a line of the
/// session and an error counted for it (`h2c_frt_handle_headers`).
fn refuse_trailers(conn: &mut Conn, sid: u32, events: &mut Events) {
    conn.glitch(1);
    conn.count(h2::STREAM_ERRORS);
    events.stream_logs += 1;
    events.errors += 1;
    stream_error(conn, sid, ErrorCode::ProtocolError);
    if conn.traced() {
        conn.trace(&h2t::STREAM_ERROR_DECODING_TRAILERS, None);
        conn.trace(&h2t::STREAM_ERROR_SWITCHING_TO_FRAME_E, Some(sid));
    }
    reject(conn, sid, ErrorCode::ProtocolError);
}

/// A header block which is answered with a RST_STREAM.
fn reject(conn: &mut Conn, sid: u32, code: ErrorCode) {
    conn.trace(&h2t::SENDING_RST_STREAM_FRAME, Some(sid));
    reset(conn, sid, frame_type::HEADERS, code);
    conn.trace(&h2t::SWITCHING_TO_FRAME_H, None);
}

/// The line of a header block which could not be decoded.
fn trace_undecoded(conn: &Conn, sid: u32, exists: bool) {
    if conn.config.back {
        conn.trace(&h2t::UNRECOVERABLE_ERROR_DECODING_HEADERS, Some(sid));
    } else if exists {
        conn.trace(&h2t::UNRECOVERABLE_ERROR_DECODING_TRAILERS, None);
    } else {
        conn.trace(&h2t::UNRECOVERABLE_ERROR_DECODING_REQUEST, None);
    }
}

/// Marks the stream as broken; the first error stays (`h2s_error`).
pub fn stream_error(conn: &mut Conn, sid: u32, code: ErrorCode) {
    if conn.traced()
        && conn
            .streams
            .get(&sid)
            .is_some_and(|s| s.state < State::Error)
    {
        conn.trace(&h2t::IN_H2S_ERROR, Some(sid));
    }
    if let Some(stream) = conn.streams.get_mut(&sid)
        && stream.state < State::Error
    {
        stream.error = code;
        stream.state = State::Error;
        stream.gone = true;
        stream.readable.notify_one();
        stream.writable.notify_one();
    }
}

/// Sends RST_STREAM for the stream of the frame at hand, whose type is `ft`,
/// never in answer to one.
/// Returns the code which was said.
pub fn reset(conn: &mut Conn, sid: u32, ft: u8, code: ErrorCode) -> ErrorCode {
    let code = conn
        .streams
        .get(&sid)
        .filter(|s| s.state == State::Error)
        .map_or(code, |s| s.error);
    if ft != frame_type::RST_STREAM {
        conn.rst(sid, code);
    }
    if let Some(stream) = conn.streams.get_mut(&sid) {
        // C says nothing of a second reset: it adds the same event.
        let again = stream.flags.reset_sent && stream.state == State::Closed;
        stream.flags.reset_sent = true;
        stream.gone = true;
        let said = match code {
            ErrorCode::RefusedStream => None,
            ErrorCode::Cancel => Some(event::CANCELLED),
            ErrorCode::StreamClosed | ErrorCode::ProtocolError => Some(event::PROTO_ERR),
            ErrorCode::InternalError => Some(event::INTERNAL_ERR),
            _ => Some(OTHER_ERR),
        };
        if let Some(event) = said.filter(|_| !again) {
            stream.seen.note(event);
        }
        conn.close(sid);
    }
    code
}

/// A WINDOW_UPDATE. An error of the stream is `Ok`, one of the connection
/// `Err`.
fn window_update(
    conn: &mut Conn,
    sid: u32,
    increment: u32,
) -> Option<Result<ErrorCode, ErrorCode>> {
    let increment = i64::from(increment);
    const MOST: i64 = (1 << 31) - 1;
    if sid != 0 {
        let peer = i64::from(conn.peer_window);
        let stream = conn.streams.get_mut(&sid)?;
        if stream.state >= State::Error {
            return None;
        }
        let window = peer + stream.window;
        let error = if increment == 0 {
            Some(ErrorCode::ProtocolError)
        } else if window >= 0 && window + increment > MOST {
            Some(ErrorCode::FlowControlError)
        } else {
            None
        };
        if let Some(code) = error {
            conn.glitch(1);
            conn.trace(
                if increment == 0 {
                    &h2t::STREAM_WINDOW_UPDATE_INC_0
                } else {
                    &h2t::STREAM_WINDOW_UPDATE_INC_0_3508
                },
                Some(sid),
            );
            conn.count(h2::STREAM_ERRORS);
            stream_error(conn, sid, code);
            return Some(Ok(code));
        }
        stream.window += increment;
        stream.writable.notify_one();
    } else {
        let error = if increment == 0 {
            Some(ErrorCode::ProtocolError)
        } else if conn.window >= 0 && conn.window + increment > MOST {
            Some(ErrorCode::FlowControlError)
        } else {
            None
        };
        if let Some(code) = error {
            conn.glitch(1);
            conn.trace(
                if increment == 0 {
                    &h2t::CONN_WINDOW_UPDATE_INC_0
                } else {
                    &h2t::CONN_WINDOW_UPDATE_INC_0_3535
                },
                None,
            );
            return Some(Err(code));
        }
        conn.window += increment;
        conn.wake_sender();
    }
    None
}

/// An RST_STREAM. False when it was one glitch too many.
fn reset_received(conn: &mut Conn, sid: u32, code: u32) -> bool {
    let Some(stream) = conn.streams.get_mut(&sid) else {
        return true;
    };
    if stream.state == State::Closed {
        return true;
    }
    stream.error = ErrorCode::from_code(code).unwrap_or(ErrorCode::NoError);
    stream.abort.get_or_insert(code);
    stream.flags.reset_received = true;
    stream.gone = true;
    stream.seen.note(event::RESET_RECEIVED);
    let started = stream.started;
    conn.close(sid);
    if !started {
        conn.trace(&h2t::RECEIVED_EARLY_RST_STREAM, None);
    }
    // A request cancelled before it was looked at is what floods do.
    started || !conn.glitch(1)
}
