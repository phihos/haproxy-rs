//! What differs when the frames are a server's: the response HEADERS, DATA
//! ahead of them, and GOAWAY.
//! C: mux_h2.c: h2c_bck_handle_headers, h2c_handle_goaway,
//! h2s_wake_one_stream, the backend side of h2c_dec_hdrs

use hap_http::h2::{MsgFlags, flag, frame_type};
use hap_http::header_list::{Checks, Header, trailers_to_message};
use hap_http::message::Message;

use super::super::conn::{Conn, ErrorCode, State};
use super::super::demux::{Parsing, reset, stream_error};
use crate::runtime::counters::h2;

/// The HEADERS frame of the stream `sid`, its fields decoded: an interim or the
/// final response head, or the trailers.
pub(in super::super) fn headers(
    conn: &mut Conn,
    parsing: &Parsing,
    sid: u32,
    list: &[Header<'_>],
    flags: u8,
) {
    let end = flags & flag::END_STREAM != 0;
    let Some(stream) = conn.streams.get(&sid) else {
        // A stream which is not there any more (`h2_error_stream`).
        reset(conn, sid, frame_type::HEADERS, ErrorCode::ProtocolError);
        return;
    };
    if stream.state >= State::Error {
        let code = stream.error;
        if conn.untold.take() == Some(sid)
            && let Some(stream) = conn.streams.get_mut(&sid)
        {
            stream.unheard = true;
        }
        reset(conn, sid, frame_type::HEADERS, code);
        return;
    }
    let seen = stream.flags;
    let options = parsing.current();
    let mut checks = Checks::new(&options);
    let mut message = Message::new(parsing.capacity);
    if seen.headers_received {
        let tunnel = seen.tunnel;
        if !tunnel && !end {
            conn.glitch(1);
            conn.count(h2::CONNECTION_ERRORS);
            conn.fail(ErrorCode::ProtocolError);
            return;
        }
        let short = seen.content_length && stream.body_len != 0 && !seen.bodyless_response;
        if tunnel || trailers_to_message(list, &mut message, true, &mut checks).is_err() || short {
            refuse(conn, sid);
            return;
        }
        if let Some(stream) = conn.streams.get_mut(&sid) {
            stream.rx.trailers = Some(message);
        }
        conn.end_received(sid);
        return;
    }
    let mut about = MsgFlags::default();
    if !end {
        about.set(MsgFlags::BODY);
    }
    if seen.tunnel {
        about.set(MsgFlags::BODY_TUNNEL);
    }
    if conn.peer_connect {
        about.set(MsgFlags::EXT_CONN_OK);
    }
    if seen.extended_connect {
        about.set(MsgFlags::EXT_CONNECT);
    }
    let mut length = stream.declared.unwrap_or(0);
    if seen.content_length {
        about.set(MsgFlags::BODY_CL);
    }
    let upgrade = seen.extended_connect.then(|| stream.upgrade.clone());
    let converted = hap_http::h2::response(
        list,
        &mut message,
        &mut about,
        &mut length,
        upgrade.as_deref(),
        &mut checks,
    );
    let interim = about.has(MsgFlags::RSP_1XX);
    let bodyless = seen.bodyless_response || about.has(MsgFlags::BODYLESS_RSP);
    if converted.is_err()
        || message.free() < parsing.max_rewrite
        || end && interim
        || end && about.has(MsgFlags::BODY_CL) && length > 0 && !bodyless
    {
        refuse(conn, sid);
        return;
    }
    let Some(stream) = conn.streams.get_mut(&sid) else {
        return;
    };
    stream.hardening = (checks.found, checks.fixed);
    // `H2_SF_DATA_CLEN` is set for a message with a body only. What an interim
    // response, a 204 or a 304 declares does not bound what follows.
    if about.has(MsgFlags::BODY) && about.has(MsgFlags::BODY_CL) {
        stream.flags.content_length = true;
        stream.body_len = length;
    }
    if about.has(MsgFlags::BODY_CL) && !interim {
        stream.declared = Some(length);
    }
    stream.flags.bodyless_response = bodyless;
    if about.has(MsgFlags::BODY_TUNNEL) {
        stream.flags.tunnel = true;
    } else if !interim {
        // A final answer which is not the tunnel's.
        stream.flags.tunnel_aborted |= stream.flags.tunnel;
        stream.flags.tunnel = false;
    }
    stream.flags.headers_received |= !interim;
    if end {
        message.set_eom();
    }
    stream.rx.heads.push_back(message);
    stream.readable.notify_one();
    stream.writable.notify_one();
    if end {
        conn.end_received(sid);
    } else {
        conn.count_receiving(sid);
    }
}

/// A response which cannot be taken (`HTX_FL_PARSING_ERROR`): the stream is
/// reset.
fn refuse(conn: &mut Conn, sid: u32) {
    conn.glitch(1);
    conn.count(h2::STREAM_ERRORS);
    if let Some(stream) = conn.streams.get_mut(&sid) {
        stream.malformed = true;
        stream.readable.notify_one();
    }
    stream_error(conn, sid, ErrorCode::ProtocolError);
    reset(conn, sid, frame_type::HEADERS, ErrorCode::ProtocolError);
    conn.untold = Some(sid);
}

/// A GOAWAY: no stream is opened any more, and those the server has not taken
/// are over. With 0 for the last one they are left to the connection's end.
pub(in super::super) fn goaway(conn: &mut Conn, last: u32, code: u32) {
    conn.error = ErrorCode::from_code(code).unwrap_or(ErrorCode::NoError);
    if conn.last_sid.is_none_or(|sid| last < sid) {
        conn.last_sid = Some(last);
    }
    if last != 0 {
        for (_, stream) in conn.streams.range_mut(last.saturating_add(1)..) {
            stream.gone = true;
            stream.unheard = false;
            if stream.state < State::Error {
                stream.state = State::Error;
            }
            stream.readable.notify_one();
            stream.writable.notify_one();
        }
    }
    if let Some(state) = &conn.server {
        state.settled.notify_waiters();
    }
}
