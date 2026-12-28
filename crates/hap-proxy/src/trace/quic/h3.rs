//! The source `h3`.
//! C: h3.c: h3_trace(), h3_trace_header()

use hap_http::h3::Unsendable;
use std::io::Write as _;
use std::rc::Rc;
use std::sync::Arc;

use hap_http::h3::{Function, LocalClose, Point, Step, Stream, Watch, frame_type};
use hap_http::message::{Block, Message};

use super::Ids;
use crate::runtime::Shared;
use crate::trace::{Context, Place, Shown, level, source, write};

pub(crate) const SOURCE: usize = source::H3;

/// The verbosity from which lines say what they are about.
const MINIMAL: usize = 2;
/// The one which shows header fields.
const ADVANCED: usize = 4;

/// Its events, numbered as the source lists them.
pub(crate) mod event {
    pub const RX_FRAME: u64 = 1;
    pub const RX_DATA: u64 = 2;
    pub const RX_HDR: u64 = 4;
    pub const RX_SETTINGS: u64 = 8;
    pub const TX_FRAME: u64 = 0x10;
    pub const TX_DATA: u64 = 0x20;
    pub const TX_HDR: u64 = 0x40;
    pub const TX_SETTINGS: u64 = 0x80;
    pub const H3S_NEW: u64 = 0x100;
    pub const H3S_END: u64 = 0x200;
    pub const H3C_NEW: u64 = 0x400;
    pub const H3C_END: u64 = 0x800;
    pub const STRM_SEND: u64 = 0x1000;
}

/// `TRACE_SOURCE` of `h3.c`: whether it may write.
#[inline]
pub(crate) fn on(shared: &Shared) -> bool {
    shared.logs.trace.on(SOURCE)
}

/// What a line is about.
#[derive(Debug, Clone, Copy)]
pub(crate) struct About {
    pub ids: Ids,
    /// The number of the stream, where the line has one.
    pub stream: Option<u64>,
    /// The frame being read (`h3s.dem`).
    pub frame: Option<(u64, u64)>,
}

impl About {
    pub fn of(ids: Ids, stream: Option<u64>) -> About {
        About {
            ids,
            stream,
            frame: None,
        }
    }

    fn context(&self) -> Context {
        Context {
            own: self.stream.map_or(0, |id| self.ids.qcs(id)),
            ..self.ids.context()
        }
    }

    fn decorate(&self, shown: Shown, line: &mut Vec<u8>) {
        if shown.verbosity < MINIMAL {
            return;
        }
        let ids = self.ids;
        let _ = write!(line, " : qcc={:#x}(F) qc={:#x}", ids.qcc(), ids.qc());
        if let Some(id) = self.stream {
            let _ = write!(line, " qcs={:#x}({id})", ids.qcs(id));
        }
        if let Some((kind, left)) = self.frame {
            let _ = write!(line, " h3s.dem={}/{left}", frame_name(kind));
        }
    }
}

fn frame_name(kind: u64) -> &'static str {
    match kind {
        frame_type::DATA => "DATA",
        frame_type::HEADERS => "HEADERS",
        2 => "RESERVED_1",
        frame_type::CANCEL_PUSH => "CANCEL_PUSH",
        frame_type::SETTINGS => "SETTINGS",
        frame_type::PUSH_PROMISE => "PUSH_PROMISE",
        6 => "RESERVED_2",
        frame_type::GOAWAY => "GOAWAY",
        8 => "RESERVED_3",
        9 => "RESERVED_4",
        frame_type::MAX_PUSH_ID => "MAX_PUSH_ID",
        _ => "_UNKNOWN_",
    }
}

/// One `TRACE()` line.
pub(crate) fn line(
    shared: &Shared,
    about: &About,
    level: usize,
    events: u64,
    at: &'static str,
    text: &str,
) {
    let place = Place {
        source: SOURCE,
        level,
        events,
        at,
        function: None,
    };
    write(shared, &place, &about.context(), |shown, out| {
        out.extend_from_slice(text.as_bytes());
        about.decorate(shown, out);
    });
}

/// A line of the developer level, which names its function.
pub(crate) fn devel(
    shared: &Shared,
    about: &About,
    events: u64,
    at: &'static str,
    function: &'static str,
    text: &str,
) {
    let place = Place {
        source: SOURCE,
        level: level::DEVELOPER,
        events,
        at,
        function: Some(function),
    };
    write(shared, &place, &about.context(), |shown, out| {
        out.extend_from_slice(text.as_bytes());
        about.decorate(shown, out);
    });
}

/// A function of `h3.c`: its name, its events and where it is entered, left
/// and left on error.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fun {
    pub name: &'static str,
    pub events: u64,
    pub at: [&'static str; 3],
}

macro_rules! fun {
    ($name:literal, $events:expr, $enter:literal, $leave:literal, $failed:literal) => {
        Fun {
            name: $name,
            events: $events,
            at: [
                concat!("src/h3.c:", $enter),
                concat!("src/h3.c:", $leave),
                concat!("src/h3.c:", $failed),
            ],
        }
    };
}

use event::*;

pub(crate) const CONTROL_SEND: Fun =
    fun!("h3_control_send", TX_FRAME | TX_SETTINGS, 2528, 2576, 2580);
pub(crate) const REQUEST_SEND: Fun =
    fun!("h3_req_headers_send", TX_FRAME | TX_HDR, 2630, 2842, 2852);
pub(crate) const RESPONSE_SEND: Fun =
    fun!("h3_resp_headers_send", TX_FRAME | TX_HDR, 2879, 3063, 3087);
pub(crate) const TRAILERS_SEND: Fun =
    fun!("h3_resp_trailers_send", TX_FRAME | TX_HDR, 3114, 3253, 3271);
pub(crate) const DATA_SEND: Fun = fun!("h3_resp_data_send", TX_FRAME | TX_DATA, 3295, 3409, 3414);
pub(crate) const SEND: Fun = fun!("h3_snd_buf", STRM_SEND, 3439, 3556, 3556);
pub(crate) const LOCAL_CLOSE: Fun = fun!("h3_lclose", H3S_END, 3693, 3747, 3747);
pub(crate) const ATTACH: Fun = fun!("h3_attach", H3S_NEW, 3760, 3812, 3816);
pub(crate) const DETACH: Fun = fun!("h3_detach", H3S_END, 3824, 3829, 3829);
pub(crate) const GOAWAY_SEND: Fun = fun!("h3_send_goaway", H3C_END, 3846, 3883, 3892);
pub(crate) const INIT: Fun = fun!("h3_init", H3C_NEW, 3905, 3945, 3950);
pub(crate) const FINALIZE: Fun = fun!("h3_finalize", H3C_NEW, 3967, 4015, 4023);
pub(crate) const SHUTDOWN: Fun = fun!("h3_shutdown", H3C_END, 4032, 4051, 4051);

fn received(function: Function) -> Fun {
    match function {
        Function::UniInit => fun!("h3_init_uni_stream", H3S_NEW, 202, 299, 303),
        Function::Receive => fun!("h3_rcv_buf", RX_FRAME, 2081, 2505, 2510),
        Function::RequestHead => fun!("h3_req_headers_to_htx", RX_FRAME | RX_HDR, 776, 1302, 1302),
        Function::ResponseHead => fun!(
            "h3_resp_headers_to_htx",
            RX_FRAME | RX_HDR,
            1352,
            1630,
            1630
        ),
        Function::Trailers => fun!("h3_trailers_to_htx", RX_FRAME | RX_HDR, 1658, 1798, 1798),
        Function::Data => fun!("h3_data_to_htx", RX_FRAME | RX_DATA, 1817, 1893, 1897),
        Function::BodySize => fun!("h3_check_body_size", RX_FRAME | RX_DATA, 530, 554, 554),
        Function::Settings => fun!(
            "h3_parse_settings_frm",
            RX_FRAME | RX_SETTINGS,
            1914,
            1976,
            1976
        ),
        Function::Goaway => fun!("h3_parse_goaway_frm", RX_FRAME, 1987, 2027, 2027),
        Function::Push => fun!("h3_parse_push_frm", RX_FRAME, 2041, 2059, 2059),
    }
}

/// `TRACE_ENTER()`, `TRACE_LEAVE()` and leaving on error.
pub(crate) fn entered(shared: &Shared, about: &About, fun: Fun) {
    devel(shared, about, fun.events, fun.at[0], fun.name, "entering");
}

pub(crate) fn left(shared: &Shared, about: &About, fun: Fun) {
    devel(shared, about, fun.events, fun.at[1], fun.name, "leaving");
}

pub(crate) fn failed(shared: &Shared, about: &About, fun: Fun) {
    let (at, name) = (fun.at[2], fun.name);
    devel(shared, about, fun.events, at, name, "leaving on error");
}

/// `h3_finalize()` when the peer lets us open no stream.
pub(crate) const NO_CONTROL_STREAM: (&str, &str) = (
    "src/h3.c:3979",
    "peer flow-control limit does not allow control stream creation",
);

/// An error of the connection which `hap-http` does not tell of.
pub(crate) fn refused(shared: &Shared, about: &About, (at, text): (&'static str, &'static str)) {
    line(shared, about, level::ERROR, H3C_NEW, at, text);
}

/// `h3_close()` of a stream which HTTP/3 runs on.
pub(crate) fn critical(shared: &Shared, about: &About, control: bool) {
    let (at, text) = if control {
        ("src/h3.c:3674", "closure detected on control stream")
    } else {
        ("src/h3.c:3681", "closure detected on QPACK stream")
    };
    line(shared, about, level::ERROR, H3S_END, at, text);
}

/// Why a head or trailers cannot be encoded: `max_headers` are too many, or
/// trailers have no room.
#[derive(Clone, Copy)]
pub(crate) enum Encoding {
    Request,
    Response,
    Trailers,
}

pub(crate) fn unsendable(shared: &Shared, about: &About, what: Encoding, why: Unsendable) {
    let (at, text) = match (what, why) {
        (Encoding::Request, Unsendable::Invalid) => ("src/h3.c:2650", "too many headers"),
        (Encoding::Response, Unsendable::Invalid) => ("src/h3.c:2919", "too many headers"),
        (Encoding::Trailers, Unsendable::Invalid) => ("src/h3.c:3134", "too many headers"),
        (Encoding::Trailers, Unsendable::NoRoom) => {
            ("src/h3.c:3268", "trailers too large for encoding")
        }
        _ => return,
    };
    line(shared, about, level::ERROR, TX_FRAME | TX_HDR, at, text);
}

/// The end of a request's body leaves (`h3_resp_data_send()` without a copy).
pub(crate) fn upload_ends(shared: &Shared, about: &About) {
    last(shared, about, "src/h3.c:3349");
}

/// The level, events, line and text of what `hap-http` tells.
fn point(point: Point) -> (usize, u64, &'static str, &'static str) {
    const ERR: usize = level::ERROR;
    const USR: usize = level::USER;
    const PRO: usize = level::PROTO;
    const STA: usize = level::STATE;
    const HDR: u64 = RX_FRAME | RX_HDR;
    macro_rules! at {
        ($level:expr, $events:expr, $line:literal, $text:literal) => {
            ($level, $events, concat!("src/h3.c:", $line), $text)
        };
    }
    match point {
        Point::UniTypeIncomplete => at!(
            level::DATA,
            H3S_NEW,
            210,
            "cannot decode uni stream type due to incomplete data"
        ),
        Point::ControlDuplicated => at!(ERR, H3S_NEW, 217, "duplicated control stream"),
        Point::PushFromClient => at!(ERR, H3S_NEW, 235, "reject push from client"),
        Point::PushFromServer => at!(
            ERR,
            H3S_NEW,
            249,
            "reject push from server outside of MAX_PUSH_ID"
        ),
        Point::DecoderDuplicated => at!(ERR, H3S_NEW, 259, "duplicated qpack decoder stream"),
        Point::EncoderDuplicated => at!(ERR, H3S_NEW, 272, "duplicated qpack encoder stream"),
        Point::UniTypeUnknown => at!(
            STA,
            H3S_NEW,
            289,
            "abort reading on unknown uni stream type"
        ),
        Point::UniUnreadable => at!(ERR, RX_FRAME, 2086, "cannot initialize uni stream"),
        Point::ContentLength => at!(
            ERR,
            RX_FRAME | RX_DATA,
            548,
            "Content-length does not match DATA frame size"
        ),
        Point::AuthorityDiffers => at!(
            ERR,
            HDR,
            577,
            "difference between :authority and host headers"
        ),
        Point::AuthorityEmpty => at!(ERR, HDR, 583, "empty :authority/host header"),
        Point::PseudoControl => at!(
            ERR,
            HDR,
            596,
            "control character present in pseudo-header value"
        ),
        Point::PseudoLate => at!(ERR, HDR, 617, "pseudo-header field after fields"),
        Point::FieldName => at!(ERR, HDR, 624, "invalid characters in field name"),
        Point::Underscore => at!(ERR, HDR, 628, "hardening rejected underscore in field name"),
        Point::ValueControl => at!(ERR, HDR, 645, "control character present in header value"),
        Point::EmptyHeaders => at!(ERR, HDR, 780, "reject empty HEADERS frame"),
        Point::Qpack => at!(ERR, HDR, 792, "QPACK decoding error"),
        Point::TrailersQpack => at!(ERR, HDR, 1672, "QPACK decoding error"),
        Point::PushTruncated => at!(ERR, RX_FRAME, 2045, "truncated push frame"),
        Point::PushMismatch => at!(ERR, RX_FRAME, 2052, "mismatch on push frame length"),
        Point::NonH3Uni => at!(
            ERR,
            RX_FRAME,
            2100,
            "error when parsing non-HTTP3 uni stream"
        ),
        Point::TruncatedAtEnd => at!(ERR, RX_FRAME, 2133, "truncated frame on FIN"),
        Point::AuthorityMissing => at!(ERR, HDR, 1246, "missing mandatory pseudo-header"),
        Point::StatusDigits => at!(ERR, HDR, 1475, "invalid status code"),
        Point::MethodDuplicated => at!(ERR, HDR, 855, "duplicated method pseudo-header"),
        Point::MethodInvalid => at!(ERR, HDR, 863, "invalid method pseudo-header"),
        Point::PathDuplicated => at!(ERR, HDR, 874, "duplicated path pseudo-header"),
        Point::PathForbidden => at!(
            ERR,
            HDR,
            887,
            "forbidden character in ':path' pseudo-header"
        ),
        Point::SchemeDuplicated => at!(ERR, HDR, 900, "duplicated scheme pseudo-header"),
        Point::SchemeInvalid => at!(ERR, HDR, 913, "invalid scheme pseudo-header"),
        Point::AuthorityDuplicated => at!(ERR, HDR, 924, "duplicated authority pseudo-header"),
        Point::PseudoUnknown => at!(ERR, HDR, 939, "unknown pseudo-header"),
        Point::PseudoMissing => at!(ERR, HDR, 957, "missing mandatory pseudo-header"),
        Point::PathInvalid => at!(ERR, HDR, 990, "invalid ':path' pseudo-header"),
        Point::AuthorityInvalid => at!(ERR, HDR, 1005, "invalid character in authority"),
        Point::UriInvalid => at!(ERR, HDR, 1048, "invalid character in path"),
        Point::AdvancedMethod => at!(ERR, HDR, 1075, "hardening rejected advanced method"),
        Point::UnexpectedPayload => at!(
            ERR,
            HDR,
            1090,
            "hardening rejected unexpected payload for method"
        ),
        Point::ContentLengthInvalid => at!(ERR, HDR, 1174, "invalid content-length"),
        Point::ConnectionHeader => at!(ERR, HDR, 1210, "invalid connection header"),
        Point::TeHeader => at!(ERR, HDR, 1224, "invalid te header"),
        Point::StatusDuplicated => at!(ERR, HDR, 1440, "duplicated status pseudo-header"),
        Point::StatusInvalid => at!(ERR, HDR, 1464, "invalid status code"),
        Point::InterimEnds => at!(ERR, HDR, 1484, "interim response ending the stream"),
        Point::StatusOutOfRange => at!(
            ERR,
            HDR,
            1587,
            "hardening rejected out of range status code"
        ),
        Point::ResponsePayload => at!(ERR, HDR, 1597, "unexpected response payload"),
        Point::InterimResponse => at!(USR, HDR, 1607, "receiving interim response"),
        Point::FinalResponse => at!(USR, HDR, 1612, "receiving final response"),
        Point::EmptyTrailers => at!(STA, RX_FRAME, 1664, "skip parsing of empty HEADERS frame"),
        Point::EmptyEom => at!(STA, RX_FRAME, 1849, "EOM reported after empty frame"),
        Point::TrailersPseudo => at!(ERR, HDR, 1734, "pseudo-header field in trailers"),
        Point::TrailersName => at!(ERR, HDR, 1741, "invalid characters in field name"),
        Point::TrailersForbidden => at!(ERR, HDR, 1748, "forbidden HTTP/3 headers"),
        Point::TrailersValue => at!(ERR, HDR, 1764, "control character present in trailer value"),
        Point::TrailersNoRoom => at!(ERR, HDR, 1775, "cannot add trailer"),
        Point::NoData => at!(STA, RX_FRAME, 1830, "no DATA content to consume"),
        Point::GoawayTruncated => at!(ERR, RX_FRAME, 1999, "truncated GOAWAY frame"),
        Point::GoawayLength => at!(ERR, RX_FRAME, 2005, "mismatch on GOAWAY frame length"),
        Point::ControlClosed => at!(ERR, RX_FRAME, 2116, "control stream closed by remote peer"),
        Point::FinWithoutData => at!(PRO, RX_FRAME, 2124, "received FIN without data"),
        Point::TruncatedOnFin => at!(ERR, RX_FRAME, 2224, "truncated frame on FIN"),
        Point::NoMessage => at!(
            ERR,
            RX_FRAME,
            2150,
            "incomplete request/response closed with standalone FIN"
        ),
        Point::TruncatedHeader => at!(ERR, RX_FRAME, 2177, "truncated H3 frame header"),
        Point::IncompleteHeader => at!(
            PRO,
            RX_FRAME,
            2183,
            "pause parsing on incomplete frame header"
        ),
        Point::NewFrame => at!(PRO, RX_FRAME, 2190, "parsing a new frame"),
        Point::InvalidFrame => at!(ERR, RX_FRAME, 2194, "received an invalid frame"),
        Point::FrameTooBig => at!(ERR, RX_FRAME, 2245, "received a too big frame"),
        Point::IncompletePayload => {
            at!(PRO, RX_FRAME, 2254, "pause parsing on incomplete payload")
        }
        Point::CancelPush => at!(ERR, RX_FRAME, 2376, "reject CANCEL_PUSH from peer"),
        Point::GoawayError => at!(ERR, RX_FRAME, 2383, "error on GOAWAY parsing"),
        Point::SettingsError => at!(ERR, RX_FRAME, 2392, "error on SETTINGS parsing"),
        Point::PushPromiseTruncated => at!(ERR, RX_FRAME, 2412, "truncated PUSH_PROMISE frame"),
        Point::PushPromise => at!(
            ERR,
            RX_FRAME,
            2424,
            "Received unexpected PUSH_PROMISE frame"
        ),
        Point::UnknownEnds => at!(
            ERR,
            RX_FRAME,
            2444,
            "incomplete request/response closed by unknown frame"
        ),
    }
}

/// The line of `h3_resp_headers_to_htx()` for one which has its like in
/// `h3_req_headers_to_htx()`.
fn of_response(at: &'static str) -> &'static str {
    match at {
        "src/h3.c:780" => "src/h3.c:1356",
        "src/h3.c:792" => "src/h3.c:1366",
        "src/h3.c:939" => "src/h3.c:1450",
        "src/h3.c:1210" => "src/h3.c:1522",
        "src/h3.c:1174" => "src/h3.c:1533",
        at => at,
    }
}

/// A field of a head, which the verbosity `advanced` shows. `sent` says the
/// direction; `function` is the one of C which shows it.
pub(crate) fn field(
    shared: &Shared,
    about: &About,
    sent: bool,
    (at, function): (&'static str, &'static str),
    name: &[u8],
    value: &[u8],
) {
    let (events, direction) = if sent {
        (TX_FRAME | TX_HDR, "sndh")
    } else {
        (RX_FRAME | RX_HDR, "rcvh")
    };
    let place = Place {
        source: SOURCE,
        level: level::USER,
        events,
        at,
        function: Some(function),
    };
    write(shared, &place, &about.context(), |shown, out| {
        if shown.verbosity < ADVANCED {
            return;
        }
        let ids = about.ids;
        let _ = write!(out, "qcc={:#x}(F)", ids.qcc());
        if let Some(id) = about.stream {
            let _ = write!(out, " qcs={:#x}({id})", ids.qcs(id));
        }
        let _ = write!(out, " {direction} ");
        for (bytes, most, then) in [(name, 256, ": "), (value, 1024, "")] {
            out.extend_from_slice(&bytes[..bytes.len().min(most)]);
            if bytes.len() > most {
                let _ = write!(out, " (... +{})", bytes.len() - most);
            }
            out.extend_from_slice(then.as_bytes());
        }
    });
}

/// Whether the fields of heads are to be told (`h3_trace_header()`).
pub(crate) fn shows_fields(shared: &Shared) -> bool {
    shared
        .logs
        .trace
        .change(|traces| traces.settings[SOURCE].verbosity >= ADVANCED)
}

/// What `hap-http` tells of the connection of `ids`.
pub(crate) fn watch(shared: &Arc<Shared>, ids: Ids) -> Watch {
    let shared = shared.clone();
    Rc::new(move |step: Step<'_>, stream: &Stream| {
        let mut about = About {
            ids,
            stream: Some(stream.id()),
            frame: stream.frame(),
        };
        // These are given the connection only.
        if let Step::Enter(f) | Step::Leave(f) | Step::Failed(f) = step
            && matches!(f, Function::Settings | Function::Goaway | Function::Push)
        {
            about = About::of(ids, None);
        }
        match step {
            Step::Enter(function) => entered(&shared, &about, received(function)),
            Step::Leave(function) => left(&shared, &about, received(function)),
            Step::Failed(function) => failed(&shared, &about, received(function)),
            Step::At(at) => {
                let (level, events, at, text) = point(at);
                // A connection to a server reads responses, which C refuses
                // at lines of their own.
                let at = match ids.server {
                    0 => at,
                    _ => of_response(at),
                };
                line(&shared, &about, level, events, at, text);
            }
            Step::Field(name, value) => {
                if shows_fields(&shared) {
                    let at = if ids.server == 0 {
                        ("src/h3.c:803", "h3_req_headers_to_htx")
                    } else {
                        ("src/h3.c:1378", "h3_resp_headers_to_htx")
                    };
                    field(&shared, &about, false, at, name, value);
                }
            }
        }
    })
}

const LAST: &str = "transcoding last HTX message";

fn last(shared: &Shared, about: &About, at: &'static str) {
    line(shared, about, level::USER, STRM_SEND, at, LAST);
}

/// The names and values of the head at the start of `message`, as they are
/// told one by one.
fn fields(shared: &Shared, about: &About, message: &Message, at: (&'static str, &'static str)) {
    for block in message.blocks().skip(1) {
        match block {
            Block::EndOfHeaders => break,
            Block::Header(f) => field(shared, about, true, at, &f.name, &f.value),
            _ => {}
        }
    }
}

/// `h3_resp_headers_send()`, for the head of the response at the start of
/// `message`; `ends` if the message is over with it.
pub(crate) fn response_head(shared: &Shared, about: &About, message: &Message, ends: bool) {
    let Some(Block::Response(head)) = message.blocks().next() else {
        return;
    };
    let status = head.status;
    entered(shared, about, RESPONSE_SEND);
    let (at, what) = if (100..200).contains(&status) {
        ("src/h3.c:2899", "handling interim HTX response")
    } else {
        ("src/h3.c:2904", "handling final HTX response")
    };
    line(shared, about, level::USER, STRM_SEND, at, what);
    if shows_fields(shared) {
        let at = ("src/h3.c:2911", "h3_resp_headers_send");
        field(
            shared,
            about,
            true,
            at,
            b":status",
            status.to_string().as_bytes(),
        );
        fields(
            shared,
            about,
            message,
            ("src/h3.c:2945", "h3_resp_headers_send"),
        );
    }
    let events = TX_FRAME | TX_HDR;
    let data = level::DATA;
    line(
        shared,
        about,
        data,
        events,
        "src/h3.c:2976",
        "encoding HEADERS frame",
    );
    if ends {
        last(shared, about, "src/h3.c:3054");
    }
    left(shared, about, RESPONSE_SEND);
}

/// `h3_req_headers_send()`, likewise for a request.
pub(crate) fn request_head(
    shared: &Shared,
    about: &About,
    message: &Message,
    ends: bool,
    (scheme, path, authority): (&[u8], &[u8], &[u8]),
) {
    let Some(Block::Request(head)) = message.blocks().next() else {
        return;
    };
    entered(shared, about, REQUEST_SEND);
    let events = TX_FRAME | TX_HDR;
    let data = level::DATA;
    line(
        shared,
        about,
        data,
        events,
        "src/h3.c:2690",
        "encoding HEADERS frame",
    );
    if shows_fields(shared) {
        let told = |at| (at, "h3_req_headers_send");
        field(
            shared,
            about,
            true,
            told("src/h3.c:2699"),
            b":method",
            &head.name,
        );
        field(
            shared,
            about,
            true,
            told("src/h3.c:2751"),
            b":scheme",
            scheme,
        );
        field(shared, about, true, told("src/h3.c:2755"), b":path", path);
        if !authority.is_empty() {
            let at = told("src/h3.c:2760");
            field(shared, about, true, at, b":authority", authority);
        }
        fields(shared, about, message, told("src/h3.c:2768"));
    }
    if ends {
        last(shared, about, "src/h3.c:2833");
    }
    left(shared, about, REQUEST_SEND);
}

/// `h3_resp_data_send()`
pub(crate) fn data(shared: &Shared, about: &About, ends: bool) {
    entered(shared, about, DATA_SEND);
    let events = TX_FRAME | TX_DATA;
    let data = level::DATA;
    line(
        shared,
        about,
        data,
        events,
        "src/h3.c:3385",
        "encoding DATA frame",
    );
    if ends {
        last(shared, about, "src/h3.c:3396");
    }
    left(shared, about, DATA_SEND);
}

/// `h3_resp_trailers_send()`
pub(crate) fn trailers(shared: &Shared, about: &About, encoded: bool, ends: bool) {
    entered(shared, about, TRAILERS_SEND);
    if encoded {
        let events = TX_FRAME | TX_HDR;
        let data = level::DATA;
        line(
            shared,
            about,
            data,
            events,
            "src/h3.c:3230",
            "encoding TRAILERS frame",
        );
    }
    if ends {
        last(shared, about, "src/h3.c:3244");
    }
    left(shared, about, TRAILERS_SEND);
}

/// `h3_snd_buf()`, which the three above are called from.
pub(crate) fn sending(shared: &Shared, about: &About, done: bool) {
    if done {
        left(shared, about, SEND);
    } else {
        entered(shared, about, SEND);
    }
}

/// The end of a response which came with nothing to carry it.
pub(crate) fn ended(shared: &Shared, about: &About) {
    last(shared, about, "src/h3.c:3502");
}

/// `h3_lclose()`: how the layer above closes its side of a request.
pub(crate) fn local_close(shared: &Shared, about: &About, why: LocalClose) {
    let (at, what) = match why {
        LocalClose::Normal { sent: true } => ("src/h3.c:3717", "close stream with empty fin"),
        LocalClose::Normal { sent: false } => {
            ("src/h3.c:3722", "reset stream as no content emitted yet")
        }
        LocalClose::Abort => ("src/h3.c:3728", "cancel stream"),
        LocalClose::KillConnection => ("src/h3.c:3733", "kill stream"),
        LocalClose::Read => ("src/h3.c:3742", "request stream read channel closure"),
    };
    entered(shared, about, LOCAL_CLOSE);
    line(shared, about, level::STATE, H3S_END, at, what);
    left(shared, about, LOCAL_CLOSE);
}
