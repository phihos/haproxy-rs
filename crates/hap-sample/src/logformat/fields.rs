//! The values of the `%name` aliases.
//! C: log.c: sess_build_logline_orig, lf_ip, lf_port

use super::alias::Field;
use super::options;
use super::render::Builder;
use super::stream::{Counts, Endpoint, LogAddress, LogContext};
use super::write::{Full, Line, Written, c_str};
use hap_core::encode::{HEADER_MAP, URL_MAP};
use hap_core::ip::{dotted_quad_bytes, format_ip};
use hap_core::time::{self, Tm, gmt_offset, gmtime};
use std::net::IpAddr;

const BADREQ: &[u8] = b"<BADREQ>";

fn ip(line: &mut Line, address: Option<LogAddress>) -> Written {
    match address {
        None => line.bytes(b""),
        Some(LogAddress::Ip(a)) if line.has(options::HEXA) => {
            let text = match a.ip() {
                IpAddr::V4(a) => format!("{:08X}", u32::from(a)),
                IpAddr::V6(a) => format!("{:032X}", u128::from(a)),
            };
            line.formatted(&text)
        }
        Some(LogAddress::Ip(a)) => match a.ip() {
            IpAddr::V4(a) => line.string(Some(dotted_quad_bytes(a, &mut [0; 15]))),
            a => line.string(Some(format_ip(a).as_bytes())),
        },
        // there are no bytes to write in hexadecimal
        Some(LogAddress::Unix) if line.has(options::HEXA) => Err(Full),
        Some(LogAddress::Unix) => line.string(Some(b"unix")),
        // C: lf_ip: no family, no bytes; its text is empty.
        Some(LogAddress::Unspecified) if line.has(options::HEXA) => Err(Full),
        Some(LogAddress::Unspecified) => line.bytes(b""),
    }
}

fn port(line: &mut Line, port: u16) -> Written {
    if line.has(options::HEXA) {
        line.formatted(&format!("{port:04X}"))
    } else {
        line.int(i64::from(port))
    }
}

/// A number that `+X` turns into at least `width` hexadecimal digits.
fn hex_int(line: &mut Line, value: i64, width: usize) -> Written {
    if line.has(options::HEXA) {
        // C prints an `unsigned int`
        line.formatted(&format!("{:0width$X}", value as u32))
    } else {
        line.int(value)
    }
}

#[derive(Clone, Copy)]
enum Zone {
    /// `%t`: local time with milliseconds.
    Millis,
    Utc,
    Local,
}

fn date(
    line: &mut Line,
    ctx: &dyn LogContext,
    (seconds, micros): (i64, u32),
    zone: Zone,
) -> Written {
    let local = |tm: &Tm| gmt_offset(tm, &gmtime(seconds));
    // C: a session without a date of accept, as that of `quic-initial`. The
    // zero date is in the caches of `get_localtime()` before anything else is,
    // and stays for ten dates.
    if (seconds, micros) == (0, 0) {
        let zero = match zone {
            Zone::Millis => "00/Jan/1900:00:00:00.000",
            Zone::Utc | Zone::Local => "00/Jan/1900:00:00:00 +0000",
        };
        return if line.has(options::ENCODE) {
            line.raw_string(zero.as_bytes())
        } else if zero.len() < line.room() {
            line.put(zero.as_bytes())
        } else {
            Err(Full)
        };
    }
    // What C converts for a line fills its caches.
    crate::conv::date_converted(!matches!(zone, Zone::Utc), seconds);
    match zone {
        Zone::Millis => {
            let tm = ctx.local_time(seconds).tm;
            let text = time::log_date_millis_bytes(&tm, micros).ok_or(Full)?;
            made_date(line, &text, 25)
        }
        Zone::Utc => {
            let text = time::log_date_utc_bytes(&gmtime(seconds)).ok_or(Full)?;
            made_date(line, &text, 27)
        }
        Zone::Local => {
            let tm = ctx.local_time(seconds).tm;
            let text = time::log_date_local(&tm, &local(&tm)).ok_or(Full)?;
            made_date(line, text.as_bytes(), 27)
        }
    }
}

/// Writes a date which needs `needed` bytes of room.
fn made_date(line: &mut Line, text: &[u8], needed: usize) -> Written {
    if line.has(options::ENCODE) {
        line.raw_string(text)
    } else if needed <= line.room() {
        // written as it is, without the quotes `+Q` asks for
        line.put(text)
    } else {
        Err(Full)
    }
}

/// The accept date moved `wait` milliseconds on, to the start of the request.
fn request_date((seconds, micros): (i64, u32), wait: i64) -> (i64, u32) {
    let micros = i64::from(micros) + wait * 1000;
    (
        seconds + micros.div_euclid(1_000_000),
        micros.rem_euclid(1_000_000) as u32,
    )
}

/// The dates and the timers.
fn time_field(line: &mut Line, field: Field, ctx: &dyn LogContext) -> Written {
    let timing = ctx.timing();
    let accept = timing.accept;
    // the idle time and the handshake before it
    let before = if timing.idle >= 0 {
        timing.idle + timing.handshake
    } else {
        0
    };
    let since = |point: i64, from: i64| if point >= 0 { point - from } else { -1 };
    let value = match field {
        Field::Date => return date(line, ctx, accept, Zone::Millis),
        Field::RequestDate => return date(line, ctx, request_date(accept, before), Zone::Millis),
        Field::DateUtc => return date(line, ctx, accept, Zone::Utc),
        Field::RequestDateUtc => return date(line, ctx, request_date(accept, before), Zone::Utc),
        Field::DateLocal => return date(line, ctx, accept, Zone::Local),
        Field::RequestDateLocal => {
            return date(line, ctx, request_date(accept, before), Zone::Local);
        }
        Field::Timestamp => return hex_int(line, accept.0, 4),
        Field::Milliseconds => {
            let millis = accept.1 / 1000;
            return if line.has(options::HEXA) {
                line.formatted(&format!("{millis:02X}"))
            } else {
                line.int_padded(millis)
            };
        }
        Field::HandshakeTime => timing.handshake,
        Field::IdleTime => timing.idle,
        Field::RequestTime => since(timing.request, timing.idle + timing.handshake),
        Field::RequestEndTime => timing.request,
        Field::QueueTime => since(timing.queue, timing.request),
        Field::ConnectTime => since(timing.connect, timing.queue),
        Field::ResponseTime => since(timing.data, timing.connect),
        Field::DataTime => {
            let start = if ctx.http_backend() {
                timing.data
            } else {
                timing.connect
            };
            if start >= 0 { timing.close - start } else { -1 }
        }
        _ => {
            if ctx.logs_early() {
                line.meta_char(b'+')?;
            }
            match field {
                Field::ActiveTime => timing.close - before,
                Field::UserTime => timing.close - timing.idle.max(0),
                _ => timing.close,
            }
        }
    };
    line.int(value)
}

/// `HTTP_IS_SPHT`
fn blank(c: &u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// Splits `text` before the first byte that `stop` accepts.
fn until(text: &[u8], stop: impl Fn(&u8) -> bool) -> (&[u8], &[u8]) {
    text.split_at(text.iter().position(stop).unwrap_or(text.len()))
}

impl Builder {
    /// The part of the request line that `field` stands for. A line that is
    /// missing or has no space gives `<BADREQ>`.
    fn request_part<'a>(&mut self, field: Field, line: Option<&'a [u8]>) -> &'a [u8] {
        let uri = c_str(line.unwrap_or(BADREQ));
        let (method, rest) = until(uri, blank);
        match field {
            Field::Method if rest.is_empty() => return BADREQ,
            Field::Method => return method,
            Field::Query if line.is_none() => return BADREQ,
            Field::Query => {
                let query = until(uri, |&c| c == b'?').1;
                return until(query, blank).0;
            }
            _ => {}
        }
        let target = until(rest, |c| !blank(c)).1;
        self.spaces_seen |= target.len() < rest.len();
        let part = match field {
            Field::Path => until(target, |c| *c == b'?' || blank(c)).0,
            Field::PathOnly => {
                let path = hap_http::uri::path(until(target, blank).0).unwrap_or_default();
                until(path, |&c| c == b'?').0
            }
            Field::Uri => until(target, blank).0,
            _ => {
                let version = until(until(target, blank).1, |c| !blank(c)).1;
                if version.is_empty() {
                    b"HTTP/0.9"
                } else {
                    version
                }
            }
        };
        if line.is_none() || !self.spaces_seen {
            BADREQ
        } else {
            part
        }
    }

    /// `%hr` and `%hs`: all captures in one text.
    fn captures(&mut self, captures: Option<&[Option<Vec<u8>>]>) -> Written {
        let line = &mut self.line;
        let Some(captures) = captures.filter(|c| !c.is_empty()) else {
            return Ok(());
        };
        line.start_text()?;
        line.char(b'{')?;
        for (i, value) in captures.iter().enumerate() {
            if i > 0 {
                line.char(b'|')?;
            }
            if let Some(value) = value {
                line.encode_string(value, b'#', &HEADER_MAP)?;
            }
        }
        line.char(b'}')
    }

    /// `%hrl` and `%hsl`: one text per capture.
    fn capture_list(&mut self, captures: Option<&[Option<Vec<u8>>]>) -> Written {
        let line = &mut self.line;
        let Some(captures) = captures.filter(|c| !c.is_empty()) else {
            return Ok(());
        };
        if line.has(options::JSON) {
            line.char(b'[')?;
        }
        if line.has(options::CBOR) {
            line.cbor_byte(0x9f)?;
        }
        for (i, value) in captures.iter().enumerate() {
            if i > 0 && line.has(options::JSON) {
                line.char(b',')?;
                line.char(b' ')?;
            } else if i > 0 && !line.has(options::CBOR) {
                line.char(b' ')?;
            }
            line.start_text()?;
            match value {
                Some(value) => line.encode_string(value, b'#', &HEADER_MAP)?,
                None if !line.has(options::QUOTE) => line.char(b'-')?,
                None => {}
            }
            line.end_text()?;
        }
        if line.has(options::JSON) {
            line.char(b']')?;
        }
        if line.has(options::CBOR) {
            line.cbor_byte(0xff)?;
        }
        Ok(())
    }

    /// The counters, read once for a line: nothing changes them while it is
    /// built.
    fn counts(&mut self, ctx: &dyn LogContext) -> Counts {
        *self.counts.get_or_insert_with(|| ctx.counts())
    }

    pub(super) fn field(&mut self, field: Field, ctx: &mut dyn LogContext) -> Written {
        // Read before `line` is borrowed.
        let counts = match field {
            Field::BytesDown
            | Field::BytesUp
            | Field::ActiveConns
            | Field::FrontendConns
            | Field::BackendConns
            | Field::ServerConns
            | Field::Retries
            | Field::ServerQueue
            | Field::BackendQueue
            | Field::RequestCount
            | Field::LogCount => self.counts(ctx),
            _ => Counts::default(),
        };
        let line = &mut self.line;
        match field {
            // handled when compiling
            Field::Options => Ok(()),
            Field::Origin => line.string(Some(ctx.log_origin().as_bytes())),
            Field::ClientIp => ip(line, ctx.log_address(Endpoint::Client)),
            Field::FrontendIp => ip(line, ctx.log_address(Endpoint::Frontend)),
            Field::BackendIp => ip(line, ctx.log_address(Endpoint::BackendSource)),
            Field::ServerIp => ip(line, ctx.log_address(Endpoint::Server)),
            Field::ClientPort | Field::FrontendPort => {
                let end = if field == Field::ClientPort {
                    Endpoint::Client
                } else {
                    Endpoint::Frontend
                };
                match ctx.log_address(end) {
                    None => line.bytes(b""),
                    Some(LogAddress::Ip(a)) => port(line, a.port()),
                    Some(LogAddress::Unix) => {
                        line.int(ctx.names().listener.map_or(0, |(_, id)| id))
                    }
                    Some(LogAddress::Unspecified) => port(line, 0),
                }
            }
            Field::BackendPort | Field::ServerPort => {
                let end = if field == Field::BackendPort {
                    Endpoint::BackendSource
                } else {
                    Endpoint::Server
                };
                match ctx.log_address(end) {
                    None => line.bytes(b""),
                    Some(LogAddress::Ip(a)) => port(line, a.port()),
                    Some(LogAddress::Unix | LogAddress::Unspecified) => port(line, 0),
                }
            }
            Field::Date
            | Field::RequestDate
            | Field::DateUtc
            | Field::RequestDateUtc
            | Field::DateLocal
            | Field::RequestDateLocal
            | Field::Timestamp
            | Field::Milliseconds
            | Field::HandshakeTime
            | Field::IdleTime
            | Field::RequestTime
            | Field::RequestEndTime
            | Field::QueueTime
            | Field::ConnectTime
            | Field::ResponseTime
            | Field::DataTime
            | Field::ActiveTime
            | Field::TotalTime
            | Field::UserTime => time_field(line, field, ctx),
            Field::Frontend => line.string(Some(ctx.log_frontend_name())),
            Field::FrontendTransport => {
                line.start_text()?;
                line.raw_string(ctx.log_frontend_name())?;
                if ctx.frontend_is_ssl() {
                    line.char(b'~')?;
                }
                Ok(())
            }
            Field::Backend => line.string(Some(ctx.backend_name())),
            Field::Server => line.string(Some(ctx.target_name().unwrap_or(b"<NOSRV>"))),
            Field::SslCipher => line.string(ctx.ssl_cipher()),
            Field::SslVersion => line.string(ctx.ssl_version()),
            Field::Status => line.int(ctx.status()),
            Field::BytesDown => {
                if ctx.logs_early() {
                    line.meta_char(b'+')?;
                }
                line.int(counts.bytes_from_server)
            }
            Field::BytesUp => line.int(counts.bytes_from_client),
            Field::ClientCookie => line.string(ctx.client_cookie()),
            Field::ServerCookie => line.string(ctx.server_cookie()),
            Field::TermState => line.raw_string(&ctx.termination()),
            Field::TermStateCookie => {
                let [cause, state] = ctx.termination();
                let [request, response] = ctx.cookie_state().unwrap_or(*b"--");
                line.raw_string(&[cause, state, request, response])
            }
            Field::ActiveConns => line.int(counts.connections),
            Field::FrontendConns => line.int(counts.frontend),
            Field::BackendConns => line.int(counts.backend),
            Field::ServerConns => line.int(counts.server),
            Field::Retries => {
                if counts.redispatched {
                    line.meta_char(b'+')?;
                }
                line.int(counts.retries)
            }
            Field::ServerQueue => line.int(counts.server_queue),
            Field::BackendQueue => line.int(counts.backend_queue),
            Field::RequestCaptures => self.captures(ctx.request_captures()),
            Field::RequestCaptureList => self.capture_list(ctx.request_captures()),
            Field::ResponseCaptures => self.captures(ctx.response_captures()),
            Field::ResponseCaptureList => self.capture_list(ctx.response_captures()),
            Field::Request => {
                line.start_text()?;
                let uri = ctx.request_line().unwrap_or(BADREQ);
                line.encode_string(uri, b'#', &URL_MAP)
            }
            Field::Method
            | Field::Path
            | Field::PathOnly
            | Field::Query
            | Field::Uri
            | Field::Version => {
                line.start_text()?;
                let part = self.request_part(field, ctx.request_line());
                self.line.encode_chunk(part, b'#', &URL_MAP)
            }
            Field::RequestCount => hex_int(line, i64::from(counts.request), 4),
            Field::LogCount => hex_int(line, i64::from(counts.logs), 4),
            Field::Hostname => line.string(Some(ctx.hostname())),
            Field::Pid => hex_int(line, ctx.pid(), 4),
            Field::UniqueId => {
                // Its format may run a script too.
                let id = ctx.log_unique_id().unwrap_or_default();
                self.overwritten();
                self.line.bytes(&id)
            }
        }
    }
}
