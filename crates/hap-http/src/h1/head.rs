//! What the headers of a message mean: framing, `Host` against the request
//! target, hardening removals.
//! C: h1.c: h1_headers_to_hdr_list (the full pass)

use super::framing::{parse_connection, parse_transfer_encoding, parse_upgrade};
use super::options::{Hardening, Violations};
use super::scan::{Context, Invalid, StartLine};
use super::state::{MsgFlags, State};
use crate::chars::{is_lws, is_token, trim_lws};
use crate::header::{LengthCheck, parse_content_length};
use crate::message::{Kept, Text};
use crate::method::Method;
use crate::uri::{self, Form};
use std::ops::Range;

/// A header as received, after cleaning: where its parts are in the input.
#[derive(Debug, Clone)]
pub(super) struct RawField {
    /// Empty for the `Host` which the request target gives.
    name: Range<usize>,
    pub value: Range<usize>,
    /// The `upgrade` of this `Connection` is to be left out.
    pub without_upgrade: bool,
}

impl RawField {
    pub fn name<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        if self.name.is_empty() {
            b"host"
        } else {
            &buf[self.name.clone()]
        }
    }

    /// Where the name is in the input; empty for a made-up `Host`.
    pub fn name_at(&self) -> Range<usize> {
        self.name.clone()
    }

    /// The field as texts of the copy of the head.
    #[inline]
    pub fn texts(&self, kept: &Kept) -> (Text, Text) {
        let name = if self.name.is_empty() {
            Text::from(b"host")
        } else {
            kept.text(self.name.clone())
        };
        (name, kept.text(self.value.clone()))
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct Head {
    pub line: StartLine,
    pub fields: Vec<RawField>,
    /// Where the last field ends in the input.
    pub end: usize,
    host: Option<usize>,
}

impl Head {
    fn has_room(&self, ctx: &Context, state: State, position: usize) -> Result<(), Invalid> {
        // the end of headers takes a slot too
        if self.fields.len() >= ctx.options.max_headers {
            return Err(Invalid { state, position });
        }
        Ok(())
    }

    /// Takes one complete header line; `next` is the start of the following one.
    pub fn field(
        &mut self,
        ctx: &mut Context,
        buf: &mut [u8],
        name: Range<usize>,
        value: Range<usize>,
        next: usize,
    ) -> Result<(), Invalid> {
        let start = value.start
            + buf[value.clone()]
                .iter()
                .take_while(|&&c| is_lws(c))
                .count();
        let mut value = start..start + trim_lws(&buf[start..value.end]).len();
        self.has_room(ctx, State::HdrL2Lws, next)?;

        let trailers = ctx.flags.has(MsgFlags::HDRS_ONLY);
        let n = &buf[name.clone()];
        let bad_value = |position| Invalid {
            state: State::HdrL2Lws,
            position,
        };

        // names with forbidden characters are dropped
        if ctx.captured.is_some() && !n.iter().all(|&c| is_token(c)) {
            return Ok(());
        }
        let underscore = if trailers {
            (Hardening::REJ_USCORE_TLR_NAM, Hardening::DEL_USCORE_TLR_NAM)
        } else {
            (Hardening::REJ_USCORE_HDR_NAM, Hardening::DEL_USCORE_HDR_NAM)
        };
        if ctx.found.has(Hardening::REJ_USCORE_HDR_NAM)
            && n.contains(&b'_')
            && ctx.harden(underscore.1)
        {
            return Ok(());
        }
        let unregistered = if trailers {
            Hardening::DEL_UNREG_TLR
        } else {
            Hardening::DEL_UNREG_HDR
        };
        if ctx.options.hardening.has(unregistered)
            && matches!(n, [b'x' | b'X', b'-', ..])
            && ctx.harden(unregistered)
        {
            return Ok(());
        }

        if n.eq_ignore_ascii_case(b"transfer-encoding") {
            if let Err(bad) = parse_transfer_encoding(&mut ctx.flags, &buf[value.clone()]) {
                // only a response may get away with it
                let accepted = !bad.fatal
                    && ctx.flags.has(MsgFlags::RESP)
                    && ctx.tolerate(Violations::TRANSFER_ENCODING, next);
                if !accepted {
                    return Err(bad_value(value.start));
                }
            }
        } else if n.eq_ignore_ascii_case(b"content-length") {
            let previous = ctx.flags.has(MsgFlags::CLEN).then_some(ctx.body_len);
            let digits = &buf[value.clone()];
            let harden = |check| {
                ctx.harden(match check {
                    LengthCheck::LeadingZero => Hardening::REJ_CL_LEAD_ZERO,
                    LengthCheck::Duplicate => Hardening::REJ_CL_DUP,
                })
            };
            let (length, keep) = match parse_content_length(digits, previous, harden) {
                Ok(parsed) => parsed,
                Err(bad) => return Err(bad_value(value.start + bad.at)),
            };
            if previous.is_some() {
                return Ok(());
            }
            value = value.start + keep.start..value.start + keep.end;
            ctx.flags.set(MsgFlags::CLEN);
            ctx.body_len = length;
            ctx.curr_len = length;
        } else if n.eq_ignore_ascii_case(b"connection") {
            value.end = value.start + parse_connection(&mut ctx.flags, &mut buf[value.clone()]);
            if value.is_empty() {
                return Ok(());
            }
        } else if n.eq_ignore_ascii_case(b"upgrade") {
            let mut flags = ctx.flags;
            value.end =
                value.start + parse_upgrade(&mut flags, &mut buf[value.clone()], |h| ctx.harden(h));
            ctx.flags = flags;
            if value.is_empty() {
                return Ok(());
            }
        } else if !ctx.flags.has(MsgFlags::RESP) && n.eq_ignore_ascii_case(b"host") {
            let v = &buf[value.clone()];
            match self.host {
                None => {
                    self.host = Some(self.fields.len());
                    if uri::authority_has_forbidden_char(v) {
                        return Err(bad_value(value.start));
                    }
                }
                Some(first) => {
                    if !v.eq_ignore_ascii_case(&buf[self.fields[first].value.clone()])
                        || ctx.harden(Hardening::REJ_DUP_HOST_HDR)
                    {
                        return Err(bad_value(value.start));
                    }
                    return Ok(());
                }
            }
        }

        self.expect_fields();
        self.end = self.end.max(value.end);
        self.fields.push(RawField {
            name,
            value,
            without_upgrade: false,
        });
        Ok(())
    }

    /// Room for the headers of a browser at once: a table which starts at
    /// four moves twice. No more than `malloc` keeps at hand for each thread.
    fn expect_fields(&mut self) {
        const AT_HAND: usize = 1024;
        if self.fields.capacity() == 0 {
            self.fields.reserve_exact(AT_HAND / size_of::<RawField>());
        }
    }

    pub fn end_of_headers(&self, ctx: &Context, position: usize) -> Result<(), Invalid> {
        self.has_room(ctx, State::LastLf, position)
    }

    fn remove(&mut self, buf: &[u8], name: &[u8]) {
        self.fields
            .retain(|f| !f.name(buf).eq_ignore_ascii_case(name));
    }

    /// The checks that need the whole head. `label` is the state reported by
    /// those that C does not give one of their own.
    pub fn finish(
        &mut self,
        ctx: &mut Context,
        buf: &[u8],
        label: State,
        end: usize,
    ) -> Result<(), Invalid> {
        if !ctx.flags.has(MsgFlags::HDRS_ONLY | MsgFlags::RESP) {
            self.check_target(ctx, buf, label, end)?;
        }
        if ctx.flags.has(MsgFlags::XFER_ENC) {
            // C has moved on to the body state by then
            let error = Invalid {
                state: State::Data,
                position: end,
            };
            if ctx.flags.has(MsgFlags::CLEN) {
                if ctx.harden(Hardening::REJ_CL_TE) {
                    return Err(error);
                }
                // T-E with C-L: close and drop the C-L
                if !ctx.options.keep_alive_on_te_with_cl {
                    ctx.flags.set(MsgFlags::CONN_CLO);
                }
                ctx.flags.clear(MsgFlags::CLEN);
                ctx.body_len = 0;
                ctx.curr_len = 0;
                self.remove(buf, b"content-length");
            } else if !ctx.flags.has(MsgFlags::VER_11) {
                ctx.flags.set(MsgFlags::CONN_CLO);
            }
            // a request must end with chunked
            if !ctx.flags.has(MsgFlags::CHNK | MsgFlags::RESP) {
                return Err(error);
            }
        }
        Ok(())
    }

    /// The request target, and `Host` against it.
    fn check_target(
        &mut self,
        ctx: &mut Context,
        buf: &[u8],
        label: State,
        end: usize,
    ) -> Result<(), Invalid> {
        let method_name = &buf[self.line.first.clone()];
        let method = Method::from_bytes(method_name);
        let target = &buf[self.line.second.clone()];
        let at = self.line.second.start;
        let unset = Invalid {
            state: label,
            position: at,
        };
        match Form::of(target) {
            // "PRI * HTTP/2.0" must pass
            Form::Asterisk => {
                if !matches!(method, Method::Other | Method::Options) || target.len() != 1 {
                    return Err(unset);
                }
                Ok(())
            }
            Form::AbsolutePath => {
                if method == Method::Connect {
                    return Err(unset);
                }
                Ok(())
            }
            Form::Empty => Err(unset),
            Form::AbsoluteOrAuthority => {
                self.check_authority(ctx, buf, method, at..at + target.len(), label, end)
            }
        }
    }

    fn check_authority(
        &mut self,
        ctx: &mut Context,
        buf: &[u8],
        method: Method,
        target: Range<usize>,
        label: State,
        end: usize,
    ) -> Result<(), Invalid> {
        let at = target.start;
        let target = &buf[target];
        // accepts a violation or fails at `position`
        let tolerate = |ctx: &mut Context, violation, position| {
            if ctx.tolerate(violation, position) {
                Ok(())
            } else {
                Err(Invalid {
                    state: State::LastLf,
                    position,
                })
            }
        };
        let unset = Invalid {
            state: label,
            position: at,
        };
        let parts = uri::split(target);
        let (scheme, authority) = (parts.scheme, parts.authority);
        let bad_authority = uri::authority_has_forbidden_char(authority);
        if bad_authority {
            tolerate(ctx, Violations::AUTHORITY_UNPARSABLE, at)?;
        }
        let mut valid = true;
        match scheme {
            None => {
                if method != Method::Connect {
                    return Err(unset);
                }
                let mut fault = None;
                match check_connect_authority(authority, self.host_value(buf)) {
                    // the default port is dropped even if the target is refused below
                    Ok(cut) => {
                        if let (Some(len), Some(i)) = (cut, self.host) {
                            let value = &mut self.fields[i].value;
                            value.end = value.end.min(value.start + len);
                        }
                        // nothing but the authority may be there, the target
                        // is forwarded as is
                        if parts.authority_at != 0 || authority.len() != target.len() {
                            fault = Some(ConnectFault::Authority);
                        }
                    }
                    Err(f) => fault = Some(f),
                }
                if let Some(fault) = fault {
                    let position = match (fault, self.host) {
                        (ConnectFault::Host, Some(i)) => self.fields[i].value.start,
                        _ => at,
                    };
                    tolerate(ctx, Violations::CONNECT_AUTHORITY, position)?;
                    valid = false;
                }
            }
            Some(scheme) => {
                if method == Method::Connect {
                    return Err(unset);
                }
                // an http(s) URI needs a host
                if uri::split_host_port(authority).0.is_empty()
                    && (scheme.eq_ignore_ascii_case(b"http://")
                        || scheme.eq_ignore_ascii_case(b"https://"))
                {
                    tolerate(ctx, Violations::AUTHORITY_EMPTY_HOST, at)?;
                }
                if let Some(i) = self.host {
                    let at = self.fields[i].value.start;
                    let host = &buf[self.fields[i].value.clone()];
                    if !authority.eq_ignore_ascii_case(host)
                        && !same_host_but_default_port(scheme, authority, host)
                    {
                        tolerate(ctx, Violations::AUTHORITY_HOST_MISMATCH, at)?;
                        valid = false;
                    }
                }
            }
        }
        // without a Host header the authority of the target is the host
        if valid && self.host.is_none() && !authority.is_empty() && !bad_authority {
            // the end of headers already has its slot
            if self.fields.len() + 1 >= ctx.options.max_headers {
                return Err(Invalid {
                    state: State::LastLf,
                    position: end,
                });
            }
            let (host, port) = uri::split_host_port(authority);
            let value = match port {
                Some(port) if uri::is_default_port(scheme, port) => host,
                _ => authority,
            };
            self.host = Some(self.fields.len());
            self.expect_fields();
            // the value is the start of the authority
            let from = at + parts.authority_at;
            self.fields.push(RawField {
                name: 0..0,
                value: from..from + value.len(),
                without_upgrade: false,
            });
        }
        Ok(())
    }

    fn host_value<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> {
        self.host.map(|i| &buf[self.fields[i].value.clone()])
    }
}

#[derive(Debug, Clone, Copy)]
enum ConnectFault {
    Authority,
    Host,
}

/// Checks the target of a CONNECT against `Host`. Returns the length the header
/// value must be cut to when its default port is removed.
/// C: h1_validate_connect_authority
fn check_connect_authority(
    authority: &[u8],
    host: Option<&[u8]>,
) -> Result<Option<usize>, ConnectFault> {
    let (uri_host, Some(uri_port)) = uri::split_host_port(authority) else {
        return Err(ConnectFault::Authority);
    };
    if uri_port.is_empty() || uri_host.is_empty() {
        return Err(ConnectFault::Authority);
    }
    let Some(value) = host else {
        return Ok(None);
    };
    let (name, port) = uri::split_host_port(value);
    match port {
        Some(port) if !port.is_empty() => {
            if !name.eq_ignore_ascii_case(uri_host) || port != uri_port {
                return Err(ConnectFault::Host);
            }
            Ok(uri::is_default_port(None, uri_port).then_some(name.len()))
        }
        _ => {
            if !uri::is_default_port(None, uri_port) || !name.eq_ignore_ascii_case(uri_host) {
                return Err(ConnectFault::Host);
            }
            Ok(None)
        }
    }
}

/// Whether authority and `Host` differ only by a default port on one side.
/// C: h1_validate_mismatch_authority
fn same_host_but_default_port(scheme: &[u8], authority: &[u8], host: &[u8]) -> bool {
    let (uri_host, uri_port) = uri::split_host_port(authority);
    let (name, port) = uri::split_host_port(host);
    let is_default = |p: Option<&[u8]>| p.is_none_or(|p| uri::is_default_port(Some(scheme), p));
    (uri_port.is_some() || port.is_some())
        && is_default(uri_port)
        && is_default(port)
        && uri_host.eq_ignore_ascii_case(name)
}
