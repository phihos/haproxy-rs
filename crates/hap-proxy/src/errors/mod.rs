//! The responses the proxy makes itself: its error messages, those of
//! `errorfile` and `http-errors` among them, and the replies of `return` and
//! `deny`.
//! C: http_ana.c: http_reply_to_htx, mux_h1.c: h1_send_error

use std::borrow::Cow;

use hap_config::proxy::Proxy;
use hap_config::proxy::http_rules::{Body, Reply};
use hap_config::sections::http_errors::HttpErrors;
use hap_http::error_file::Limits;
use hap_http::h1::parse_raw_response;
use hap_http::h1::serialize::{self, CaseMap};
use hap_http::message::Text;
use hap_http::message::{Block, Field, LineFlags, Message, StatusLine};
use hap_http::status;
use hap_sample::logformat::LogContext;

/// The default error message of `status` as a message.
pub fn default_message(status: u16, limits: Limits) -> Option<Message> {
    parse_raw_response(
        status::error_message(status),
        limits.buffer_size,
        limits.max_headers,
    )
    .ok()
}

/// The bytes sent for an error found before there is a stream: the frontend's
/// `errorfile` or else the default message, as it is, whatever the request was
/// (`h1_send_error`).
pub fn raw(status: u16, frontend: &Proxy, limits: Limits, case: Option<&CaseMap>) -> Vec<u8> {
    let mut out = Vec::new();
    let own = match own_reply(frontend, status).map(|reply| &reply.body) {
        Some(Body::ErrorFile(message)) => Some(Message::clone(message)),
        _ => default_message(status, limits),
    };
    if let Some(message) = own {
        serialize::message(&message, case, &mut out);
    }
    out
}

/// What `errorfile` and its relatives give `proxy` for `status`.
fn own_reply(proxy: &Proxy, status: u16) -> Option<&Reply> {
    proxy.errors.replies[status::error_index(status)].as_deref()
}

/// The reply did not fit in a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

/// What replies are made from.
pub struct Sources<'a> {
    pub http_errors: &'a HttpErrors,
    pub backend: &'a Proxy,
    pub frontend: &'a Proxy,
    pub capacity: usize,
    pub limits: Limits,
}

impl Sources<'_> {
    /// The error message of `status`: the backend's, the frontend's, or the
    /// built-in one (`http_error_message`).
    pub fn error_message(
        &self,
        status: u16,
        context: &mut dyn LogContext,
    ) -> Result<Message, TooLarge> {
        let own = own_reply(self.backend, status).or_else(|| own_reply(self.frontend, status));
        match own {
            Some(reply) if !matches!(reply.body, Body::ErrorMessage) => self.reply(reply, context),
            _ => default_message(status, self.limits).ok_or(TooLarge),
        }
    }

    /// The response a `return` or `deny` rule asks for
    /// (`http_reply_to_htx`).
    pub fn reply(&self, reply: &Reply, context: &mut dyn LogContext) -> Result<Message, TooLarge> {
        let body = match &reply.body {
            Body::ErrorMessage => return self.error_message(reply.status, context),
            Body::ErrorFile(message) => return Ok(Message::clone(message)),
            Body::ErrorFiles(name) => {
                let section = self.http_errors.iter().find(|s| s.name == *name);
                let index = status::error_index(reply.status);
                if let Some(found) = section.and_then(|s| s.replies[index].as_deref()) {
                    return self.reply(found, context);
                }
                // A status the section does not have gets no payload.
                None
            }
            Body::Raw(body) => Some(Cow::Borrowed(body.as_slice())),
            Body::Format(format) => {
                Some(Cow::Owned(format.render(context, self.limits.buffer_size)))
            }
            _ => None,
        };
        build(reply, body, context, self.capacity, self.limits)
    }
}

fn build(
    reply: &Reply,
    body: Option<Cow<'_, [u8]>>,
    context: &mut dyn LogContext,
    capacity: usize,
    limits: Limits,
) -> Result<Message, TooLarge> {
    let body = body.filter(|b| !b.is_empty());
    let mut flags = LineFlags::IS_RESP | LineFlags::VER_11 | LineFlags::XFER_LEN | LineFlags::CLEN;
    if body.is_none() {
        flags |= LineFlags::BODYLESS;
    }
    let mut message = Message::new(capacity);
    let code = reply.status.to_string().into_bytes();
    let push = |message: &mut Message, block| message.push(block).map_err(|_| TooLarge);
    push(
        &mut message,
        Block::Response(StatusLine {
            flags: LineFlags(flags),
            status: reply.status,
            version: b"HTTP/1.1".into(),
            code: code.into(),
            reason: status::reason(reply.status).as_bytes().into(),
        }),
    )?;
    let header = |message: &mut Message, name: &[u8], value: Vec<u8>| {
        let field = Field {
            name: Text::lowercased(name),
            value: value.into(),
        };
        message.push(Block::Header(field)).map_err(|_| TooLarge)
    };
    for (name, format) in &reply.headers {
        let value = format.render(context, limits.buffer_size);
        if !value.is_empty() {
            header(&mut message, name, value)?;
        }
    }
    let length = body.as_ref().map_or(0, |b| b.len());
    header(
        &mut message,
        b"content-length",
        length.to_string().into_bytes(),
    )?;
    if body.is_some()
        && let Some(content_type) = &reply.content_type
    {
        header(&mut message, b"content-type", content_type.clone())?;
    }
    push(&mut message, Block::EndOfHeaders)?;
    if let Some(body) = body
        && message.push_data(&body, false) != body.len()
    {
        return Err(TooLarge);
    }
    message.set_eom();
    Ok(message)
}
