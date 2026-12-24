//! The responses the proxy makes itself: the default error messages and the
//! replies of `return` and `deny`. `errorfile` and `http-errors` plug in here.
//! C: http_ana.c: http_reply_to_htx, mux_h1.c: h1_send_error

use hap_config::proxy::http_rules::{Body, Reply};
use hap_http::error_file::Limits;
use hap_http::h1::{parse_raw_response, serialize};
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

/// The bytes sent for an error found before there is a stream: the default
/// message as it is, whatever the request was.
pub fn raw(status: u16, limits: Limits) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(message) = default_message(status, limits) {
        serialize::message(&message, None, &mut out);
    }
    out
}

/// The reply did not fit in a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

/// The response a `return` or `deny` rule asks for.
pub fn reply(
    reply: &Reply,
    context: &mut dyn LogContext,
    capacity: usize,
    limits: Limits,
) -> Result<Message, TooLarge> {
    if matches!(reply.body, Body::ErrorMessage) {
        return default_message(reply.status, limits).ok_or(TooLarge);
    }
    let body = match &reply.body {
        Body::Raw(body) => Some(body.clone()),
        Body::Format(format) => Some(format.render(context, limits.buffer_size)),
        _ => None,
    };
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
            version: b"HTTP/1.1".to_vec(),
            code,
            reason: status::reason(reply.status).as_bytes().to_vec(),
        }),
    )?;
    let header = |message: &mut Message, name: &[u8], value: Vec<u8>| {
        let field = Field {
            name: name.to_ascii_lowercase(),
            value,
        };
        message.push(Block::Header(field)).map_err(|_| TooLarge)
    };
    for (name, format) in &reply.headers {
        let value = format.render(context, limits.buffer_size);
        if !value.is_empty() {
            header(&mut message, name, value)?;
        }
    }
    let length = body.as_ref().map_or(0, Vec::len);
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
