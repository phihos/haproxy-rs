//! The HTTP fetches work on the bytes of a `mode tcp` request too: the head is
//! parsed as soon as all of it is there.
//! C: http_fetch.c: smp_prefetch_htx

use hap_http::h1::{Parser, Violations};
use hap_http::message::{Block, Message};

use super::pipe::Side;
use crate::stream::Stream;

/// What the HTTP fetches find.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Head {
    /// Not all of it has come, so they wait.
    #[default]
    Partial,
    /// `stream.request` holds it.
    Parsed,
    /// What has come is no request.
    Invalid,
}

/// Looks at what the client of `stream` has sent so far and leaves the head
/// of the request, without any payload, in `stream.request`.
pub fn request(stream: &mut Stream<'_>) {
    let Some(pipe) = &stream.pipe else {
        return;
    };
    let data = pipe.received(Side::Client);
    if data.len() == stream.head_seen {
        return;
    }
    stream.head_seen = data.len();
    // A full buffer has all it will get.
    let full = pipe.full(Side::Client);
    let mut data = data.to_vec();
    let capacity = stream.shared.message_capacity();
    let mut message = Message::new(capacity);
    // Any version is taken here: checking it is the mux's business.
    let mut options = stream.shared.client_parser;
    options.accept = Violations::VERSION_STRING;
    let mut parser = Parser::request(options);
    let parsed = parser.parse(&mut data, &mut message, stream.shared.payload_limit());
    let mut head = Message::new(capacity);
    stream.head = match parsed {
        Ok(_) if message.request_line().is_some() => {
            while let Some(block) = message.pop_front() {
                let last = block == Block::EndOfHeaders;
                if head.push(block).is_err() || last {
                    break;
                }
            }
            Head::Parsed
        }
        Ok(_) if !full => Head::Partial,
        _ => Head::Invalid,
    };
    stream.request = head;
}
