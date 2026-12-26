//! Whether a signed request fits in the one buffer C builds it in, head and
//! message together. C: http_client.c: httpclient_req_gen()

use hap_http::message::{Block, Field, LineFlags, Message, RequestLine};
use hap_http::method::Method;
use hap_http::uri;

/// Whether `POST url` with the message `body` can be built in `capacity`.
pub(super) fn fits(url: &[u8], body: &[u8], capacity: usize) -> bool {
    let mut message = Message::new(capacity);
    let line = RequestLine {
        flags: LineFlags(LineFlags::VER_11),
        method: Method::Post,
        name: b"POST".to_vec(),
        uri: url.to_vec(),
        version: b"HTTP/1.1".to_vec(),
    };
    let length = body.len().to_string();
    let fields: [(&[u8], &[u8]); 5] = [
        (b"content-type", b"application/jose+json"),
        (b"host", uri::split(url).authority),
        (b"accept", b"*/*"),
        (b"user-agent", b"HAProxy"),
        (b"content-length", length.as_bytes()),
    ];
    let mut head = vec![Block::Request(line)];
    head.extend(fields.map(|(name, value)| {
        let field = Field {
            name: name.to_vec(),
            value: value.to_vec(),
        };
        Block::Header(field)
    }));
    head.push(Block::EndOfHeaders);
    head.into_iter().all(|block| message.push(block).is_ok())
        && message.push_data(body, false) == body.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_and_message_share_a_buffer() {
        let url = b"http://127.0.0.1:1/x";
        assert!(fits(url, &[b'a'; 1000], 16000));
        assert!(!fits(url, &[b'a'; 16000], 16000));
        assert!(!fits(&[b'a'; 9000], &[b'a'; 9000], 16000));
    }
}
