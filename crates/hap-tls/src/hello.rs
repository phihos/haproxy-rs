//! The plaintext messages of a handshake, taken from the bytes on the wire:
//! the ClientHello as `tune.ssl.capture-buffer-size` keeps it, and what the
//! ServerHello says that rustls does not.
//! C: ssl_sock.c: ssl_sock_parse_clienthello()

use xxhash_rust::xxh64::xxh64;

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const CLIENT_KEY_EXCHANGE: u8 = 16;

/// The random of a ServerHello which only asks for a second ClientHello.
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Gives `take` the plaintext handshake messages of the records in `bytes`,
/// each with its header, up to the first encrypted record.
fn messages(bytes: &[u8], take: &mut dyn FnMut(&[u8])) {
    let mut rest = bytes;
    let mut pending: Vec<u8> = Vec::new();
    let mut ciphered = false;
    while let Some((header, after)) = rest.split_first_chunk::<5>() {
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let Some((payload, after)) = after.split_at_checked(length) else {
            return;
        };
        rest = after;
        match header[0] {
            HANDSHAKE => pending.extend_from_slice(payload),
            // In TLS 1.3 it says nothing; in 1.2 what follows is encrypted,
            // where no second hello can be.
            CHANGE_CIPHER_SPEC => {
                ciphered = true;
                continue;
            }
            // Early data which is refused comes before the second hello.
            APPLICATION_DATA => continue,
            _ => return,
        }
        let mut at = 0;
        while let Some(head) = pending.get(at..at + 4) {
            let body =
                usize::from(head[1]) << 16 | usize::from(head[2]) << 8 | usize::from(head[3]);
            let Some(message) = pending.get(at..at + 4 + body) else {
                break;
            };
            // A server which asked for a second ClientHello answers that
            // after its `ChangeCipherSpec`.
            if !ciphered || matches!(message[0], CLIENT_HELLO | SERVER_HELLO) {
                take(message);
            }
            at += 4 + body;
        }
        pending.drain(..at);
    }
}

/// The last ClientHello the client sent in the clear.
pub fn client_hello(received: &[u8]) -> Option<Vec<u8>> {
    let mut found = None;
    messages(received, &mut |m| {
        if m[0] == CLIENT_HELLO {
            found = Some(m.to_vec());
        }
    });
    found
}

/// The first handshake message of the kind `kind`.
fn first(bytes: &[u8], kind: u8) -> Option<Vec<u8>> {
    let mut found = None;
    messages(bytes, &mut |m| {
        if m[0] == kind && found.is_none() {
            found = Some(m.to_vec());
        }
    });
    found
}

/// The ticket of a `NewSessionTicket` of TLS 1.2, which goes in the clear.
pub fn session_ticket(received: &[u8]) -> Option<Vec<u8>> {
    let message = first(received, NEW_SESSION_TICKET)?;
    // After the header, the lifetime and the ticket's length.
    let ticket = vector(message.get(8..)?, 2)?;
    (!ticket.is_empty()).then(|| ticket.to_vec())
}

/// The certificates of the `Certificate` message of TLS 1.2, which goes in
/// the clear, the sender's own first.
pub fn certificates(received: &[u8]) -> Vec<Vec<u8>> {
    let message = first(received, CERTIFICATE).unwrap_or_default();
    let mut list = message
        .get(4..)
        .and_then(|body| vector(body, 3))
        .unwrap_or_default();
    let mut found = Vec::new();
    while let Some(certificate) = vector(list, 3) {
        found.push(certificate.to_vec());
        list = &list[3 + certificate.len()..];
    }
    found
}

/// Whether a `ChangeCipherSpec` is among the records.
pub fn changed_cipher(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let Some((header, after)) = rest.split_first_chunk::<5>() {
        if header[0] == CHANGE_CIPHER_SPEC {
            return true;
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        rest = after.get(length..).unwrap_or_default();
    }
    false
}

/// What a ClientHello starts with: the version it names and its random.
pub fn client_random(hello: &[u8]) -> Option<[u8; 32]> {
    hello.get(6..38)?.try_into().ok()
}

/// Whether a ClientHello has `status_request` for OCSP.
pub fn asks_status(hello: &[u8]) -> bool {
    client_extension(hello, 5).is_some_and(|content| content.first() == Some(&1))
}

/// The content of the extension `kind` of a ClientHello.
pub fn client_extension(hello: &[u8], kind: u16) -> Option<&[u8]> {
    let mut rest = hello.get(38..)?;
    let mut skip = |width: usize| -> Option<()> {
        let length = rest.get(..width)?;
        let length = length.iter().fold(0, |n, &b| n << 8 | usize::from(b));
        rest = rest.get(width + length..)?;
        Some(())
    };
    skip(1)?;
    skip(2)?;
    skip(1)?;
    extension(rest, kind)
}

/// The schemes of `signature_algorithms_cert`, which rustls does not pass
/// on.
pub fn certificate_signatures(hello: &[u8]) -> Option<Vec<u16>> {
    let list = vector(client_extension(hello, 50)?, 2)?;
    let pairs = list.chunks_exact(2);
    Some(pairs.map(|p| u16::from_be_bytes([p[0], p[1]])).collect())
}

/// The first name of the `server_name` extension, as it was written.
pub fn server_name(hello: &[u8]) -> Option<Vec<u8>> {
    let content = client_extension(hello, 0)?;
    // The list's length, the kind and the length of the name.
    let length = usize::from(u16::from_be_bytes([*content.get(3)?, *content.get(4)?]));
    (content.get(2) == Some(&0)).then(|| content.get(5..5 + length).map(<[u8]>::to_vec))?
}

/// Whether the client offers TLS 1.3 (`supported_versions`).
pub fn offers_tls13(hello: &[u8]) -> bool {
    client_extension(hello, 43)
        .and_then(|list| vector(list, 1))
        .is_some_and(|list| list.chunks_exact(2).any(|v| v == [3, 4]))
}

/// Whether the client offers a version before TLS 1.3; one without
/// `supported_versions` does.
pub fn offers_below_tls13(hello: &[u8]) -> bool {
    client_extension(hello, 43)
        .and_then(|list| vector(list, 1))
        .is_none_or(|list| list.chunks_exact(2).any(|v| v == [3, 3]))
}

/// The shares of a ClientHello (`key_share`) with their groups, in its order.
pub fn shares(hello: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut rest = client_extension(hello, 51)
        .and_then(|list| vector(list, 2))
        .unwrap_or_default();
    std::iter::from_fn(move || {
        let (group, after) = rest.split_first_chunk::<2>()?;
        let share = vector(after, 2)?;
        rest = &after[2 + share.len()..];
        Some((u16::from_be_bytes(*group), share))
    })
}

/// The groups of which a ClientHello sends a share, in its order.
pub fn key_shares(hello: &[u8]) -> Vec<u16> {
    shares(hello).map(|(group, _)| group).collect()
}

/// The group of the `ServerKeyExchange` of TLS 1.2, if it names one.
pub fn exchange_group(sent: &[u8]) -> Option<u16> {
    let message = first(sent, SERVER_KEY_EXCHANGE)?;
    // The kind of the curve, `named_curve`, and its number.
    let [3, high, low] = *message.get(4..7)? else {
        return None;
    };
    Some(u16::from_be_bytes([high, low]))
}

/// The public value of an elliptic `ClientKeyExchange` of TLS 1.2.
pub fn exchanged(received: &[u8]) -> Option<Vec<u8>> {
    let message = first(received, CLIENT_KEY_EXCHANGE)?;
    vector(message.get(4..)?, 1).map(<[u8]>::to_vec)
}

/// What a ClientHello offers to take up a session by: its session id, the
/// ticket of TLS 1.2 and the identities of TLS 1.3.
pub fn offered_sessions(hello: &[u8]) -> Vec<&[u8]> {
    let mut offered = Vec::new();
    offered.extend(hello.get(38..).and_then(|rest| vector(rest, 1)));
    offered.extend(client_extension(hello, 35));
    let mut identities = client_extension(hello, 41)
        .and_then(|list| vector(list, 2))
        .unwrap_or_default();
    while let Some(identity) = vector(identities, 2) {
        offered.push(identity);
        // Its age follows.
        identities = identities.get(identity.len() + 6..).unwrap_or_default();
    }
    offered.retain(|o| !o.is_empty());
    offered
}

/// The `obfuscated_ticket_age` of the first identity of `pre_shared_key`.
pub fn ticket_age(hello: &[u8]) -> Option<u32> {
    let identities = vector(client_extension(hello, 41)?, 2)?;
    let after = vector(identities, 2)?.len() + 2;
    let age = identities.get(after..after + 4)?;
    Some(u32::from_be_bytes(age.try_into().ok()?))
}

/// What the ServerHello said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: Option<u16>,
    /// It has the `session_ticket` extension: a ticket follows.
    pub ticket: bool,
    /// It takes up the session offered, in TLS 1.3 (`pre_shared_key`).
    pub psk: bool,
    /// The version of the connection.
    pub version: u16,
    /// The protocol of ALPN, which TLS 1.3 does not say here.
    pub alpn: Option<Vec<u8>>,
}

/// The content of the extension `kind` in the list with its length at the
/// start of `from`.
fn extension(from: &[u8], kind: u16) -> Option<&[u8]> {
    let mut extensions = vector(from, 2)?;
    while let Some((head, rest)) = extensions.split_first_chunk::<4>() {
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if u16::from_be_bytes([head[0], head[1]]) == kind {
            return rest.get(..length);
        }
        extensions = rest.get(length..).unwrap_or_default();
    }
    None
}

/// The ServerHello among what was sent, not one asking to try again.
pub fn server_hello(sent: &[u8]) -> Option<ServerHello> {
    let mut found = None;
    messages(sent, &mut |m| {
        if m[0] != SERVER_HELLO || found.is_some() {
            return;
        }
        let Some(random) = m.get(6..38).and_then(|r| <[u8; 32]>::try_from(r).ok()) else {
            return;
        };
        if random == RETRY {
            return;
        }
        let session_id = m
            .get(38)
            .and_then(|&n| m.get(39..39 + usize::from(n)))
            .unwrap_or_default();
        let suite = m
            .get(39 + session_id.len()..)
            .and_then(|rest| rest.first_chunk())
            .map(|&s| u16::from_be_bytes(s));
        // After the suite and the compression method.
        let extensions = m.get(42 + session_id.len()..).unwrap_or_default();
        // The version chosen, else the one the message names.
        let version = extension(extensions, 43)
            .or_else(|| m.get(4..6))
            .and_then(|v| v.first_chunk())
            .map_or(0, |&v| u16::from_be_bytes(v));
        found = Some(ServerHello {
            random,
            session_id: session_id.to_vec(),
            suite,
            ticket: extension(extensions, 35).is_some(),
            psk: extension(extensions, 41).is_some(),
            version,
            // A list of one name.
            alpn: extension(extensions, 16)
                .and_then(|list| vector(list, 2))
                .and_then(|list| vector(list, 1))
                .map(<[u8]>::to_vec),
        });
    });
    found
}

/// `struct ssl_capture`: the lists of a ClientHello, cut to the capture
/// buffer in the order C fills it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capture {
    /// Of all of the cipher suites.
    pub ciphers_hash: u64,
    pub version: u16,
    pub ciphers: Vec<u8>,
    /// The identifiers of the extensions.
    pub extensions: Vec<u8>,
    pub curves: Vec<u8>,
    pub point_formats: Vec<u8>,
    pub supported_versions: Vec<u8>,
    pub signature_algorithms: Vec<u8>,
}

/// The lists found among the extensions.
#[derive(Default)]
struct Lists<'a> {
    curves: Option<&'a [u8]>,
    point_formats: Option<&'a [u8]>,
    supported_versions: Option<&'a [u8]>,
    signature_algorithms: Option<&'a [u8]>,
}

/// A vector with a length of `width` bytes at the start of `from`.
fn vector(from: &[u8], width: usize) -> Option<&[u8]> {
    let length = from.get(..width)?;
    let length = length.iter().fold(0, |n, &b| n << 8 | usize::from(b));
    from.get(width..width + length)
}

/// The capture of a ClientHello message with its header, with a buffer of
/// `size` bytes. `None` where C stores nothing.
pub fn capture(hello: &[u8], size: usize) -> Option<Capture> {
    let body = hello.get(4..)?;
    let version = u16::from_be_bytes(*body.first_chunk()?);
    // The version, the random and the session identifier.
    let mut rest = body.get(34..)?;
    rest = rest.get(1 + usize::from(*rest.first()?)..)?;
    let ciphers = vector(rest, 2)?;
    rest = &rest[2 + ciphers.len()..];
    let mut capture = Capture {
        ciphers_hash: xxh64(ciphers, 0),
        version,
        ciphers: ciphers[..ciphers.len().min(size)].to_vec(),
        ..Capture::default()
    };
    let _ = extensions(rest, size, &mut capture);
    Some(capture)
}

/// The part after the cipher suites; it ends early where the hello is broken,
/// keeping what it has.
fn extensions(rest: &[u8], size: usize, capture: &mut Capture) -> Option<()> {
    let rest = rest.get(1 + usize::from(*rest.first()?)..)?;
    let mut extensions = vector(rest, 2)?;
    let mut used = capture.ciphers.len();
    let mut lists = Lists::default();
    // One without content at the very end is not looked at.
    while extensions.len() > 4 {
        if size < used + 2 {
            break;
        }
        capture.extensions.extend_from_slice(&extensions[..2]);
        used += 2;
        let kind = u16::from_be_bytes([extensions[0], extensions[1]]);
        let content = vector(&extensions[2..], 2)?;
        extensions = &extensions[4 + content.len()..];
        match kind {
            10 => lists.curves = Some(vector(content, 2)?),
            11 => lists.point_formats = Some(vector(content, 1)?),
            13 => lists.signature_algorithms = Some(vector(content, 2)?),
            43 => lists.supported_versions = Some(vector(content, 1)?),
            _ => {}
        }
    }
    for (list, into) in [
        (lists.curves, &mut capture.curves),
        (lists.point_formats, &mut capture.point_formats),
        (lists.supported_versions, &mut capture.supported_versions),
        (
            lists.signature_algorithms,
            &mut capture.signature_algorithms,
        ),
    ] {
        if let Some(list) = list {
            let kept = list.len().min(size - used);
            into.extend_from_slice(&list[..kept]);
            used += kept;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// A hello with a session identifier, two suites and extensions.
    fn hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[1, 9, 0, 4, 0x13, 0x01, 0xc0, 0x2f, 1, 0]);
        let extensions = [
            &[0, 0, 0, 8, 0, 6, 0, 0, 3, b'a', b'.', b'B'][..],
            &[0, 10, 0, 4, 0, 2, 0, 29],
            &[0, 11, 0, 2, 1, 0],
            &[0, 43, 0, 3, 2, 3, 4],
            &[0, 23, 0, 0],
        ]
        .concat();
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![1, 0, 0, body.len() as u8];
        message.extend(body);
        message
    }

    #[test]
    fn a_hello_is_found_across_records() {
        let hello = hello();
        let wire = [record(22, &hello[..10]), record(22, &hello[10..])].concat();
        assert_eq!(client_hello(&wire), Some(hello.clone()));
        assert_eq!(client_random(&hello), Some([7; 32]));
        assert_eq!(server_name(&hello), Some(b"a.B".to_vec()));
        for end in 0..wire.len() {
            assert_eq!(client_hello(&wire[..end]), None);
        }
        // What follows a change of cipher counts only if it is a hello.
        let wire = [wire, record(20, &[1]), record(22, &[20, 0, 0, 0])].concat();
        assert_eq!(client_hello(&wire), Some(hello));
    }

    #[test]
    fn the_capture_is_cut_as_c_cuts_it() {
        let hello = hello();
        let all = capture(&hello, 1024).expect("capture");
        assert_eq!(all.ciphers, [0x13, 0x01, 0xc0, 0x2f]);
        // The empty extension at the end is left out.
        assert_eq!(all.extensions, [0, 0, 0, 10, 0, 11, 0, 43]);
        assert_eq!(all.curves, [0, 29]);
        assert_eq!(all.point_formats, [0]);
        assert_eq!(all.supported_versions, [3, 4]);
        assert!(all.signature_algorithms.is_empty());
        let one = capture(&hello, 1).expect("capture");
        assert_eq!(one.ciphers, [0x13]);
        assert!(one.extensions.is_empty() && one.curves.is_empty());
        assert_eq!(one.ciphers_hash, all.ciphers_hash);
        let some = capture(&hello, 13).expect("capture");
        assert_eq!(some.extensions, [0, 0, 0, 10, 0, 11, 0, 43]);
        assert_eq!(some.curves, [0]);
        assert!(some.point_formats.is_empty());
        for end in 0..hello.len() {
            let _ = capture(&hello[..end], 100);
            let _ = server_name(&hello[..end]);
        }
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = (body.len() as u32).to_be_bytes();
        [&[kind], &length[1..], body].concat()
    }

    #[test]
    fn what_a_server_says_of_tls_1_2() {
        let ticket = message(NEW_SESSION_TICKET, &[0, 0, 1, 0, 0, 2, 7, 8]);
        let chain = message(CERTIFICATE, &[0, 0, 9, 0, 0, 2, 1, 2, 0, 0, 1, 3]);
        let bytes = [record(HANDSHAKE, &chain), record(HANDSHAKE, &ticket)].concat();
        assert_eq!(certificates(&bytes), [vec![1, 2], vec![3]]);
        assert_eq!(session_ticket(&bytes), Some(vec![7, 8]));
        assert!(!changed_cipher(&bytes));
        assert!(changed_cipher(
            &[bytes, record(CHANGE_CIPHER_SPEC, &[1])].concat()
        ));
    }

    #[test]
    fn a_server_hello_after_change_cipher_spec_is_read() {
        // As after a request to send the ClientHello again.
        let mut body = vec![3, 3];
        body.extend_from_slice(&[5; 32]);
        body.extend_from_slice(&[0, 0x13, 0x01, 0, 0, 15]);
        body.extend_from_slice(&[0, 43, 0, 2, 3, 4, 0, 16, 0, 5, 0, 3, 2, b'h', b'2']);
        let bytes = [
            record(CHANGE_CIPHER_SPEC, &[1]),
            record(HANDSHAKE, &message(SERVER_HELLO, &body)),
        ]
        .concat();
        let hello = server_hello(&bytes).expect("hello");
        assert_eq!(hello.random, [5; 32]);
        assert_eq!(hello.version, 0x0304);
        assert_eq!(hello.alpn.as_deref(), Some(&b"h2"[..]));
        assert!(!hello.ticket);
    }
}
