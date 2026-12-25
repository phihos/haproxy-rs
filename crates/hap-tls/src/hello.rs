//! The plaintext messages of a handshake, taken from the bytes on the wire:
//! the ClientHello as `tune.ssl.capture-buffer-size` keeps it, and what the
//! ServerHello says that rustls does not.
//! C: ssl_sock.c: ssl_sock_parse_clienthello()

use xxhash_rust::xxh64::xxh64;

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;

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
            _ => return,
        }
        let mut at = 0;
        while let Some(head) = pending.get(at..at + 4) {
            let body =
                usize::from(head[1]) << 16 | usize::from(head[2]) << 8 | usize::from(head[3]);
            let Some(message) = pending.get(at..at + 4 + body) else {
                break;
            };
            if !ciphered || message[0] == CLIENT_HELLO {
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

/// What a ClientHello starts with: the version it names and its random.
pub fn client_random(hello: &[u8]) -> Option<[u8; 32]> {
    hello.get(6..38)?.try_into().ok()
}

/// The first name of the `server_name` extension, as it was written.
pub fn server_name(hello: &[u8]) -> Option<Vec<u8>> {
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
    let mut extensions = rest.get(2..)?;
    while let Some((head, after)) = extensions.split_first_chunk::<4>() {
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let (content, after) = after.split_at_checked(length)?;
        extensions = after;
        if head[..2] == [0, 0] {
            // The list's length, the kind and the length of the name.
            let length = usize::from(u16::from_be_bytes([*content.get(3)?, *content.get(4)?]));
            return (content.get(2) == Some(&0))
                .then(|| content.get(5..5 + length).map(<[u8]>::to_vec))?;
        }
    }
    None
}

/// Whether the extension `kind` is in the list with its length at the start
/// of `from`.
fn has_extension(from: &[u8], kind: u16) -> bool {
    let mut extensions = vector(from, 2).unwrap_or_default();
    while let Some((head, rest)) = extensions.split_first_chunk::<4>() {
        if u16::from_be_bytes([head[0], head[1]]) == kind {
            return true;
        }
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        extensions = rest.get(length..).unwrap_or_default();
    }
    false
}

/// What the ServerHello said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: Option<u16>,
    /// It has the `session_ticket` extension: a ticket follows.
    pub ticket: bool,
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
        found = Some(ServerHello {
            random,
            session_id: session_id.to_vec(),
            suite,
            // After the suite and the compression method.
            ticket: m
                .get(42 + session_id.len()..)
                .is_some_and(|rest| has_extension(rest, 35)),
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
}
