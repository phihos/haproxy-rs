//! The integrity tag of Retry packets (RFC 9001 5.8, RFC 9369 3.3.3).

use graviola::aead::AesGcm;
use rustls::quic::Version;

/// Key and nonce, the public values of `quic_tls-t.h`.
fn secrets(version: Version) -> (&'static [u8; 16], &'static [u8; 12]) {
    match version {
        Version::V1Draft => (
            b"\xcc\xce\x18\x7e\xd0\x9a\x09\xd0\x57\x28\x15\x5a\x6c\xb9\x6b\xe1",
            b"\xe5\x49\x30\xf9\x7f\x21\x36\xf0\x53\x0a\x8c\x1c",
        ),
        Version::V2 => (
            b"\x8f\xb4\xb0\x1b\x56\xac\x48\xe2\x60\xfb\xcb\xce\xad\x7c\xcc\x92",
            b"\xd8\x69\x69\xbc\x2d\x7c\x6d\x99\x90\xef\xb0\x4a",
        ),
        _ => (
            b"\xbe\x0c\x69\x0b\x9f\x66\x57\x5a\x1d\x76\x6b\x54\xe3\x68\xc8\x4e",
            b"\x46\x15\x99\xd3\x5d\x63\x2b\xf2\x23\x98\x25\xbb",
        ),
    }
}

/// The Retry pseudo-packet: the original Destination Connection ID with its
/// length in one byte, then the packet.
fn pseudo_packet(original_dcid: &[u8], retry: &[u8]) -> Option<Vec<u8>> {
    let length = u8::try_from(original_dcid.len()).ok()?;
    Some([&[length], original_dcid, retry].concat())
}

/// The tag to append to `retry`, a Retry packet without it. `None` when the
/// connection ID is longer than its length byte says.
pub fn retry_tag(version: Version, original_dcid: &[u8], retry: &[u8]) -> Option<[u8; 16]> {
    let (key, nonce) = secrets(version);
    let data = pseudo_packet(original_dcid, retry)?;
    let mut tag = [0; 16];
    AesGcm::new(key).encrypt(nonce, &data, &mut [], &mut tag);
    Some(tag)
}

/// Whether `packet`, a whole Retry packet, ends in the right tag.
pub fn retry_tag_is_valid(version: Version, original_dcid: &[u8], packet: &[u8]) -> bool {
    let Some((retry, tag)) = packet.split_last_chunk::<16>() else {
        return false;
    };
    let (key, nonce) = secrets(version);
    pseudo_packet(original_dcid, retry)
        .is_some_and(|data| AesGcm::new(key).decrypt(nonce, &data, &mut [], tag).is_ok())
}
