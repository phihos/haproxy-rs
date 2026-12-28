//! The tokens a server gives a client: in Retry packets (`quic_retry.c`) and
//! in NEW_TOKEN frames (`quic_token.c`). Both are sealed with AES-128-GCM
//! under a key derived from the cluster secret and a random salt which ends the
//! token.
//!
//! The time is the wall clock in seconds, truncated to 32 bits.

use std::net::{IpAddr, SocketAddr};

use graviola::aead::AesGcm;

use crate::cid::{self, Cid};
use crate::{ClusterSecret, Version};

/// The first byte of the token of a Retry packet.
pub const RETRY: u8 = 0x9c;
/// The first byte of the token of a NEW_TOKEN frame.
pub const NEW: u8 = 0xb7;

/// Seconds a Retry token is valid, before and after its own time.
pub const RETRY_LIFETIME: u32 = 10;
/// Seconds a NEW_TOKEN token is valid.
pub const NEW_LIFETIME: u32 = 7 * 24 * 3600;

const TAG: usize = 16;
const SALT: usize = 16;
const TIME: usize = 4;
/// The length of a NEW_TOKEN token.
pub const NEW_LENGTH: usize = 1 + TIME + TAG + SALT;
const RETRY_MIN: usize = 2 + cid::MIN_ORIGINAL_LENGTH + TIME + TAG + SALT;
const RETRY_MAX: usize = 2 + cid::MAX_LENGTH + TIME + TAG + SALT;

fn cipher(secret: &ClusterSecret, salt: &[u8], labels: [&[u8]; 2]) -> (AesGcm, [u8; 12]) {
    let [key, iv] = labels;
    let key: [u8; 16] = secret.derive(salt, key);
    (AesGcm::new(&key), secret.derive(salt, iv))
}

const RETRY_LABELS: [&[u8]; 2] = [b"retry token key", b"retry token iv"];
const NEW_LABELS: [&[u8]; 2] = [b"token key", b"token iv"];

fn address(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// What a Retry token is bound to besides the secret: the version, the client's
/// address and port, and the Source Connection ID of its packets.
fn retry_aad(version: Version, client: SocketAddr, scid: &[u8]) -> Vec<u8> {
    let mut aad = version.wire().to_be_bytes().to_vec();
    aad.extend_from_slice(&client.port().to_be_bytes());
    aad.extend_from_slice(&address(client.ip()));
    aad.extend_from_slice(scid);
    aad
}

/// Seals `text` behind the format byte and appends tag and salt.
fn seal(
    format: u8,
    mut text: Vec<u8>,
    aad: &[u8],
    secret: &ClusterSecret,
    labels: [&[u8]; 2],
    salt: [u8; SALT],
) -> Vec<u8> {
    let (cipher, iv) = cipher(secret, &salt, labels);
    let mut tag = [0; TAG];
    cipher.encrypt(&iv, aad, &mut text, &mut tag);
    [&[format][..], &text, &tag, &salt].concat()
}

/// Opens what [`seal`] made; the format byte has been looked at.
fn open(token: &[u8], aad: &[u8], secret: &ClusterSecret, labels: [&[u8]; 2]) -> Option<Vec<u8>> {
    let sealed = token.get(1..)?;
    let (sealed, salt) = sealed.split_last_chunk::<SALT>()?;
    let (text, tag) = sealed.split_last_chunk::<TAG>()?;
    let (cipher, iv) = cipher(secret, salt, labels);
    let mut text = text.to_vec();
    cipher.decrypt(&iv, aad, &mut text, tag).ok()?;
    Some(text)
}

/// The token of a Retry packet (`quic_generate_retry_token()`): `original` is
/// the Destination Connection ID of the client's Initial packet and `scid` its
/// Source Connection ID.
pub fn retry_token(
    secret: &ClusterSecret,
    version: Version,
    original: &Cid,
    scid: &Cid,
    client: SocketAddr,
    now: u32,
    salt: [u8; SALT],
) -> Vec<u8> {
    let mut text = vec![original.len() as u8];
    text.extend_from_slice(original);
    text.extend_from_slice(&now.to_be_bytes());
    let aad = retry_aad(version, client, scid);
    seal(RETRY, text, &aad, secret, RETRY_LABELS, salt)
}

/// The original Destination Connection ID of a valid Retry token
/// (`quic_retry_token_check()`). `version` and `scid` are those of the packet
/// which carries it.
pub fn check_retry_token(
    secret: &ClusterSecret,
    token: &[u8],
    version: Version,
    scid: &Cid,
    client: SocketAddr,
    now: u32,
) -> Result<Cid, TokenError> {
    if token.first() != Some(&RETRY) || !(RETRY_MIN..=RETRY_MAX).contains(&token.len()) {
        return Err(TokenError::RetryLength);
    }
    let aad = retry_aad(version, client, scid);
    let text = open(token, &aad, secret, RETRY_LABELS).ok_or(TokenError::RetryDecrypt)?;
    let mut rest = &text[..];
    let length = crate::varint::get(&mut rest).and_then(|l| usize::try_from(l).ok());
    let length = length
        .filter(|l| (cid::MIN_ORIGINAL_LENGTH..=cid::MAX_LENGTH).contains(l))
        .ok_or(TokenError::RetryContent)?;
    let parts = rest.split_at_checked(length).and_then(|(original, rest)| {
        let time = u32::from_be_bytes(*rest.first_chunk::<TIME>()?);
        Some((Cid::new(original)?, time))
    });
    let (original, time) = parts.ok_or(TokenError::RetryContent)?;
    // Either side of now: the maker's clock may be ahead of ours.
    if now.wrapping_sub(time) > RETRY_LIFETIME && time.wrapping_sub(now) > RETRY_LIFETIME {
        return Err(TokenError::RetryExpired);
    }
    Ok(original)
}

/// The token of a NEW_TOKEN frame for a client at `client`
/// (`quic_generate_token()`); its port does not count.
pub fn new_token(secret: &ClusterSecret, client: IpAddr, now: u32, salt: [u8; SALT]) -> Vec<u8> {
    let text = now.to_be_bytes().to_vec();
    seal(NEW, text, &address(client), secret, NEW_LABELS, salt)
}

/// `quic_token_check()`.
pub fn check_new_token(
    secret: &ClusterSecret,
    token: &[u8],
    client: IpAddr,
    now: u32,
) -> Result<(), TokenError> {
    if token.first() != Some(&NEW) || token.len() != NEW_LENGTH {
        return Err(TokenError::NewLength);
    }
    let time = open(token, &address(client), secret, NEW_LABELS)
        .and_then(|text| text.first_chunk().copied())
        .ok_or(TokenError::NewDecrypt)?;
    if now.wrapping_sub(u32::from_be_bytes(time)) > NEW_LIFETIME {
        return Err(TokenError::NewExpired);
    }
    Ok(())
}

/// Why a token is not taken, for the traces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenError {
    RetryLength,
    RetryDecrypt,
    /// What it holds is no connection ID and time.
    RetryContent,
    RetryExpired,
    NewLength,
    NewDecrypt,
    NewExpired,
}

/// What to do with an Initial packet which has a token
/// (`quic_token_validate()`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Validation {
    /// A Retry token: the address is validated, this is the ID the client
    /// chose first.
    Retry(Cid),
    /// A token of an earlier connection.
    New,
    /// An invalid NEW_TOKEN token: answer with a Retry packet.
    SendRetry,
    /// Anything else: drop the datagram.
    Drop,
}

/// Looks at the token of an Initial packet for an unknown connection.
pub fn validate(
    secret: &ClusterSecret,
    token: &[u8],
    version: Version,
    scid: &Cid,
    client: SocketAddr,
    now: u32,
) -> (Validation, Option<TokenError>) {
    match token.first() {
        Some(&RETRY) => match check_retry_token(secret, token, version, scid, client, now) {
            Ok(original) => (Validation::Retry(original), None),
            Err(why) => (Validation::Drop, Some(why)),
        },
        Some(&NEW) => match check_new_token(secret, token, client.ip(), now) {
            Ok(()) => (Validation::New, None),
            Err(why) => (Validation::SendRetry, Some(why)),
        },
        _ => (Validation::Drop, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_tokens_are_bound_to_the_client() {
        let secret = ClusterSecret::from_configured(b"secret");
        let original = Cid::new(&[3; 9]).unwrap();
        let scid = Cid::new(&[4; 4]).unwrap();
        let client: SocketAddr = "[2001:db8::1]:1000".parse().unwrap();
        let token = retry_token(&secret, Version::V1, &original, &scid, client, 100, [5; 16]);
        assert_eq!(token.len(), 1 + 1 + 9 + 4 + 16 + 16);
        let check = |token: &[u8], version, client, now| {
            validate(&secret, token, version, &scid, client, now).0
        };
        for now in [90, 100, 110] {
            assert_eq!(
                check(&token, Version::V1, client, now),
                Validation::Retry(original)
            );
        }
        for now in [89, 111] {
            assert_eq!(check(&token, Version::V1, client, now), Validation::Drop);
        }
        assert_eq!(check(&token, Version::V2, client, 100), Validation::Drop);
        let mut other = client;
        other.set_port(1001);
        assert_eq!(check(&token, Version::V1, other, 100), Validation::Drop);
        for length in 0..token.len() {
            assert_eq!(
                check(&token[..length], Version::V1, client, 100),
                Validation::Drop
            );
        }
    }

    #[test]
    fn new_tokens_last_a_week() {
        let secret = ClusterSecret::from_random([1; 16]);
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let token = new_token(&secret, ip, 1000, [2; 16]);
        assert_eq!(token.len(), NEW_LENGTH);
        assert!(check_new_token(&secret, &token, ip, 1000 + NEW_LIFETIME).is_ok());
        assert!(check_new_token(&secret, &token, ip, 1001 + NEW_LIFETIME).is_err());
        assert!(check_new_token(&secret, &token, ip, 999).is_err());
        let mut broken = token.clone();
        broken[3] ^= 1;
        assert!(check_new_token(&secret, &broken, ip, 1000).is_err());
        let client = SocketAddr::new(ip, 1);
        let (result, _) = validate(&secret, &broken, Version::V1, &Cid::default(), client, 1000);
        assert_eq!(result, Validation::SendRetry);
    }
}
