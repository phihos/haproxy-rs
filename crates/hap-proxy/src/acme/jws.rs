//! JSON web signatures, flattened, with the members in C's order and words as
//! they come from the server.
//! C: jws.c, acme.c: acme_jws_payload(), acme_jws_eab_payload()

use hap_config::sections::acme::MacAlgorithm;
use hap_core::base64::encode_url;
use hap_tls::jose::{SigningKey, hmac};

fn flattened(protected: &[u8], payload: &[u8], signature: &[u8]) -> Vec<u8> {
    [
        b"{\n    \"protected\": \"",
        protected,
        b"\",\n    \"payload\":   \"",
        payload,
        b"\",\n    \"signature\": \"",
        signature,
        b"\"\n}\n",
    ]
    .concat()
}

/// A message of the account: with its URL as `kid` once it has one, else with
/// its public key. It must be shorter than `size`.
pub(super) fn signed(
    key: &SigningKey,
    kid: Option<&[u8]>,
    nonce: Option<&[u8]>,
    url: &[u8],
    payload: &[u8],
    size: usize,
) -> Result<Vec<u8>, &'static str> {
    let Some(algorithm) = key.algorithm() else {
        return Err("couldn't chose a JWK algorithm");
    };
    let mut protected = b"{".to_vec();
    match kid {
        Some(kid) => protected.extend([b"\"kid\": \"", kid, b"\","].concat()),
        None => {
            let jwk = key.jwk();
            protected.extend([&b"\"jwk\": "[..], jwk.as_bytes(), b","].concat());
        }
    }
    if let Some(nonce) = nonce {
        protected.extend([b"\"nonce\": \"", nonce, b"\","].concat());
    }
    protected.extend([b"\"alg\": \"", algorithm.as_bytes(), b"\","].concat());
    protected.extend([b"\"url\": \"", url, b"\"}"].concat());
    let protected = encode_url(&protected);
    let payload = encode_url(payload);
    let signature = key.sign(&[&protected[..], b".", &payload].concat());
    let message = flattened(&protected, &payload, &encode_url(&signature));
    if message.len() >= size {
        // C has no text for this, and its library prints none as this.
        return Err("(null)");
    }
    Ok(message)
}

/// The binding of the account's key to an account the CA knows.
pub(super) fn external_account(
    key: &SigningKey,
    url: &[u8],
    algorithm: MacAlgorithm,
    mac_key: &[u8],
    kid: &[u8],
) -> Vec<u8> {
    let (name, bits) = match algorithm {
        MacAlgorithm::Hs256 => ("HS256", 256),
        MacAlgorithm::Hs384 => ("HS384", 384),
        MacAlgorithm::Hs512 => ("HS512", 512),
    };
    let protected = [
        b"{\"kid\": \"",
        kid,
        b"\",\"alg\": \"",
        name.as_bytes(),
        b"\",\"url\": \"",
        url,
        b"\"}",
    ]
    .concat();
    let protected = encode_url(&protected);
    let payload = encode_url(key.jwk().as_bytes());
    let data = [&protected[..], b".", &payload].concat();
    let signature = encode_url(&hmac(bits, mac_key, &data));
    flattened(&protected, &payload, &signature)
}
