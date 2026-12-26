use super::*;

/// When the responses of `testdata` were made.
const NOW: i64 = 1798274763;

fn root() -> Certificate {
    Certificate::parse(include_bytes!("../testdata/root.der")).unwrap()
}

fn verify(response: &[u8]) -> Result<(), String> {
    verify_response(response, &[root()], None, NOW).map_err(|why| why.message)
}

#[test]
fn the_issuer_and_whom_it_delegates_to_may_sign() {
    let delegated = include_bytes!("../testdata/delegated.der");
    assert_eq!(verify(delegated), Ok(()));
    assert_eq!(verify(include_bytes!("../testdata/sha224.der")), Ok(()));
    let refused = Err("OCSP_basic_verify() failed".to_string());
    // Without the use `OCSPSigning`.
    let other = include_bytes!("../testdata/not-delegated.der");
    assert_eq!(verify(other), refused);
    // A signature of something else.
    let mut damaged = delegated.to_vec();
    let at = damaged.windows(4).position(|w| w == b"2026").unwrap();
    damaged[at + 3] = b'5';
    assert_eq!(verify(&damaged), refused);
}

#[test]
fn what_is_no_response_is_refused() {
    assert_eq!(verify(b"x"), Err("d2i_OCSP_RESPONSE() failed".to_string()));
    assert_eq!(
        verify(&[0x30, 3, 0x0a, 1, 3]),
        Err("OCSP response not successful (3: trylater)".to_string())
    );
}
