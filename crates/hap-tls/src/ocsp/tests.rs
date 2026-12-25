use super::*;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// 2026-12-25 12:00:00 UTC
const NOW: i64 = 1_798_200_000;

fn id() -> CertId {
    CertId {
        name_hash: [1; 20],
        key_hash: [2; 20],
        serial: vec![5],
    }
}

struct Made {
    status: u8,
    kind: &'static [u8],
    responses: usize,
    cert_status: Vec<u8>,
    this_update: &'static str,
    next_update: Option<&'static str>,
    serial: u8,
}

impl Default for Made {
    fn default() -> Self {
        Self {
            status: 0,
            kind: &[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1],
            responses: 1,
            cert_status: vec![0x80, 0],
            this_update: "20261201000000Z",
            next_update: Some("20270101000000Z"),
            serial: 5,
        }
    }
}

impl Made {
    fn build(&self) -> Vec<u8> {
        let algorithm = seq(&[&tlv(6, SHA1)]);
        let cert_id = seq(&[
            &algorithm,
            &tlv(4, &[1; 20]),
            &tlv(4, &[2; 20]),
            &tlv(2, &[self.serial]),
        ]);
        let next = self
            .next_update
            .map_or(Vec::new(), |t| tlv(0xa0, &tlv(0x18, t.as_bytes())));
        let single = seq(&[
            &cert_id,
            &self.cert_status,
            &tlv(0x18, self.this_update.as_bytes()),
            &next,
        ]);
        let data = seq(&[
            &tlv(0xa2, &tlv(4, &[3; 20])),
            &tlv(0x18, b"20261201000000Z"),
            &tlv(0x30, &single.repeat(self.responses)),
        ]);
        let basic = seq(&[&data, &algorithm, &tlv(3, &[0, 1])]);
        let bytes = seq(&[&tlv(6, self.kind), &tlv(4, &basic)]);
        seq(&[&tlv(10, &[self.status]), &tlv(0xa0, &bytes)])
    }

    fn check(&self) -> std::result::Result<i64, String> {
        check_response(&self.build(), &id(), NOW)
    }
}

fn refused(made: Made) -> String {
    made.check().expect_err("accepted")
}

#[test]
fn a_current_response_is_kept_until_five_minutes_before_it_ends() {
    assert_eq!(Made::default().check(), Ok(1_798_761_600 - 300));
    let revoked = seq(&[&tlv(0x18, b"20261201000000Z")]);
    let made = Made {
        cert_status: tlv(0xa1, &revoked[2..]),
        ..Made::default()
    };
    assert!(made.check().is_ok());
}

#[test]
fn what_is_refused_in_the_order_it_is_looked_at() {
    let text = |m| refused(m);
    assert_eq!(
        check_response(b"", &id(), NOW),
        Err("Unable to parse OCSP response".into())
    );
    assert_eq!(
        text(Made {
            status: 1,
            responses: 0,
            ..Made::default()
        }),
        "OCSP response status not successful"
    );
    assert_eq!(
        text(Made {
            kind: &[0x2b, 6, 1],
            ..Made::default()
        }),
        "Failed to get basic response from OCSP Response"
    );
    assert_eq!(
        text(Made {
            responses: 0,
            ..Made::default()
        }),
        "Failed to get OCSP single response"
    );
    assert_eq!(
        text(Made {
            responses: 3,
            ..Made::default()
        }),
        "OCSP response ignored because contains multiple single responses (3)"
    );
    assert_eq!(
        text(Made {
            cert_status: vec![0x82, 0],
            next_update: None,
            ..Made::default()
        }),
        "OCSP single response: certificate status is unknown"
    );
    assert_eq!(
        text(Made {
            next_update: None,
            serial: 6,
            ..Made::default()
        }),
        "OCSP single response: missing nextupdate"
    );
    for (this_update, next_update) in [
        ("20261201000000Z", "20261224000000Z"),
        ("20261226000000Z", "20270101000000Z"),
        // Ends before it begins, and forms `X509_cmp_time()` takes not.
        ("20261201000000Z", "20261130000000Z"),
        ("20261201000000.5Z", "20270101000000Z"),
        ("20261201000000Z", "20270101000000+0000"),
    ] {
        let made = Made {
            this_update,
            next_update: Some(next_update),
            serial: 6,
            ..Made::default()
        };
        assert_eq!(
            text(made),
            "OCSP single response: no longer valid.",
            "{this_update} {next_update}"
        );
    }
    assert_eq!(
        text(Made {
            serial: 6,
            ..Made::default()
        }),
        "OCSP single response: Certificate ID does not match certificate and issuer"
    );
    // Year 0 is a time like any other.
    let made = Made {
        this_update: "00000101000000Z",
        ..Made::default()
    };
    assert!(made.check().is_ok());
    // Within the tolerance of the first check, past the second.
    for next in ["20261225115600Z", "20261225120400Z"] {
        assert_eq!(
            text(Made {
                next_update: Some(next),
                ..Made::default()
            }),
            "OCSP single response: no longer valid. Must be valid during at least 300s."
        );
    }
}

/// The same response with its outermost lengths indefinite and its content
/// split: BER, which OpenSSL takes.
#[test]
fn indefinite_and_padded_lengths_are_taken() {
    let der = Made::default().build();
    let skip = if der[1] == 0x82 { 4 } else { 2 };
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&der[skip..]);
    ber.extend([0, 0]);
    assert!(check_response(&ber, &id(), NOW).is_ok());
    // What follows the response is not read.
    ber.push(0xff);
    assert!(check_response(&ber, &id(), NOW).is_ok());
    let mut long = vec![0x30, 0x84, 0, 0];
    long.extend(((der.len() - skip) as u16).to_be_bytes());
    long.extend_from_slice(&der[skip..]);
    assert!(check_response(&long, &id(), NOW).is_ok());
    for cut in 0..der.len() {
        assert!(check_response(&der[..cut], &id(), NOW).is_err());
    }
}
