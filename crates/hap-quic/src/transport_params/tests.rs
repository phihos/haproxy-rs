use super::*;

fn settings() -> LocalSettings {
    LocalSettings {
        bufsize: 16384,
        max_idle_timeout: 30000,
        max_concurrent_streams: 100,
        max_total_streams: 0,
        stream_rxbuf: 0,
        data_ratio: 90,
    }
}

#[test]
fn ours_are_read_as_written() {
    let id = |n| Cid::new(&[n; 8]).unwrap();
    for side in [Side::Server, Side::Client] {
        let local = TransportParameters::local(&settings(), side);
        let params = match side {
            Side::Server => local.for_frontend([9; 16], id(1), id(2), Some(id(3))),
            Side::Client => local.for_backend(id(2)),
        };
        let data = params.encode(side, Some(Version::V1)).unwrap();
        let mut read = TransportParameters::decode(&data, side).unwrap();
        assert!(read.check(side));
        assert_eq!(read.chosen_version, 1);
        assert_eq!(read.negotiated_version, Some(Version::V1));
        read.chosen_version = 0;
        read.negotiated_version = None;
        assert_eq!(read, params);
    }
}

#[test]
fn what_is_refused() {
    let decode = |data: &[u8]| TransportParameters::decode(data, Side::Client);
    // Cut, a length which the integer does not fill, a migration flag with a
    // value, a long ID, a short token, bad version information.
    for data in [
        &[1][..],
        &[1, 2, 0],
        &[1, 0],
        &[1, 2, 5, 5],
        &[12, 1, 0],
        &[
            15, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        &[2, 1, 0],
        &[0x11, 3, 0, 0, 1],
        &[0x11, 4, 0, 0, 0, 0],
        &[0x11, 8, 0, 0, 0, 1, 0, 0, 0, 0],
    ] {
        assert_eq!(decode(data), None, "{data:?}");
    }
    // Unknown and repeated ones are fine.
    let params = decode(&[0x2f, 1, 0, 1, 1, 5, 1, 1, 6, 15, 0]).unwrap();
    assert_eq!(params.max_idle_timeout, 6);
    assert!(params.check(Side::Client));
    assert!(!params.check(Side::Server));
    for data in [
        &[3, 2, 0x44, 0xaf, 15, 0][..],
        &[10, 1, 21, 15, 0],
        &[11, 4, 0x80, 0, 0x40, 0, 15, 0],
        &[14, 1, 1, 15, 0],
        &[0, 0, 15, 0],
        &[],
    ] {
        assert!(!decode(data).unwrap().check(Side::Client), "{data:?}");
    }
}

#[test]
fn the_peer_is_checked_in_order() {
    let close = |code| Err(ParameterError::Close(ConnectionError::transport(code)));
    let data = [0, 0, 15, 1, 7];
    let from = |expected| TransportParameters::from_peer(&data, Side::Server, expected);
    let mut expected = Expected {
        source_cid: &[7],
        retry_source_cid: None,
        early: None,
    };
    assert!(from(expected).is_ok());
    expected.retry_source_cid = Some(&[1]);
    assert_eq!(from(expected), close(TRANSPORT_PARAMETER_ERROR));
    let early = TransportParameters {
        initial_max_data: 1,
        ..TransportParameters::defaults()
    };
    expected.early = Some(&early);
    assert_eq!(from(expected), close(PROTOCOL_VIOLATION));
    expected.early = None;
    expected.retry_source_cid = None;
    expected.source_cid = &[8];
    assert_eq!(from(expected), close(TRANSPORT_PARAMETER_ERROR));
    assert_eq!(
        TransportParameters::from_peer(&[1], Side::Server, expected),
        Err(ParameterError::Malformed)
    );
}
