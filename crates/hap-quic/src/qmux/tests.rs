use super::*;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// What the reference sends first on a `proto qmux` line with the default
/// settings.
const HELLO: &str = "402cff5153300d0a0d0ac00000000000001c\
                     01011e04048019000005027ffc06027ffc07027ffc08024064090103";

#[test]
fn hello_of_the_reference() {
    let mut out = Vec::new();
    put_parameters(&mut out, 16384, &local_parameters(16384, 100));
    assert_eq!(out, hex(HELLO));

    let (prefix, length) = record(&out, 16384, true).unwrap().unwrap();
    assert_eq!((prefix, length), (2, 44));
    let mut body = &out[prefix..];
    let params = parameters(&mut body).unwrap();
    assert!(body.is_empty());
    assert_eq!(params.initial_max_data, 1_638_400);
    assert_eq!(params.initial_max_streams_bidi, 100);
    assert_eq!(params.initial_max_stream_data_uni, 16380);
}

#[test]
fn record_limits() {
    assert_eq!(length_size(16384), 2);
    assert_eq!(length_size(32768), 4);
    assert_eq!(frame_room(16384), 16382);

    assert_eq!(record(&[], 16384, true), Ok(None));
    assert_eq!(record(&[0x40], 16384, false), Ok(None));
    assert_eq!(record(&[0], 16384, true), Err(Invalid));
    assert_eq!(record(&[0], 16384, false), Ok(Some((1, 0))));
    // 16382 and 16383 bytes, with the two which say so.
    assert_eq!(record(&[0x7f, 0xfe], 16384, true), Ok(Some((2, 16382))));
    assert_eq!(record(&[0x7f, 0xff], 16384, true), Err(Invalid));
    assert_eq!(record(&[0x7f, 0xff], 16384, false), Ok(Some((2, 16383))));
    assert_eq!(record(&[0x80, 0, 0x40, 1], 16384, false), Err(Invalid));
    assert_eq!(
        record(&[0x80, 0, 0x40, 0], 16384, false),
        Ok(Some((4, 16384)))
    );
}

#[test]
fn record_with_fixed_width() {
    let mut out = Vec::new();
    put_record(&mut out, 16384, &[1, 2, 3]);
    assert_eq!(out, [0x40, 3, 1, 2, 3]);
    out.clear();
    put_record(&mut out, 32768, &[1]);
    assert_eq!(out, [0x80, 0, 0, 1, 1]);
}

#[test]
fn frames_qmux_has() {
    for good in [
        "00",
        "0400 0000",
        "050000",
        "1001",
        "110001",
        "1201",
        "1301",
        "1401",
        "150001",
        "1601",
        "1701",
        "1c000000",
        "1d0000",
        "0800",
        "0a0000",
        "0f000000",
    ] {
        let data = hex(&good.replace(' ', ""));
        let mut rest = data.as_slice();
        assert!(frame(&mut rest).is_ok(), "{good}");
        assert!(rest.is_empty(), "{good}");
    }
    // PING, ACK, CRYPTO, NEW_TOKEN, NEW_CONNECTION_ID, HANDSHAKE_DONE, the
    // parameters again, an unknown type, cut frames.
    for bad in [
        "01",
        "0200000000",
        "060000",
        "070100",
        "18",
        "1e",
        "ff5153300d0a0d0a",
        "21",
        "40",
        "0400",
        "0a0005ab",
        "1c00",
    ] {
        assert_eq!(frame(&mut hex(bad).as_slice()), Err(Invalid), "{bad}");
    }
}

#[test]
fn stream_without_length_takes_the_rest() {
    let data = hex("08006162 63".replace(' ', "").as_str());
    let mut rest = data.as_slice();
    let Ok(Frame::Stream(stream)) = frame(&mut rest) else {
        panic!("not a stream frame");
    };
    assert_eq!(stream.data, b"abc");
    assert!(rest.is_empty());
}

#[test]
fn one_frame_at_a_time() {
    use crate::Side;
    use crate::connection::Streams;
    use crate::streams::{Mux, Settings};

    let params = local_parameters(16384, 100);
    let settings = Settings {
        bufsize: 16384,
        small: 1024,
        max_frame_loss: 10,
        max_total_streams: 0,
        elasticity: None,
    };
    let mut mux = Mux::new(Side::Client, &params, settings);
    mux.peer_parameters(&params);
    mux.set_reliable();
    let first = mux.open(true).unwrap();
    let second = mux.open(true).unwrap();
    mux.attach(first);
    mux.attach(second);
    let data = vec![b'x'; 16380];
    assert_eq!(mux.write(first, &data, true), data.len());
    assert_eq!(mux.write(second, b"y", true), 1);

    let mut frames = Vec::new();
    loop {
        let (mut out, mut records) = (Vec::new(), Vec::new());
        if !mux.fill_record(frame_room(16384), &mut out, &mut records) {
            break;
        }
        for record in records {
            mux.acked(record);
        }
        let mut rest = out.as_slice();
        let Ok(Frame::Stream(stream)) = frame(&mut rest) else {
            panic!("not a stream frame");
        };
        assert!(rest.is_empty());
        frames.push((stream.id, stream.data.len(), stream.fin, out.len()));
    }
    // The rest of a cut frame comes before the next stream.
    assert_eq!(frames.len(), 3);
    assert_eq!(
        (frames[0].0, frames[0].2, frames[0].3),
        (first, false, 16382)
    );
    assert_eq!((frames[1].0, frames[1].2), (first, true));
    assert_eq!(frames[0].1 + frames[1].1, 16380);
    assert_eq!(frames[2], (second, 1, true, 4));
    assert!(!mux.unacked());
}

/// A head which fits a small buffer leaves the stream with it: C's `DATA`
/// frames are then that small all along.
#[test]
fn a_small_head_keeps_the_frames_small() {
    use crate::Side;
    use crate::connection::Streams;
    use crate::streams::{Mux, Settings};

    let params = TransportParameters {
        initial_max_data: 1 << 20,
        initial_max_stream_data_bidi_remote: 1 << 20,
        initial_max_streams_bidi: 1,
        ..TransportParameters::default()
    };
    let settings = Settings {
        bufsize: 16384,
        small: 1024,
        max_frame_loss: 10,
        max_total_streams: 0,
        elasticity: None,
    };
    let mut mux = Mux::new(Side::Client, &params, settings);
    mux.peer_parameters(&params);
    mux.set_reliable();
    let id = mux.open(true).unwrap();
    assert_eq!(mux.write_head(id, &[1, 2, 0, 0], false), 4);
    let data = vec![b'x'; 8000];
    let (mut taken, mut longest) = (0, 0);
    loop {
        taken += mux.write_body(id, &data[taken..], true);
        let (mut out, mut records) = (Vec::new(), Vec::new());
        if !mux.fill_record(frame_room(16384), &mut out, &mut records) {
            break;
        }
        longest = longest.max(out.len());
        for record in records {
            mux.acked(record);
        }
    }
    assert_eq!(taken, data.len());
    assert!((1000..1040).contains(&longest), "{longest}");
}
