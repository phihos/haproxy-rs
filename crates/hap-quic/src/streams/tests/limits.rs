//! Peers which try to make us hold more than was announced.

use super::*;
use crate::error::{FINAL_SIZE_ERROR, FLOW_CONTROL_ERROR, STREAM_LIMIT_ERROR};
use crate::frame::Stream as StreamFrame;

fn data(id: u64, offset: u64, data: &[u8]) -> Frame<'_> {
    Frame::Stream(StreamFrame {
        id,
        offset,
        fin: false,
        with_length: true,
        data,
    })
}

fn server(limits: &TransportParameters) -> Mux {
    mux(Side::Server, limits, limits, settings())
}

fn closes(mux: &mut Mux, frame: &Frame<'_>, code: u64) {
    assert_eq!(
        mux.receive(frame),
        Err(Refused::Close(ConnectionError::transport(code))),
        "{frame:?}"
    );
}

/// What is held stays within what was announced.
fn check(mux: &Mux) {
    let size = u64::from(mux.settings.bufsize - 4);
    let local = &mux.local;
    let peer = |id: &&u64| !mux.is_local(**id);
    let bidi = mux.streams.keys().filter(peer).filter(|&&id| id & 2 == 0);
    assert!(bidi.count() as u64 <= local.streams_bidi_init);
    let uni = mux.streams.keys().filter(peer).filter(|&&id| id & 2 != 0);
    assert!(uni.count() as u64 <= local.streams_uni);
    assert!(local.received <= local.max_data);
    let mut unread = 0;
    for (id, stream) in &mux.streams {
        assert!(stream.offset <= stream.offset_max);
        let window = stream.max_data.saturating_sub(stream.offset);
        // A buffer whole, or in part, for each stretch of the window.
        assert!(
            stream.buffers.len() as u64 <= window / size + 2,
            "{id}: {} buffers for {window}",
            stream.buffers.len()
        );
        for buffer in stream.buffers.values() {
            assert!(buffer.end - buffer.base <= size, "{id}");
            // Pieces are apart by 8 bytes at least.
            assert!(buffer.pieces().count() as u64 <= size / 9 + 1, "{id}");
        }
        // What a reset gave up is counted as consumed at once.
        if !stream.flags.received_reset {
            unread += stream.offset_max - stream.offset;
        }
    }
    assert!(unread <= local.received - local.consumed);
    assert!(mux.pending.len() <= mux.streams.len());
}

#[test]
fn a_byte_a_frame_with_holes() {
    let limits = parameters(1_000_000, 10_000, 1);
    let mut mux = server(&limits);
    // From the end of the window down, every ninth byte.
    // Without the offsets just after the start of a buffer.
    for offset in (1..1100)
        .rev()
        .map(|i| i * 9)
        .filter(|o| !(1..8).contains(&(o % 1020)))
    {
        mux.receive(&data(0, offset, b"x")).expect("taken");
        check(&mux);
    }
    // A hole too small to be kept is refused, and nothing closes.
    assert_eq!(
        mux.receive(&data(0, 9 * 500 + 5, b"x")),
        Err(Refused::NotAcknowledged)
    );
    assert_eq!(mux.gap_limit(), 1);
    closes(&mut mux, &data(0, 10_000, b"x"), FLOW_CONTROL_ERROR);
}

#[test]
fn the_same_data_again_is_not_more() {
    let limits = parameters(3000, 2000, 2);
    let mut mux = server(&limits);
    for _ in 0..100 {
        mux.receive(&data(0, 0, &[1; 2000])).expect("taken");
        mux.receive(&data(4, 0, &[1; 1000])).expect("taken");
    }
    check(&mux);
    assert_eq!(mux.local.received, 3000);
    closes(&mut mux, &data(4, 1000, b"x"), FLOW_CONTROL_ERROR);
}

#[test]
fn reset_streams_keep_counting_for_the_connection() {
    let limits = parameters(3000, 2000, 100);
    let mut mux = server(&limits);
    // Resets free nothing while the application holds the streams.
    for id in [0, 4] {
        mux.receive(&Frame::MaxStreamData { id, max: 1 })
            .expect("opens it");
        mux.attach(id);
        mux.receive(&Frame::ResetStream {
            id,
            code: 0,
            final_size: 1500,
        })
        .expect("taken");
    }
    mux.process();
    check(&mux);
    assert_eq!(mux.open_streams(), 2);
    assert_eq!(mux.local.consumed, 3000);
    // The window has moved by what was given up, no more.
    assert_eq!(mux.local.max_data, 6000);
    let reset = Frame::ResetStream {
        id: 8,
        code: 0,
        final_size: 2001,
    };
    closes(&mut mux, &reset, FLOW_CONTROL_ERROR);
}

#[test]
fn a_reset_may_not_change_the_size() {
    let limits = parameters(3000, 2000, 2);
    for then in [9, 11] {
        let mut mux = server(&limits);
        mux.receive(&Frame::Stream(StreamFrame {
            id: 0,
            offset: 9,
            fin: true,
            with_length: true,
            data: &[0; 1],
        }))
        .expect("taken");
        let reset = Frame::ResetStream {
            id: 0,
            code: 0,
            final_size: then,
        };
        closes(&mut mux, &reset, FINAL_SIZE_ERROR);
    }
}

#[test]
fn closed_streams_are_not_opened_again() {
    let limits = parameters(100_000, 2000, 2);
    let mut mux = server(&limits);
    let reset = |id| Frame::ResetStream {
        id,
        code: 0,
        final_size: 0,
    };
    // Nothing was to be sent on them: the peer's reset ends them.
    mux.receive(&reset(0)).expect("taken");
    mux.receive(&reset(4)).expect("taken");
    mux.process();
    assert_eq!(mux.open_streams(), 0);
    // Both of two are closed: two more are allowed, once.
    let (bytes, _) = fill(&mut mux, 100);
    assert_eq!(
        frames(&bytes),
        [Frame::MaxStreams {
            bidirectional: true,
            max: 4
        }]
    );
    for _ in 0..100 {
        mux.receive(&reset(0)).expect("ignored");
        mux.receive(&data(4, 0, b"x")).expect("ignored");
    }
    assert_eq!(mux.open_streams(), 0);
    assert!(!mux.wants_to_send());
    mux.receive(&data(12, 0, b"x")).expect("the fourth");
    check(&mux);
    closes(&mut mux, &data(16, 0, b"x"), STREAM_LIMIT_ERROR);
}

/// A peer which goes on sending while nothing can be sent to it.
#[test]
fn frames_which_cannot_be_sent_are_bounded() {
    let limits = parameters(100, 2000, 4);
    let mut mux = server(&limits);
    let mut offset = 0;
    for _ in 0..10_000 {
        mux.receive(&data(0, offset, &[1; 60])).expect("taken");
        mux.consume(0, 60);
        offset += 60;
    }
    for id in (4..).step_by(4).take(10_000) {
        let reset = Frame::ResetStream {
            id,
            code: 0,
            final_size: 100,
        };
        mux.receive(&reset).expect("taken");
        mux.process();
    }
    // One of each kind may have had none to replace.
    let most = send::MAX_CONTROL + 2 + mux.open_streams();
    assert!(mux.control.len() <= most, "{}", mux.control.len());
    // The last word on each limit is there.
    let mut last = (0, 0);
    for (_, frame) in &mux.control {
        match *frame {
            send::Control::MaxData { max } => last.0 = max,
            send::Control::MaxStreams { max } => last.1 = max,
            _ => {}
        }
    }
    assert_eq!(last, (mux.local.max_data, mux.local.streams_bidi));
    check(&mux);
}

#[test]
fn huge_numbers_close_or_are_ignored() {
    let limits = parameters(100_000, 2000, 2);
    let top = (1 << 62) - 1;
    for (frame, code) in [
        (data(0, top - 1, b"x"), FLOW_CONTROL_ERROR),
        (data(0, u64::MAX, b"x"), FLOW_CONTROL_ERROR),
        (data(top - 3, 0, b"x"), STREAM_LIMIT_ERROR),
        (
            Frame::ResetStream {
                id: 0,
                code: top,
                final_size: top,
            },
            FLOW_CONTROL_ERROR,
        ),
    ] {
        closes(&mut server(&limits), &frame, code);
    }
    let mut mux = server(&limits);
    mux.receive(&data(0, 0, b"x")).expect("taken");
    for frame in [
        Frame::MaxData { max: top },
        Frame::MaxStreamData { id: 0, max: top },
        Frame::MaxStreams {
            bidirectional: true,
            max: 1 << 60,
        },
        Frame::MaxData { max: 1 },
    ] {
        mux.receive(&frame).expect("taken");
    }
    assert_eq!(mux.write(0, &[0; 100], true), 100);
    assert!(mux.wants_to_send());
    // After an error nothing but MAX_DATA is looked at.
    closes(&mut mux, &data(0, 1, &[0; 3000]), FLOW_CONTROL_ERROR);
    assert_eq!(
        mux.receive(&data(0, 1, b"x")),
        Err(Refused::NotAcknowledged)
    );
    assert!(!mux.wants_to_send() && !mux.has_lost());
    assert_eq!(mux.write(0, b"x", false), 0);
}

fn below(seed: &mut u64, limit: u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed % limit.max(1)
}

/// Random frames and calls; the connection is made anew when it closes.
fn hostile(seed: u64, operations: usize) {
    let mut seed = seed * 2 + 1;
    let zeros = [0; 3000];
    let limits = parameters(6000, 2500, 5);
    let side = if seed % 4 == 1 {
        Side::Client
    } else {
        Side::Server
    };
    let new = || mux(side, &limits, &limits, settings());
    let mut connection = new();
    let mut outstanding: Vec<Record> = Vec::new();
    for _ in 0..operations {
        let s = &mut seed;
        let id = below(s, 40);
        let big = |s: &mut u64| match below(s, 30) {
            0 => (1 << 62) - 1,
            1 => u64::MAX - below(s, 5000),
            _ => below(s, 4000),
        };
        let mux = &mut connection;
        // Offsets about what has been read, where most is taken.
        let near = mux.streams.get(&id).map_or(0, |x| x.offset);
        let offset = if below(s, 50) == 0 {
            big(s)
        } else {
            near.saturating_sub(below(s, 50)) + below(s, 2) * below(s, 1500)
        };
        let code = below(s, 3);
        let result = match below(s, 20) {
            0..=6 => {
                let length = match below(s, 3) {
                    0 => 1,
                    1 => below(s, 20),
                    _ => below(s, 1200),
                } as usize;
                mux.receive(&Frame::Stream(StreamFrame {
                    id,
                    offset,
                    fin: below(s, 40) == 0,
                    with_length: true,
                    data: &zeros[..length],
                }))
            }
            7 if below(s, 5) == 0 => mux.receive(&Frame::ResetStream {
                id,
                code,
                final_size: offset,
            }),
            8 => mux.receive(&Frame::StopSending { id, code }),
            9 => mux.receive(&Frame::MaxData { max: big(s) }),
            10 => mux.receive(&Frame::MaxStreamData { id, max: big(s) }),
            11 => mux.receive(&Frame::MaxStreams {
                bidirectional: below(s, 2) == 0,
                max: below(s, 50),
            }),
            12 => {
                while let Some((bytes, _)) = mux.read(id) {
                    let length = bytes.len().min(1 + below(s, 900) as usize);
                    if length == 0 {
                        break;
                    }
                    mux.consume(id, length);
                }
                mux.need_more(id);
                Ok(())
            }
            13 => {
                let _ = mux.open(below(s, 2) == 0);
                mux.attach(id);
                mux.write(id, &zeros[..below(s, 3000) as usize], below(s, 5) == 0);
                Ok(())
            }
            14 => {
                match below(s, 4) {
                    0 => mux.reset(id, code),
                    1 => mux.stop_sending(id, code),
                    2 => mux.detach(id),
                    _ => mux.set_window(below(s, 4000)),
                }
                Ok(())
            }
            15 | 16 => {
                let room = below(s, 1300) as usize;
                let mut bytes = Vec::new();
                mux.fill_lost(room, &mut bytes, &mut outstanding);
                mux.fill(room - bytes.len(), &mut bytes, &mut outstanding);
                assert!(bytes.len() <= room);
                frames(&bytes);
                Ok(())
            }
            17 if !outstanding.is_empty() => {
                let at = below(s, outstanding.len() as u64) as usize;
                let record = outstanding.swap_remove(at);
                if below(s, 3) == 0 {
                    mux.lost(record);
                } else {
                    mux.acked(record);
                }
                Ok(())
            }
            18 if !outstanding.is_empty() => {
                let at = below(s, outstanding.len() as u64) as usize;
                let room = below(s, 100) as usize;
                let mut bytes = Vec::new();
                let record = outstanding[at].clone();
                mux.resend(&record, room, &mut bytes, &mut outstanding);
                assert!(bytes.len() <= room);
                Ok(())
            }
            _ => {
                while mux.poll_event().is_some() {}
                mux.process();
                Ok(())
            }
        };
        outstanding.truncate(200);
        if matches!(result, Err(Refused::Close(_))) {
            connection = new();
            outstanding.clear();
        }
        check(&connection);
    }
}

#[test]
fn random_frames_and_calls() {
    for seed in 0..60 {
        hostile(seed, 2000);
    }
}

/// Many more seeds, for `--ignored`.
#[test]
#[ignore]
fn long_hostile_run() {
    let number = |name, default| {
        std::env::var(name)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(default)
    };
    let (seconds, base) = (number("LINK_SECONDS", 10), number("LINK_SEED", 1000));
    let start = std::time::Instant::now();
    let mut runs = 0;
    while start.elapsed().as_secs() < seconds {
        hostile(base + runs, 20_000);
        runs += 1;
    }
    println!("{runs} runs");
}
