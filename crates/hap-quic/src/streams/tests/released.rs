//! Streams released before their end.

use super::super::released::MOST;
use super::*;
use crate::error::{FINAL_SIZE_ERROR, FLOW_CONTROL_ERROR};
use crate::frame;

const DATA: u64 = 1_000_000;
const STREAM: u64 = 10_000;

fn client(streams: u64) -> Mux {
    let limits = parameters(DATA, STREAM, streams);
    mux(Side::Client, &limits, &limits, settings())
}

fn data(mux: &mut Mux, id: u64, offset: u64, length: usize, fin: bool) -> Result<(), Refused> {
    mux.receive(&Frame::Stream(frame::Stream {
        id,
        offset,
        data: &vec![0; length],
        fin,
        with_length: true,
    }))
}

fn reset(mux: &mut Mux, id: u64, final_size: u64) -> Result<(), Refused> {
    mux.receive(&Frame::ResetStream {
        id,
        code: 0x10c,
        final_size,
    })
}

/// Opens a stream, sends a request, takes `before` bytes of an answer and
/// releases the stream.
fn release(mux: &mut Mux, before: usize) -> u64 {
    let id = mux.open(true).expect("a stream");
    mux.attach(id);
    assert_eq!(mux.write(id, b"request", true), 7);
    fill(mux, 1200);
    if before != 0 {
        data(mux, id, 0, before, false).expect("taken");
    }
    mux.stop_sending(id, 0x10c);
    mux.detach(id);
    fill(mux, 1200);
    mux.process();
    assert!(!mux.has(id));
    id
}

/// What the connection has counted and credited.
fn counted(mux: &Mux) -> [u64; 2] {
    [mux.local.received, mux.local.consumed]
}

#[test]
fn a_reset_after_release_is_credited_up_to_its_final_size() {
    for before in [0, 100] {
        let mut client = client(4);
        let id = release(&mut client, before);
        assert_eq!(counted(&client), [before as u64; 2]);
        reset(&mut client, id, 5_000).expect("taken");
        assert_eq!(counted(&client), [5_000; 2]);
        // Once the final size is known nothing more is counted.
        reset(&mut client, id, 5_000).expect("ignored");
        data(&mut client, id, 4_000, 1_000, true).expect("ignored");
        assert_eq!(counted(&client), [5_000; 2]);
        assert_eq!(client.released.len(), 0);
    }
}

#[test]
fn a_reset_before_release_leaves_nothing_to_remember() {
    let mut client = client(4);
    let id = client.open(true).expect("a stream");
    client.attach(id);
    assert_eq!(client.write(id, b"request", true), 7);
    fill(&mut client, 1200);
    data(&mut client, id, 0, 100, false).expect("taken");
    reset(&mut client, id, 5_000).expect("taken");
    client.detach(id);
    client.process();
    assert!(!client.has(id));
    assert_eq!(counted(&client), [5_000; 2]);
    assert_eq!(client.released.len(), 0);
}

#[test]
fn data_after_release_is_credited_up_to_the_fin() {
    let mut client = client(4);
    let id = release(&mut client, 100);
    data(&mut client, id, 300, 200, false).expect("taken");
    assert_eq!(counted(&client), [500; 2]);
    // What fills a gap is counted already.
    data(&mut client, id, 100, 200, false).expect("taken");
    assert_eq!(counted(&client), [500; 2]);
    data(&mut client, id, 900, 100, true).expect("taken");
    assert_eq!(counted(&client), [1_000; 2]);
    assert_eq!(client.released.len(), 0);
}

#[test]
fn what_is_unread_of_a_whole_answer_is_credited_at_release() {
    let mut client = client(4);
    let id = client.open(true).expect("a stream");
    client.attach(id);
    assert_eq!(client.write(id, b"request", true), 7);
    fill(&mut client, 1200);
    data(&mut client, id, 0, 700, true).expect("taken");
    client.detach(id);
    client.process();
    assert!(!client.has(id));
    assert_eq!(counted(&client), [700; 2]);
    assert_eq!(client.released.len(), 0);
}

#[test]
fn a_wrong_final_size_of_a_released_stream_is_an_error() {
    type Send = fn(&mut Mux, u64) -> Result<(), Refused>;
    let cases: [(Send, u64); 5] = [
        (|mux, id| reset(mux, id, 99), FINAL_SIZE_ERROR),
        (|mux, id| data(mux, id, 0, 99, true), FINAL_SIZE_ERROR),
        (|mux, id| reset(mux, id, STREAM + 1), FLOW_CONTROL_ERROR),
        (
            |mux, id| data(mux, id, STREAM, 1, false),
            FLOW_CONTROL_ERROR,
        ),
        (
            |mux, id| data(mux, id, u64::MAX, 1, false),
            FLOW_CONTROL_ERROR,
        ),
    ];
    for (send, code) in cases {
        let mut client = client(4);
        let id = release(&mut client, 100);
        assert!(send(&mut client, id).is_err());
        assert_eq!(client.error(), Some(ConnectionError::transport(code)));
        assert_eq!(counted(&client), [100; 2]);
    }
}

#[test]
fn a_final_size_beyond_the_connection_limit_is_an_error() {
    let limits = parameters(1_000, STREAM, 4);
    let mut client = mux(Side::Client, &limits, &limits, settings());
    let id = release(&mut client, 100);
    assert!(reset(&mut client, id, 1_001).is_err());
    assert_eq!(
        client.error(),
        Some(ConnectionError::transport(FLOW_CONTROL_ERROR))
    );
}

#[test]
fn only_so_many_released_streams_are_remembered() {
    let mut client = client(MOST as u64 + 1);
    let ids: Vec<u64> = (0..=MOST).map(|_| release(&mut client, 0)).collect();
    assert_eq!(client.released.len(), MOST);
    // The first one has made room.
    reset(&mut client, ids[0], 10).expect("ignored");
    assert_eq!(counted(&client), [0; 2]);
    reset(&mut client, ids[1], 10).expect("taken");
    assert_eq!(counted(&client), [10; 2]);
    assert_eq!(client.released.len(), MOST - 1);
}
