//! A client and a server against each other over a network which loses,
//! repeats and reorders datagrams, in virtual time.

mod hostile;
mod pair;

use super::*;
use pair::{Pair, Setup};

#[test]
fn handshake_and_data() {
    let mut pair = Pair::new(Setup::default());
    pair.server_streams_after_accept = vec![7; 5000];
    pair.client.streams().write(&[1; 20_000]);
    pair.run(2_000);
    let server = pair.server.as_mut().expect("accepted");
    assert_eq!(server.state(), State::Confirmed);
    assert_eq!(server.phase(), Phase::Open);
    assert_eq!(server.streams().received_len(), 20_000);
    assert_eq!(pair.client.state(), State::Confirmed);
    assert_eq!(pair.client.streams().received_len(), 5000);
    // NEW_TOKEN has arrived, and the server has three more IDs.
    assert!(!pair.tokens.is_empty());
    assert_eq!(pair.server_issued(), 3);
}

#[test]
fn a_quiet_connection_times_out_on_both_sides() {
    let mut pair = Pair::new(Setup::default());
    pair.run(120_000);
    assert_eq!(pair.client.phase(), Phase::Dead);
    assert_eq!(pair.server.as_ref().expect("accepted").phase(), Phase::Dead);
    assert!(pair.events.contains(&Event::TimedOut));
}

/// Loses, repeats and delays datagrams by a repeatable random number.
fn bad_network(seed: u64, lose: u8, twice: u8, jitter: u32) -> pair::Network {
    let mut seed = seed * 2 + 1;
    Box::new(move |_, _, _| {
        let mut bytes = [0; 4];
        pair::random(&mut seed, &mut bytes);
        if bytes[0] < lose {
            return Vec::new();
        }
        let delay = 1 + u32::from(bytes[1]) % jitter.max(1);
        if bytes[2] < twice {
            vec![delay, delay + u32::from(bytes[3])]
        } else {
            vec![delay]
        }
    })
}

/// `Err(None)` for a run which is not checked to its end, as the streams had
/// refused frames.
fn transfer(seed: u64, lose: u8, twice: u8, jitter: u32) -> Result<(), Option<String>> {
    let mut pair = Pair::new(Setup {
        network: bad_network(seed, lose, twice, jitter),
        ..Setup::default()
    });
    pair.server_streams_after_accept = vec![7; 30_000];
    pair.client.streams().write(&[1; 30_000]);
    pair.run(600_000);
    let got = pair.client.streams().received_len();
    let phase = pair.client.phase();
    let refused =
        pair.client.streams().refused() + pair.server.as_mut().map_or(0, |s| s.streams().refused());
    let server = pair
        .server
        .as_mut()
        .map(|s| (s.streams().received_len(), s.phase(), s.state(), s.error()));
    match server {
        Some((30_000, _, _, _)) if got == 30_000 && !pair.client.streams().garbled => Ok(()),
        // Under this much loss a handshake can fail.
        None => Ok(()),
        Some((_, _, state, _)) if state < State::Confirmed => Ok(()),
        _ if refused > 0 => Err(None),
        _ => Err(Some(format!(
            "seed {seed}: client {got} {phase:?} {:?} {:?}, server {server:?}",
            pair.client.state(),
            pair.client.error(),
        ))),
    }
}

#[test]
fn loss_reordering_and_duplicates() {
    let failures: Vec<Option<String>> = (0..60)
        .filter_map(|seed| match seed % 3 {
            0 => transfer(seed, 40, 30, 80).err(),
            1 => transfer(seed, 0, 80, 200).err(),
            _ => transfer(seed, 75, 0, 20).err(),
        })
        .collect();
    let unchecked = failures.iter().filter(|f| f.is_none()).count();
    assert!(unchecked <= 6, "{unchecked}");
    let failed: Vec<String> = failures.into_iter().flatten().collect();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn every_version() {
    for version in Version::ALL {
        let mut pair = Pair::new(Setup {
            version,
            ..Setup::default()
        });
        pair.client.streams().write(b"hello");
        pair.run(500);
        let server = pair.server.as_mut().expect("accepted");
        assert_eq!(server.streams().received_len(), 5, "{version:?}");
        assert_eq!(server.version(), version);
    }
}

#[test]
fn retry_then_the_address_is_valid() {
    let mut pair = Pair::new(Setup {
        force_retry: true,
        ..Setup::default()
    });
    pair.client.streams().write(b"hello");
    pair.run(500);
    let server = pair.server.as_mut().expect("accepted");
    assert_eq!(server.streams().received_len(), 5);
    assert_eq!(pair.client.state(), State::Confirmed);
    // The first answer is a Retry packet.
    let first = pair.log.iter().find(|(to_server, _)| !to_server);
    assert_eq!(first.map(|(_, d)| d[0] & 0xf0), Some(0xf0));
}

#[test]
fn a_token_of_an_earlier_connection_saves_the_retry() {
    let mut first = Pair::new(Setup::default());
    first.run(500);
    let token = first.tokens.pop().expect("NEW_TOKEN");
    let mut pair = Pair::new(Setup {
        force_retry: true,
        client_token: token,
        ..Setup::default()
    });
    pair.run(500);
    assert_eq!(pair.client.state(), State::Confirmed);
    let first = pair.log.iter().find(|(to_server, _)| !to_server);
    assert_ne!(first.map(|(_, d)| d[0] & 0xf0), Some(0xf0));
}

#[test]
fn close_and_drain() {
    let mut pair = Pair::new(Setup::default());
    pair.run(500);
    pair.client.close(ConnectionError::application(7));
    pair.run(100);
    assert_eq!(pair.client.phase(), Phase::Closing);
    let server = pair.server.as_ref().expect("accepted");
    assert_eq!(server.phase(), Phase::Draining);
    assert!(
        pair.events
            .contains(&Event::PeerClosed(ConnectionError::application(7)))
    );
    pair.run(10_000);
    assert_eq!(pair.client.phase(), Phase::Dead);
    assert_eq!(
        pair.server.as_ref().map(Connection::phase),
        Some(Phase::Dead)
    );
}

#[test]
fn a_closing_end_repeats_itself_ever_more_rarely() {
    let mut pair = Pair::new(Setup::default());
    pair.run(500);
    let data = pair
        .log
        .iter()
        .rev()
        .find(|(s, _)| *s)
        .map(|(_, d)| d.clone());
    let data = data.expect("a datagram of the client");
    let server = pair.server.as_mut().expect("accepted");
    server.close(ConnectionError::transport(0));
    let now = crate::recovery::Time {
        ms: pair.now,
        ns: 0,
    };
    assert_eq!(server.transmit(now, 10).len(), 1);
    let answers: Vec<usize> = (0..15)
        .map(|_| {
            server.receive(&data, pair::CLIENT.parse().expect("address"), now);
            server.transmit(now, 10).len()
        })
        .collect();
    // After 1, 2, 3, 4 and 5 datagrams.
    assert_eq!(answers, [1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
}

#[test]
fn no_common_protocol() {
    let mut pair = Pair::new(Setup {
        server_alpn: b"h3",
        ..Setup::default()
    });
    pair.run(500);
    assert_eq!(pair.client.error(), ConnectionError::transport(0));
    assert_eq!(
        pair.server.as_ref().map(Connection::error),
        Some(ConnectionError::tls(120))
    );
    assert!(
        pair.events
            .contains(&Event::PeerClosed(ConnectionError::transport(0x178)))
    );
}

#[test]
fn a_suite_the_line_does_not_have() {
    let mut pair = Pair::new(Setup {
        refuse_aes128: true,
        ..Setup::default()
    });
    pair.run(500);
    assert_eq!(
        pair.server.as_ref().map(Connection::error),
        Some(ConnectionError::tls(40))
    );
}

/// A packet with 0-RTT keys of the client's second connection, sent right
/// after its first Initial packet: the data is taken, at once if a token has
/// validated the address and otherwise when the handshake is complete.
#[test]
fn early_data() {
    let mut server = (*pair::server_tls(b"hq")).clone();
    server.max_early_data_size = u32::MAX;
    let server = Arc::new(server);
    let mut client = (*pair::client_tls(b"hq")).clone();
    client.enable_early_data = true;
    let client = Arc::new(client);
    let setup = |token: Vec<u8>| Setup {
        server_config: Some(server.clone()),
        client_config: Some(client.clone()),
        client_token: token,
        ..Setup::default()
    };
    let mut first = Pair::new(setup(Vec::new()));
    first.run(500);
    let token = first.tokens.pop().expect("NEW_TOKEN");

    for token in [Vec::new(), token] {
        let validated = !token.is_empty();
        let mut pair = Pair::new(setup(token));
        let address = pair::CLIENT.parse().expect("address");
        let time = crate::recovery::Time {
            ms: pair.now,
            ns: 0,
        };
        let early = match &pair.client.tls {
            Tls::Client(tls) => tls.zero_rtt_keys().expect("resumption"),
            _ => unreachable!(),
        };
        let mut payload = Vec::new();
        crate::frame::Frame::Stream(crate::frame::Stream {
            id: 0,
            offset: 0,
            fin: false,
            with_length: true,
            data: b"early",
        })
        .write(&mut payload);
        let outgoing = crate::packet::Outgoing {
            head: crate::packet::Head::Long {
                packet_type: crate::packet::PacketType::ZeroRtt,
                version: Version::V1,
                dcid: &pair.client.dcid,
                scid: &pair.client.scid,
                token: &[],
            },
            packet_number: 0,
            largest_acked: None,
        };
        let mut datagram = Vec::new();
        outgoing
            .write(&mut datagram, &payload, false, &mut &early)
            .expect("sealed");
        for initial in pair.client.transmit(time, 8) {
            pair.deliver_to_server(&initial, address);
        }
        pair.deliver_to_server(&datagram, address);
        let connection = pair.server.as_mut().expect("accepted");
        let got = connection.streams().received_len();
        assert_eq!(got, if validated { 5 } else { 0 });
        pair.run(5_000);
        let connection = pair.server.as_mut().expect("accepted");
        assert_eq!(connection.state(), State::Confirmed);
        assert_eq!(connection.streams().received_len(), 5);
    }
}

/// A client which remembers the server sends its data in 0-RTT packets. The
/// server has it at once, and may answer before the handshake is complete,
/// unless it takes no early data any more: then it is sent again.
#[test]
fn a_client_sends_early_data() {
    let early_server = |limit: u32| {
        let mut server = (*pair::server_tls(b"hq")).clone();
        server.max_early_data_size = limit;
        Arc::new(server)
    };
    let server = early_server(u32::MAX);
    let mut client = (*pair::client_tls(b"hq")).clone();
    client.enable_early_data = true;
    let client = Arc::new(client);
    let mut first = Pair::new(Setup {
        server_config: Some(server.clone()),
        client_config: Some(client.clone()),
        ..Setup::default()
    });
    first.run(500);
    let token = first.tokens.pop().expect("NEW_TOKEN");
    let remembered = early_parameters(first.client.peer_parameters());

    // Taken, and refused by a server which has other ticket keys.
    for server in [server, early_server(u32::MAX)] {
        let takes = first.setup.server_config.as_ref();
        let takes = takes.is_some_and(|c| Arc::ptr_eq(c, &server));
        let mut pair = Pair::new(Setup {
            server_config: Some(server),
            client_config: Some(client.clone()),
            client_token: token.clone(),
            client_early: Some(remembered.clone()),
            ..Setup::default()
        });
        pair.client.streams().write(b"early");
        pair.server_streams_after_accept = b"back".to_vec();
        // One flight each way is not enough to complete the handshake of the
        // server: what it has then is early data.
        pair.run(8);
        let connection = pair.server.as_mut().expect("accepted");
        assert!(connection.state() < State::Complete);
        assert_eq!(connection.early_ready(), takes);
        assert_eq!(
            connection.streams().received_len(),
            if takes { 5 } else { 0 }
        );
        pair.run(20_000);
        let connection = pair.server.as_mut().expect("accepted");
        assert_eq!(connection.streams().received_len(), 5);
        assert_eq!(connection.state(), State::Confirmed);
    }
}

/// 0-RTT packets of a server which is not ready for them wait, and are read
/// once it is.
#[test]
fn held_early_data_is_read_on_release() {
    let mut server = (*pair::server_tls(b"hq")).clone();
    server.max_early_data_size = u32::MAX;
    let server = Arc::new(server);
    let mut client = (*pair::client_tls(b"hq")).clone();
    client.enable_early_data = true;
    let client = Arc::new(client);
    let setup = || Setup {
        server_config: Some(server.clone()),
        client_config: Some(client.clone()),
        ..Setup::default()
    };
    let mut first = Pair::new(setup());
    first.run(500);
    let token = first.tokens.pop().expect("NEW_TOKEN");
    let mut pair = Pair::new(Setup {
        client_token: token,
        client_early: Some(early_parameters(first.client.peer_parameters())),
        ..setup()
    });
    pair.server_holds_early = true;
    pair.client.streams().write(b"early");
    pair.run(8);
    let connection = pair.server.as_mut().expect("accepted");
    assert_eq!(connection.streams().received_len(), 0);
    connection.release_early();
    pair.run(20);
    let connection = pair.server.as_mut().expect("accepted");
    assert_eq!(connection.streams().received_len(), 5);
}

/// What the application closes with leaves a server in one 1-RTT packet, also
/// while the handshake is not complete (`qc_send_mux()`).
#[test]
fn an_application_close_is_a_1rtt_packet() {
    let mut server = (*pair::server_tls(b"hq")).clone();
    server.max_early_data_size = u32::MAX;
    let server = Arc::new(server);
    let mut client = (*pair::client_tls(b"hq")).clone();
    client.enable_early_data = true;
    let client = Arc::new(client);
    let setup = || Setup {
        server_config: Some(server.clone()),
        client_config: Some(client.clone()),
        ..Setup::default()
    };
    let mut first = Pair::new(setup());
    first.run(500);
    let token = first.tokens.pop().expect("NEW_TOKEN");
    let mut pair = Pair::new(Setup {
        client_token: token,
        client_early: Some(early_parameters(first.client.peer_parameters())),
        ..setup()
    });
    pair.client.streams().write(b"early");
    pair.run(8);
    let now = pair.now;
    let connection = pair.server.as_mut().expect("accepted");
    assert!(connection.early_ready());
    connection.close(ConnectionError::application(0x107));
    let sent = connection.transmit(pair::time(now), usize::MAX);
    assert_eq!(sent.len(), 1);
    // A short header.
    assert_eq!(sent[0][0] & 0x80, 0);
}

/// A server which takes no early data any more and allows less: the streams
/// keep what was remembered, as the mux of C does.
#[test]
fn refused_early_data_leaves_the_remembered_limits() {
    let mut client = (*pair::client_tls(b"hq")).clone();
    client.enable_early_data = true;
    let client = Arc::new(client);
    let mut first = Pair::new(Setup {
        client_config: Some(client.clone()),
        ..Setup::default()
    });
    first.run(500);
    let token = first.tokens.pop().expect("NEW_TOKEN");
    let mut remembered = early_parameters(first.client.peer_parameters());
    // More than the server allows now, in each way.
    remembered.initial_max_data *= 2;
    remembered.initial_max_stream_data_bidi_remote *= 2;
    remembered.initial_max_streams_bidi *= 2;

    let mut pair = Pair::new(Setup {
        client_config: Some(client),
        client_token: token,
        client_early: Some(remembered.clone()),
        ..Setup::default()
    });
    pair.client.streams().write(b"early");
    pair.run(20_000);
    assert_eq!(pair.client.state(), State::Confirmed);
    let now = pair.client.peer_parameters().initial_max_data;
    assert!(now < remembered.initial_max_data);
    assert_eq!(
        pair.client.streams().mux.send_limits(),
        [
            remembered.initial_max_data,
            remembered.initial_max_stream_data_bidi_local,
            remembered.initial_max_stream_data_bidi_remote,
            remembered.initial_max_streams_bidi,
        ]
    );
}

/// A client which only ever sends its first datagrams: the server never sends
/// more than three times what it has got.
#[test]
fn the_amplification_limit_holds() {
    let mut pair = Pair::new(Setup {
        network: Box::new(|to_server, n, _| {
            if to_server && n <= 1 {
                vec![5]
            } else {
                Vec::new()
            }
        }),
        ..Setup::default()
    });
    pair.run(9_000);
    let server = pair.server.as_ref().expect("accepted");
    let received: usize = pair
        .log
        .iter()
        .filter(|(s, _)| *s)
        .map(|(_, d)| d.len())
        .take(1)
        .sum();
    assert!(server.counters().sent_bytes <= 3 * received as u64);
    assert!(server.counters().sent_bytes > 0);
    pair.run(5_000);
    assert_eq!(
        pair.server.as_ref().map(Connection::phase),
        Some(Phase::Dead)
    );
}

#[test]
fn datagrams_of_no_connection() {
    use super::accept::{Decision, Listener, Load, Verdict, accept};
    let secret = ClusterSecret::from_configured(b"x");
    let client = pair::CLIENT.parse().expect("address");
    let listener = Listener {
        force_retry: false,
        retry_threshold: 1,
        max_queued: 2,
        reset_rate: 2,
    };
    let mut resets = hap_core::freq::FreqCtr::default();
    let mut decide = |datagram: &[u8], load, verdict| {
        let mut seed = 5;
        accept(
            datagram,
            client,
            &listener,
            load,
            &secret,
            |_| verdict,
            &mut resets,
            5_000,
            1_000_000,
            &mut |out| pair::random(&mut seed, out),
            &mut Default::default(),
        )
    };
    // A short header packet of some connection: two resets a second.
    let mut short = vec![0x40; 60];
    short[1..9].copy_from_slice(&[1; 8]);
    for sent in [true, true, false] {
        let decision = decide(&short, Load::default(), Verdict::Accept);
        assert_eq!(matches!(decision, Decision::Send(_)), sent, "{decision:?}");
    }
    // A version nobody knows.
    let mut unknown = vec![0; 1200];
    unknown[..7].copy_from_slice(&[0xc0, 0xfa, 0xce, 0xb0, 0x0c, 8, 7]);
    unknown[14] = 0;
    let Decision::Send(negotiation) = decide(&unknown, Load::default(), Verdict::Accept) else {
        panic!("no Version Negotiation");
    };
    assert_eq!(negotiation.get(1..5), Some(&[0; 4][..]));

    let mut pair = Pair::new(Setup::default());
    let now = crate::recovery::Time {
        ms: pair.now,
        ns: 0,
    };
    let initial = pair.client.transmit(now, 1).remove(0);
    let connects = |d: Decision| matches!(d, Decision::Connect(_));
    assert!(connects(decide(&initial, Load::default(), Verdict::Accept)));
    assert_eq!(
        decide(&initial, Load::default(), Verdict::Drop),
        Decision::Drop
    );
    let busy = Load {
        handshakes: 2,
        ..Load::default()
    };
    assert_eq!(decide(&initial, busy, Verdict::Accept), Decision::Drop);
    let half_open = Load {
        half_open: 1,
        ..Load::default()
    };
    // Over the threshold: Retry, unless the rules refuse the connection.
    assert!(matches!(
        decide(&initial, half_open, Verdict::Accept),
        Decision::Send(_)
    ));
    let Decision::Connect(refused) = decide(&initial, half_open, Verdict::Reject) else {
        panic!("not refused");
    };
    assert!(refused.refuse);
    // Cut short anywhere, it is dropped.
    for length in 0..initial.len() {
        let decision = decide(&initial[..length], Load::default(), Verdict::Accept);
        assert!(!connects(decision), "{length}");
    }
}

#[test]
fn the_client_offers_its_version_alone() {
    let local = pair::local_parameters(Side::Client);
    for version in Version::ALL {
        let data = Connection::<pair::TestStreams, pair::TestHost>::client_parameters(
            &local,
            Cid::default(),
            version,
        )
        .expect("parameters");
        let mut list = vec![0x11, 8];
        list.extend([version.wire().to_be_bytes(); 2].concat());
        assert!(data.ends_with(&list));
        let read = TransportParameters::decode(&data, Side::Client).expect("decoded");
        assert_eq!(read.negotiated_version, Some(version));
    }
}

/// A pacer which holds everything back stops new stream data only.
#[test]
fn a_spent_pacer_stops_new_data_only() {
    let mut pair = Pair::new(Setup::default());
    pair.client.streams().write(&[1; 8000]);
    pair.limit = 0;
    pair.run(500);
    let server = pair.server.as_mut().expect("accepted");
    // The handshake, HANDSHAKE_DONE, NEW_TOKEN and acknowledgements went.
    assert_eq!(server.state(), State::Confirmed);
    assert_eq!(server.streams().received_len(), 0);
    assert!(!pair.tokens.is_empty());
    let space = crate::recovery::Space::Application;
    let client = pair.client.recovery();
    assert_eq!(
        client
            .sent_packets(space)
            .filter(|p| p.ack_eliciting)
            .count(),
        0
    );
    assert_eq!(
        server
            .recovery()
            .sent_packets(space)
            .filter(|p| p.ack_eliciting)
            .count(),
        0
    );
    pair.limit = 1;
    let now = crate::recovery::Time {
        ms: pair.now,
        ns: 0,
    };
    assert_eq!(pair.client.transmit(now, 1).len(), 1);
    pair.limit = 64;
    pair.run(2_000);
    let server = pair.server.as_mut().expect("accepted");
    assert!(server.streams().received_len() > 0);
}

#[test]
fn a_reset_does_not_wait_for_the_pacer() {
    let mut pair = Pair::new(Setup::default());
    pair.client.streams().write(&[1; 100]);
    pair.run(2_000);
    let now = crate::recovery::Time {
        ms: pair.now,
        ns: u64::from(pair.now) * 1_000_000,
    };
    let server = pair.server.as_mut().expect("accepted");
    // What the server owes leaves first.
    server.transmit(now, usize::MAX);
    server.streams().mux.reset(0, 7);
    assert!(!server.transmit(now, 0).is_empty());
    assert_eq!(server.stream_datagrams(), 0);
}
