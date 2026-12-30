//! Connections over real sockets.

use std::net::{Ipv4Addr, TcpListener as StdListener};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnix;

use hap_core::addr::Address;
use hap_net::{
    AcceptOptions, Accepted, BindOptions, ClientOptions, ConnectErrorKind, ConnectOptions,
    Endpoint, ErrorCode, Listener, PortRange, SourceBind, StreamError, Transport, bind_receiver,
    connect, make_proxy_v1, recv_proxy, send_fd,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LOCALHOST: Address = Address::V4(Ipv4Addr::LOCALHOST);

fn runtime<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn listener(address: Address, inherited: Option<OwnedFd>) -> Listener {
    let options = BindOptions {
        backlog: 8,
        ..BindOptions::default()
    };
    let endpoint = Endpoint {
        address,
        port: 0,
        mptcp: false,
        datagram: false,
    };
    let (_, receiver) = bind_receiver(&endpoint, inherited, &options);
    let (_, receiver) = receiver.expect("bound").listen(&options);
    Listener::new(receiver.expect("listening")).expect("register")
}

async fn pair(
    listener: &Listener,
    address: &Address,
    port: u16,
    options: &ConnectOptions,
) -> (Transport, Accepted) {
    let client = connect(address, port, options).expect("connect");
    let accept_options = AcceptOptions::default();
    let (client, server) = tokio::join!(client.established(), listener.accept(&accept_options));
    (client.expect("established"), server.expect("accepted"))
}

#[test]
fn tcp_half_close_and_addresses() {
    runtime(async {
        let listener = listener(LOCALHOST, None);
        let port = listener.local_address().expect("name").port;
        let (mut client, accepted) =
            pair(&listener, &LOCALHOST, port, &ConnectOptions::default()).await;
        let mut server = accepted.transport;
        server.apply_client_options(&ClientOptions::default());
        assert_eq!(accepted.peer, client.local_address().expect("local"));
        assert_eq!(server.destination_address().expect("name").port, port);
        client.write_all(b"ping").await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut data = Vec::new();
        server.read_to_end(&mut data).await.expect("read");
        assert_eq!(data, b"ping");
        server.write_all(b"pong").await.expect("write");
        assert!(client.linger_risk());
        drop(server);
        data.clear();
        client.read_to_end(&mut data).await.expect("read");
        assert_eq!(data, b"pong");
        // The server closed first, closing normally is safe now.
        assert!(!client.linger_risk());
    });
}

#[test]
fn lingering_close_resets() {
    runtime(async {
        let listener = listener(LOCALHOST, None);
        let port = listener.local_address().expect("name").port;
        let (client, accepted) =
            pair(&listener, &LOCALHOST, port, &ConnectOptions::default()).await;
        let mut server = accepted.transport;
        drop(client);
        let error = server.read(&mut [0; 1]).await.expect_err("reset");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    });
}

#[test]
fn refused() {
    let port = StdListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("port")
        .port();
    runtime(async {
        let error = match connect(&LOCALHOST, port, &ConnectOptions::default()) {
            Ok(attempt) => attempt.established().await.expect_err("refused"),
            Err(error) => error,
        };
        assert_eq!(error.stream_error(), StreamError::ServerClose);
        assert!(matches!(
            error.0,
            ConnectErrorKind::Failed(libc::ECONNREFUSED)
                | ConnectErrorKind::Refused(libc::ECONNREFUSED)
        ));
    });
}

#[test]
fn a_silenced_connection_says_nothing_and_is_reset() {
    runtime(async {
        let listener = listener(LOCALHOST, None);
        let port = listener.local_address().expect("name").port;
        let options = ConnectOptions {
            silent: true,
            ..ConnectOptions::default()
        };
        let (mut client, accepted) = pair(&listener, &LOCALHOST, port, &options).await;
        let mut server = accepted.transport;
        client.shutdown().await.expect("silenced");
        let mut byte = [0; 1];
        let wait = std::time::Duration::from_millis(50);
        let read = tokio::time::timeout(wait, server.read(&mut byte)).await;
        assert!(read.is_err(), "no FIN");
        drop(client);
        let error = server.read(&mut byte).await.expect_err("reset");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    });
}

#[test]
fn source_and_port_range() {
    runtime(async {
        let listener = listener(LOCALHOST, None);
        let port = listener.local_address().expect("name").port;
        // A port that was free a moment ago.
        let free = StdListener::bind("127.0.0.2:0")
            .and_then(|l| l.local_addr())
            .expect("port")
            .port();
        let options = ConnectOptions {
            source: Some(SourceBind {
                address: Some(Ipv4Addr::new(127, 0, 0, 2).into()),
                port: 0,
                port_range: Some(PortRange::new(free, free)),
                interface: None,
                transparent: None,
            }),
            ..ConnectOptions::default()
        };
        let (client, accepted) = pair(&listener, &LOCALHOST, port, &options).await;
        assert_eq!(accepted.peer.port, free);
        let error = connect(&LOCALHOST, port, &options).expect_err("range used up");
        assert_eq!(error.code(), ErrorCode::PortRange);
        assert_eq!(error.stream_error(), StreamError::Resource);
        let report = error.report("be", 100);
        assert_eq!(
            report.alert.as_deref(),
            Some("Cannot bind to source address before connect() for backend be. Aborting.")
        );
        drop(client);
    });
}

#[test]
fn unix_stream_with_proxy_header() {
    let name = format!("hap-net-streams-{}", std::process::id()).into_bytes();
    runtime(async {
        let address = Address::Abnsz(name);
        let listener = listener(address.clone(), None);
        let (mut client, accepted) = pair(&listener, &address, 0, &ConnectOptions::default()).await;
        let mut server = accepted.transport;
        assert_eq!(server.local_address().expect("name").address, address);
        let line = make_proxy_v1(None, 100).expect("line");
        client.write_all(&line).await.expect("write");
        client.write_all(b"data").await.expect("write");
        let header = recv_proxy(&mut server, 16384).await.expect("header");
        assert_eq!(header.len, line.len());
        let mut data = [0; 4];
        server.read_exact(&mut data).await.expect("read");
        assert_eq!(&data, b"data");
    });
}

#[test]
fn socket_pairs() {
    let (ours, theirs) = StdUnix::pair().expect("pair");
    let channel = ours.as_raw_fd();
    runtime(async {
        let listener = listener(Address::Sockpair(theirs.as_raw_fd()), Some(theirs.into()));
        let address = Address::Sockpair(channel);
        let (mut client, accepted) = pair(&listener, &address, 0, &ConnectOptions::default()).await;
        let mut server = accepted.transport;
        client.write_all(b"x").await.expect("write");
        assert_eq!(server.read_u8().await.expect("read"), b'x');
        // Any descriptor can be passed on.
        send_fd(channel, &std::io::stdin()).expect("send");
    });
}

#[test]
fn a_socket_disconnected_while_watched_is_registered_anew() {
    runtime(async {
        let options = BindOptions {
            backlog: 8,
            ..BindOptions::default()
        };
        let endpoint = Endpoint {
            address: LOCALHOST,
            port: 0,
            mptcp: false,
            datagram: false,
        };
        let (_, receiver) = bind_receiver(&endpoint, None, &options);
        let (_, receiver) = receiver.expect("bound").listen(&options);
        let receiver = receiver.expect("listening");
        let watch = || Listener::new(receiver.try_clone().expect("copy")).expect("register");
        let listener = watch();
        receiver.suspend().expect("disconnect");
        // The runtime hears of it, and only then does the socket listen again.
        let _ = listener.pending().await.expect("ready");
        receiver.resume(8).expect("listen");
        // A port the system chose is given up with the disconnection.
        let port = listener.local_address().expect("name").port;
        let nothing = listener.pending().await.expect("still ready");
        assert!(nothing.accept(&AcceptOptions::default()).is_none());
        assert!(listener.is_stale());

        let listener = watch();
        let (_client, _accepted) =
            pair(&listener, &LOCALHOST, port, &ConnectOptions::default()).await;
        assert!(!listener.is_stale());
    });
}
