//! A transport against a rustls client over a socket pair.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, SignatureScheme,
};
use socket2::Socket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Step, Transport};

const CERTIFICATE: &[u8] = include_bytes!("../../testdata/tls.cert.der");
const KEY: &[u8] = include_bytes!("../../testdata/tls.key.der");

#[derive(Debug)]
struct Trusting;

impl ServerCertVerifier for Trusting {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn server() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls_graviola::default_provider());
    let key = PrivateKeyDer::try_from(KEY.to_vec()).expect("key");
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![CERTIFICATE.to_vec().into()], key)
            .expect("certificate"),
    )
}

/// A client on a thread, which does `run` with its connection.
fn client<S: Read + Write + Send + 'static, T: Send + 'static>(
    socket: S,
    run: impl FnOnce(&mut rustls::Stream<ClientConnection, S>) -> T + Send + 'static,
) -> thread::JoinHandle<T> {
    thread::spawn(move || {
        let provider = Arc::new(rustls_graviola::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Trusting))
            .with_no_client_auth();
        let name = ServerName::try_from("x").expect("name");
        let mut connection = ClientConnection::new(Arc::new(config), name).expect("client");
        let mut socket = socket;
        let mut stream = rustls::Stream::new(&mut connection, &mut socket);
        run(&mut stream)
    })
}

fn pair() -> (Transport, UnixStream) {
    let (ours, theirs) = UnixStream::pair().expect("pair");
    ours.set_nonblocking(true).expect("nonblocking");
    let transport = Transport::new(Socket::from(std::os::fd::OwnedFd::from(ours)), false);
    (transport.expect("transport"), theirs)
}

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(test);
}

#[test]
fn data_arrives_whole_for_a_slow_reader_and_ends_with_close_notify() {
    run(async {
        let (mut transport, theirs) = pair();
        let sent: Vec<u8> = (0..1_000_000_u32).map(|i| (i % 251) as u8).collect();
        let expected = sent.clone();
        let client = client(theirs, move |stream| {
            stream.write_all(b"ping").expect("write");
            thread::sleep(std::time::Duration::from_millis(100));
            let mut got = Vec::new();
            // Without `close_notify` this is an error.
            stream.read_to_end(&mut got).expect("read");
            assert_eq!(got, expected);
        });
        transport
            .accept_tls(&mut Default::default(), false, false, |_, _| Ok(server()))
            .await
            .expect("handshake");
        let mut ping = [0; 4];
        transport.read_exact(&mut ping).await.expect("read");
        assert_eq!(&ping, b"ping");
        transport.write_all(&sent).await.expect("write");
        transport.shutdown().await.expect("shutdown");
        client.join().expect("client");
    });
}

#[test]
fn records_of_an_unfinished_message_wait_for_more_of_it() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let theirs = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let (ours, _) = listener.accept().expect("accept");
        ours.set_nonblocking(true).expect("nonblocking");
        let mut transport = Transport::new(Socket::from(ours), false).expect("transport");
        let patience = theirs.try_clone().expect("clone");
        let (held, told) = std::sync::mpsc::channel();
        let client = client(theirs, move |stream| {
            stream.write_all(b"ping").expect("write");
            told.recv().expect("written");
            // The system holds a part back for 200 ms at most.
            let short = std::time::Duration::from_millis(20);
            patience.set_read_timeout(Some(short)).expect("timeout");
            let waiting = stream.read(&mut [0; 8]).expect_err("held back");
            patience.set_read_timeout(None).expect("timeout");
            let mut got = [0; 8];
            stream.read_exact(&mut got).expect("read");
            assert_eq!(&got, b"partrest");
            waiting.kind()
        });
        transport
            .accept_tls(&mut Default::default(), false, false, |_, _| Ok(server()))
            .await
            .expect("handshake");
        let mut ping = [0; 4];
        transport.read_exact(&mut ping).await.expect("read");
        let more = transport.more_flag();
        more.store(true, Ordering::Relaxed);
        transport.write_all(b"part").await.expect("write");
        held.send(()).expect("client");
        // The client's look at the socket is over long before the system gives up.
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        more.store(false, Ordering::Relaxed);
        transport.write_all(b"rest").await.expect("write");
        assert_eq!(
            client.join().expect("client"),
            std::io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn a_watched_connection_tells_what_it_does_and_when_it_is_let_go() {
    run(async {
        let (mut transport, theirs) = pair();
        let client = client(theirs, |stream| {
            stream.write_all(b"ping").expect("write");
            let mut got = Vec::new();
            stream.read_to_end(&mut got).expect("read");
            stream.conn.send_close_notify();
            stream.flush().expect("close_notify");
        });
        transport
            .accept_tls(&mut Default::default(), false, false, |_, _| Ok(server()))
            .await
            .expect("handshake");
        let (tell, told) = std::sync::mpsc::channel();
        transport.watch_tls(Box::new(move |step| {
            tell.send(step).expect("told");
        }));
        let mut ping = [0; 4];
        transport.read_exact(&mut ping).await.expect("read");
        transport.write_all(b"pong").await.expect("write");
        transport.shutdown().await.expect("shutdown");
        let mut rest = Vec::new();
        transport.read_to_end(&mut rest).await.expect("the end");
        drop(transport);
        client.join().expect("client");
        let steps: Vec<Step> = told
            .into_iter()
            .filter(|step| !matches!(step, Step::Woken | Step::Empty))
            .collect();
        let read = Step::Read {
            bytes: 4,
            more: false,
        };
        assert_eq!(
            steps,
            [
                read,
                Step::Written(4),
                Step::Shutdown,
                Step::Notified,
                Step::Closed
            ]
        );
    });
}

#[test]
fn a_refused_hello_and_garbage_fail_the_handshake() {
    run(async {
        let (mut transport, theirs) = pair();
        let client = client(theirs, |stream| {
            stream.write_all(b"x").expect_err("refused")
        });
        let refused = transport
            .accept_tls(&mut Default::default(), false, false, |_, _| {
                Err::<Arc<ServerConfig>, _>(112)
            })
            .await;
        assert!(matches!(refused, Err(crate::HandshakeError::Refused)));
        let error = client.join().expect("client");
        assert!(error.to_string().contains("UnrecognisedName"), "{error}");

        let (mut transport, mut theirs) = pair();
        theirs.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("write");
        let failed = transport
            .accept_tls(&mut Default::default(), false, false, |_, _| Ok(server()))
            .await;
        assert!(matches!(
            failed,
            Err(crate::HandshakeError::Tls { first, .. }) if first.starts_with(b"GET ")
        ));
    });
}

/// Two connections of one client to one server: the first gets a ticket, the
/// second sends `early` with it. The server's side of the second is given to
/// `serve`, with what the client does after its early data in `after`.
fn resumed_with_early_data(
    early: &'static [u8],
    fixed_protocol: bool,
    // The handshake waits for the client to have left, and fails.
    gone: Option<std::sync::mpsc::Receiver<()>>,
    after: impl FnOnce(&mut rustls::Stream<ClientConnection, UnixStream>) + Send + 'static,
    serve: impl AsyncFnOnce(Transport),
) {
    let mut config = (*server()).clone();
    config.max_early_data_size = 1000;
    let config = Arc::new(config);
    run(async {
        let provider = Arc::new(rustls_graviola::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Trusting))
            .with_no_client_auth();
        client.enable_early_data = true;
        let client = Arc::new(client);
        let name = ServerName::try_from("x").expect("name");

        let (mut transport, theirs) = pair();
        let first = (client.clone(), name.clone());
        let ticketed = thread::spawn(move || {
            let mut connection = ClientConnection::new(first.0, first.1).expect("client");
            let mut socket = theirs;
            let mut stream = rustls::Stream::new(&mut connection, &mut socket);
            let mut got = [0; 1];
            stream.read_exact(&mut got).expect("read");
        });
        transport
            .accept_tls(&mut Default::default(), false, false, |_, _| {
                Ok(config.clone())
            })
            .await
            .expect("handshake");
        transport.write_all(b"x").await.expect("write");
        ticketed.join().expect("client");

        let (mut transport, mut theirs) = pair();
        let second = thread::spawn(move || {
            let mut connection = ClientConnection::new(client, name).expect("client");
            let mut writer = connection.early_data().expect("early data");
            writer.write_all(early).expect("write");
            // The ClientHello and the early data, and nothing more yet.
            while connection.wants_write() {
                connection.write_tls(&mut theirs).expect("write");
            }
            let mut stream = rustls::Stream::new(&mut connection, &mut theirs);
            after(&mut stream);
        });
        let accepted = transport
            .accept_tls(&mut Default::default(), fixed_protocol, false, |_, _| {
                if let Some(gone) = &gone {
                    gone.recv().expect("gone");
                }
                Ok(config.clone())
            })
            .await;
        assert_eq!(accepted.is_ok(), gone.is_none());
        serve(transport).await;
        second.join().expect("client");
    });
}

#[test]
fn early_data_is_handed_over_and_nothing_is_sent_before_the_handshake_ends() {
    let (go, gate) = std::sync::mpsc::channel::<()>();
    resumed_with_early_data(
        b"hello",
        true,
        None,
        move |stream| {
            // The flight is only finished once the server has read.
            gate.recv().expect("go");
            let mut got = [0; 6];
            stream.read_exact(&mut got).expect("read");
            assert_eq!(&got, b"answer");
            assert!(stream.conn.is_early_data_accepted());
        },
        async |mut transport| {
            let early = transport.early_data().expect("early data").clone();
            assert!(!early.is_complete());
            let mut got = [0; 5];
            transport.read_exact(&mut got).await.expect("read");
            assert_eq!(&got, b"hello");
            assert!(!early.is_complete());
            go.send(()).expect("go");
            transport.write_all(b"answer").await.expect("write");
            assert!(early.is_complete());
        },
    );
}

#[test]
fn without_a_protocol_the_handshake_ends_before_early_data_is_handed_over() {
    resumed_with_early_data(
        b"hello",
        false,
        None,
        |stream| {
            let mut got = [0; 1];
            stream.read_exact(&mut got).expect("read");
        },
        async |mut transport| {
            let early = transport.early_data().expect("early data").clone();
            assert!(early.is_complete());
            let mut got = [0; 5];
            transport.read_exact(&mut got).await.expect("read");
            assert_eq!(&got, b"hello");
            transport.write_all(b"x").await.expect("write");
        },
    );
}

#[test]
fn a_client_which_leaves_after_its_early_data_fails_the_handshake() {
    let (go, gate) = std::sync::mpsc::channel::<()>();
    resumed_with_early_data(
        b"hello",
        true,
        None,
        // Once the server has its early data, it takes the server's flight
        // and leaves without answering it. Were it gone before, the server
        // would read its end with the data and fail the handshake at once.
        move |stream| {
            gate.recv().expect("go");
            let mut flight = [0; 4096];
            let _ = stream.sock.read(&mut flight).expect("read");
        },
        async |mut transport| {
            let mut got = [0; 5];
            transport.read_exact(&mut got).await.expect("read");
            go.send(()).expect("go");
            transport.write_all(b"answer").await.expect_err("write");
        },
    );
}

#[test]
fn an_end_which_arrived_with_the_early_data_leaves_nothing_to_hand_over() {
    let (left, gone) = std::sync::mpsc::channel();
    resumed_with_early_data(
        b"hello",
        true,
        Some(gone),
        move |stream| {
            stream.sock.shutdown(Shutdown::Write).expect("shutdown");
            left.send(()).expect("left");
        },
        async |_| {},
    );
}

/// Our side as the client: a first connection for a session, then one with
/// early data against `second`, a server which takes it or not; `None` closes.
fn as_client(
    second: Option<u32>,
    without: crate::Without,
    serve: impl FnOnce(UnixStream, Option<Arc<ServerConfig>>) + Send + 'static,
    ours: impl AsyncFnOnce(Transport, std::sync::mpsc::Receiver<&'static str>),
) {
    let mut config = (*server()).clone();
    config.max_early_data_size = 1000;
    let first = Arc::new(config.clone());
    let second = second.map(|most| {
        config.max_early_data_size = most;
        Arc::new(config)
    });
    run(async {
        let provider = Arc::new(rustls_graviola::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Trusting))
            .with_no_client_auth();
        client.enable_early_data = true;
        let client = Arc::new(client);
        let name = ServerName::try_from("x").expect("name");

        let (mut transport, mut theirs) = pair();
        let ticketing = thread::spawn(move || {
            let mut connection = rustls::ServerConnection::new(first).expect("server");
            let mut stream = rustls::Stream::new(&mut connection, &mut theirs);
            let mut got = [0; 1];
            stream.read_exact(&mut got).expect("read");
            stream.write_all(b"y").expect("write");
        });
        transport
            .connect_tls(client.clone(), name.clone(), &mut Default::default())
            .await
            .expect("handshake");
        transport.write_all(b"x").await.expect("write");
        transport.read_exact(&mut [0; 1]).await.expect("read");
        ticketing.join().expect("server");

        let (mut transport, theirs) = pair();
        let (told, outcome) = std::sync::mpsc::channel();
        let done = Box::new(move |ended: crate::Ended<'_>| {
            let outcome = match ended.outcome {
                crate::Outcome::Completed => "completed",
                crate::Outcome::Rejected => "rejected",
                crate::Outcome::Failed(_) => "failed",
            };
            told.send(outcome).expect("told");
        });
        let serving = thread::spawn(move || serve(theirs, second));
        let early = transport
            .connect_tls_early(client, name, &mut Default::default(), without, done)
            .await
            .expect("started");
        assert_eq!(early, Some(true));
        ours(transport, outcome).await;
        serving.join().expect("server");
    });
}

#[test]
fn early_data_goes_first_and_the_rest_follows_the_handshake() {
    as_client(
        Some(1000),
        crate::Without::Wait,
        |mut socket, config| {
            let mut connection =
                rustls::ServerConnection::new(config.expect("a server")).expect("");
            let mut early = Vec::new();
            while connection.is_handshaking() {
                connection.complete_io(&mut socket).expect("handshake");
                if let Some(mut data) = connection.early_data() {
                    data.read_to_end(&mut early).expect("early data");
                }
            }
            // As much as the session allows, and the rest after it.
            assert_eq!(early, [b'e'; 1000]);
            let mut stream = rustls::Stream::new(&mut connection, &mut socket);
            let mut rest = [0; 500];
            stream.read_exact(&mut rest).expect("read");
            assert_eq!(rest, [b'e'; 500]);
            stream.write_all(b"answer").expect("write");
        },
        async |mut transport, outcome| {
            transport.write_all(&[b'e'; 1500]).await.expect("write");
            let mut got = [0; 6];
            transport.read_exact(&mut got).await.expect("read");
            assert_eq!(&got, b"answer");
            assert_eq!(outcome.try_recv(), Ok("completed"));
        },
    );
}

#[test]
fn refused_early_data_fails_the_connection_and_nothing_follows_it() {
    as_client(
        Some(0),
        crate::Without::Wait,
        |mut socket, config| {
            let mut connection =
                rustls::ServerConnection::new(config.expect("a server")).expect("");
            // It may be gone before the tickets are out.
            while connection.is_handshaking() && connection.complete_io(&mut socket).is_ok() {}
            let mut stream = rustls::Stream::new(&mut connection, &mut socket);
            // Neither what was refused nor what was written after it.
            let mut got = Vec::new();
            let _ = stream.read_to_end(&mut got);
            assert_eq!(got, b"");
        },
        async |mut transport, outcome| {
            transport.write_all(&[b'e'; 1500]).await.expect("write");
            let read = transport.read_exact(&mut [0; 1]).await;
            assert_eq!(
                read.map_err(|e| e.kind()),
                Err(std::io::ErrorKind::ConnectionReset)
            );
            assert!(transport.write_all(b"more").await.is_err());
            assert_eq!(outcome.try_recv(), Ok("rejected"));
        },
    );
}

#[test]
fn a_server_which_leaves_is_noticed_unless_the_connection_is_deaf_to_it() {
    for without in [crate::Without::Go, crate::Without::Unheard] {
        // A session with no early data: what is written is kept.
        let mut config = (*server()).clone();
        config.max_early_data_size = 0;
        run(async {
            let provider = Arc::new(rustls_graviola::default_provider());
            let client = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Trusting))
                .with_no_client_auth();
            let name = ServerName::try_from("x").expect("name");
            let (mut transport, theirs) = pair();
            let done = Box::new(|_: crate::Ended<'_>| {});
            let early = transport
                .connect_tls_early(
                    Arc::new(client),
                    name,
                    &mut Default::default(),
                    without,
                    done,
                )
                .await
                .expect("started");
            assert_eq!(early, Some(false));
            transport.write_all(b"request").await.expect("write");
            drop(theirs);
            let mut got = [0; 1];
            let read = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                transport.read(&mut got),
            );
            assert_eq!(read.await.is_err(), without == crate::Without::Unheard);
        });
    }
}
