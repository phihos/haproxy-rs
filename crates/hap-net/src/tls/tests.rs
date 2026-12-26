//! A transport against a rustls client over a socket pair.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, SignatureScheme,
};
use socket2::Socket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::Transport;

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
fn client<T: Send + 'static>(
    socket: UnixStream,
    run: impl FnOnce(&mut rustls::Stream<ClientConnection, UnixStream>) -> T + Send + 'static,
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
            .accept_tls(&mut Default::default(), false, |_, _| Ok(server()))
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
fn a_refused_hello_and_garbage_fail_the_handshake() {
    run(async {
        let (mut transport, theirs) = pair();
        let client = client(theirs, |stream| {
            stream.write_all(b"x").expect_err("refused")
        });
        let refused = transport
            .accept_tls(&mut Default::default(), false, |_, _| {
                Err::<Arc<ServerConfig>, _>(112)
            })
            .await;
        assert!(matches!(refused, Err(crate::HandshakeError::Refused)));
        let error = client.join().expect("client");
        assert!(error.to_string().contains("UnrecognisedName"), "{error}");

        let (mut transport, mut theirs) = pair();
        theirs.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("write");
        let failed = transport
            .accept_tls(&mut Default::default(), false, |_, _| Ok(server()))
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
            .accept_tls(&mut Default::default(), false, |_, _| Ok(config.clone()))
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
        transport
            .accept_tls(&mut Default::default(), fixed_protocol, |_, _| {
                Ok(config.clone())
            })
            .await
            .expect("handshake");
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
    resumed_with_early_data(
        b"hello",
        true,
        // It takes the server's flight and leaves without answering it.
        |stream| {
            let mut flight = [0; 4096];
            let _ = stream.sock.read(&mut flight).expect("read");
        },
        async |mut transport| {
            let mut got = [0; 5];
            transport.read_exact(&mut got).await.expect("read");
            transport.write_all(b"answer").await.expect_err("write");
        },
    );
}
