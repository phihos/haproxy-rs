//! Records made and opened by the kernel (`ktls on`): handing it the keys of a
//! connection, and what is left to do then, which is the records that are not
//! data.
//! C: ssl_sock.c: ha_ssl_read(), ha_ssl_write(), ha_ssl_ctrl(), with
//! OpenSSL's ktls record layer
//!
//! A connection which is to be handed over keeps to the records: nothing of
//! one is read before the one before it has been taken, so that there is a
//! moment at which rustls holds nothing. A server's is handed over when its
//! first data is read or written; a client's once it has read some, as the
//! session tickets of TLS 1.3 have arrived by then.

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Instant;

use nix::errno::Errno;
use nix::sys::socket::sockopt::{TcpTlsRx, TcpTlsTx, TcpUlp, TlsCryptoInfo};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, TlsGetRecordType, recvmsg, setsockopt};
use rustls::crypto::tls13::OkmBlock;
use rustls::{AlertDescription, ConnectionTrafficSecrets, KeyLog, SupportedCipherSuite};
use socket2::Socket;
use tokio::io::unix::AsyncFd;

use crate::meter;

/// The traffic secrets of TLS 1.3, from which those of a key update follow,
/// taken from what rustls tells its key log.
#[derive(Debug)]
pub(super) struct Traffic {
    /// Who else is told.
    inner: Arc<dyn KeyLog>,
    /// The client's and the server's.
    secrets: Mutex<[Vec<u8>; 2]>,
}

impl Traffic {
    pub(super) fn new(inner: Arc<dyn KeyLog>) -> Arc<Traffic> {
        Arc::new(Traffic {
            inner,
            secrets: Mutex::default(),
        })
    }

    fn take(&self) -> [Vec<u8>; 2] {
        std::mem::take(&mut self.secrets.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl KeyLog for Traffic {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let side = match label {
            "CLIENT_TRAFFIC_SECRET_0" => Some(0),
            "SERVER_TRAFFIC_SECRET_0" => Some(1),
            _ => None,
        };
        if let Some(side) = side {
            let mut secrets = self.secrets.lock().unwrap_or_else(PoisonError::into_inner);
            secrets[side] = secret.to_vec();
        }
        if self.inner.will_log(label) {
            self.inner.log(label, client_random, secret);
        }
    }
}

/// `tune.ssl.keyupdate-rate-limit`: the key updates a second which a peer may
/// send; 0 is no limit.
static KEY_UPDATES: AtomicU32 = AtomicU32::new(100);

pub fn limit_key_updates(rate: u32) {
    KEY_UPDATES.store(rate, Ordering::Relaxed);
}

/// What is left of a connection's allowance of key updates.
/// C: ssl_sock_keyupdate_ratelimit()
#[derive(Debug)]
struct Allowance {
    tokens: u32,
    since: Instant,
}

impl Allowance {
    fn take(&mut self, rate: u32, now: Instant) -> bool {
        if rate == 0 {
            return true;
        }
        let elapsed = now.saturating_duration_since(self.since).as_millis();
        let refill = u32::try_from(elapsed * u128::from(rate) / 1000).unwrap_or(u32::MAX);
        if refill > 0 {
            self.tokens = self.tokens.saturating_add(refill).min(rate);
            self.since = now;
        }
        let taken = self.tokens > 0;
        self.tokens = self.tokens.saturating_sub(1);
        taken
    }
}

/// How many records which are not data are taken at a time, before others get
/// a turn: a peer may send them without end.
const CONTROLS: usize = 32;

/// Where in the records the reading is.
#[derive(Debug, Default)]
pub(super) struct Frame {
    header: [u8; 5],
    have: usize,
    /// Bytes of the record's body still to come.
    left: usize,
}

impl Frame {
    /// The most the next read may take.
    pub(super) fn want(&self) -> usize {
        if self.have < 5 {
            5 - self.have
        } else {
            self.left
        }
    }

    pub(super) fn took(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.have < 5 {
                let n = (5 - self.have).min(bytes.len());
                self.header[self.have..self.have + n].copy_from_slice(&bytes[..n]);
                self.have += n;
                bytes = &bytes[n..];
                if self.have == 5 {
                    self.left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                }
            } else {
                let n = self.left.min(bytes.len());
                self.left -= n;
                bytes = &bytes[n..];
            }
            if self.have == 5 && self.left == 0 {
                self.have = 0;
            }
        }
    }

    pub(super) fn at_boundary(&self) -> bool {
        self.have == 0
    }
}

/// What is kept of a connection which may be handed over.
#[derive(Debug)]
pub(super) struct Wanted {
    pub(super) frame: Frame,
    pub(super) traffic: Arc<Traffic>,
    pub(super) client: bool,
    /// A client has read data.
    pub(super) read: bool,
}

/// The key and nonce of one direction as the kernel takes them.
fn crypto_info(
    version: u16,
    seq: u64,
    secrets: &ConnectionTrafficSecrets,
) -> Option<TlsCryptoInfo> {
    let rec_seq = seq.to_be_bytes();
    macro_rules! info {
        ($kind:ident, $type:ident, $cipher:ident, $key:ident, $iv:ident) => {{
            let (salt, rest) = $iv.as_ref().split_at_checked(size_of_val(&{
                // SAFETY: a structure of integers and byte arrays.
                let zeroed: libc::$type = unsafe { std::mem::zeroed() };
                zeroed.salt
            }))?;
            TlsCryptoInfo::$kind(libc::$type {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::$cipher,
                },
                iv: rest.try_into().ok()?,
                key: $key.as_ref().try_into().ok()?,
                salt: salt.try_into().ok()?,
                rec_seq,
            })
        }};
    }
    Some(match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => info!(
            Aes128Gcm,
            tls12_crypto_info_aes_gcm_128, TLS_CIPHER_AES_GCM_128, key, iv
        ),
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => info!(
            Aes256Gcm,
            tls12_crypto_info_aes_gcm_256, TLS_CIPHER_AES_GCM_256, key, iv
        ),
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => info!(
            Chacha20Poly1305,
            tls12_crypto_info_chacha20_poly1305, TLS_CIPHER_CHACHA20_POLY1305, key, iv
        ),
        _ => return None,
    })
}

/// The suites the kernel may be asked to take, by their number: the length of
/// the key, 0 for ChaCha20-Poly1305.
fn key_length(suite: SupportedCipherSuite) -> Option<usize> {
    match u16::from(suite.suite()) {
        0x1301 | 0xc02b | 0xc02f | 0x009e => Some(16),
        0x1302 | 0xc02c | 0xc030 | 0x009f => Some(32),
        0x1303 | 0xcca8..=0xccaa => Some(0),
        _ => None,
    }
}

/// Whether the kernel takes keys of this version and length, asked once on a
/// connection of our own: a connection's own keys can be had from rustls only
/// by giving it up, and then there is no way back to the records in user
/// space.
fn kernel_takes(version: u16, key: usize) -> bool {
    static FOUND: [OnceLock<bool>; 6] = [const { OnceLock::new() }; 6];
    let index = usize::from(version == 0x0304) * 3 + key / 16;
    if let Some(&found) = FOUND[index].get() {
        return found;
    }
    // Without the sockets to ask on, as out of descriptors, the next
    // connection asks again.
    let probe = || -> io::Result<bool> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let socket = std::net::TcpStream::connect(listener.local_addr()?)?;
        let _peer = listener.accept()?;
        setsockopt(&socket, TcpUlp::default(), b"tls")?;
        Ok(set_zero_keys(&socket, version, key))
    };
    probe().is_ok_and(|found| *FOUND[index].get_or_init(|| found))
}

/// Whether both directions of the socket take keys of zeroes.
fn set_zero_keys(socket: &std::net::TcpStream, version: u16, key: usize) -> bool {
    let tls = libc::tls_crypto_info {
        version,
        cipher_type: 0,
    };
    let info = match key {
        16 => TlsCryptoInfo::Aes128Gcm(libc::tls12_crypto_info_aes_gcm_128 {
            info: libc::tls_crypto_info {
                cipher_type: libc::TLS_CIPHER_AES_GCM_128,
                ..tls
            },
            iv: [0; 8],
            key: [0; 16],
            salt: [0; 4],
            rec_seq: [0; 8],
        }),
        32 => TlsCryptoInfo::Aes256Gcm(libc::tls12_crypto_info_aes_gcm_256 {
            info: libc::tls_crypto_info {
                cipher_type: libc::TLS_CIPHER_AES_GCM_256,
                ..tls
            },
            iv: [0; 8],
            key: [0; 32],
            salt: [0; 4],
            rec_seq: [0; 8],
        }),
        _ => TlsCryptoInfo::Chacha20Poly1305(libc::tls12_crypto_info_chacha20_poly1305 {
            info: libc::tls_crypto_info {
                cipher_type: libc::TLS_CIPHER_CHACHA20_POLY1305,
                ..tls
            },
            iv: [0; 12],
            key: [0; 32],
            salt: [],
            rec_seq: [0; 8],
        }),
    };
    setsockopt(socket, TcpTlsTx, &info).is_ok() && setsockopt(socket, TcpTlsRx, &info).is_ok()
}

/// What can be asked of rustls before a connection is given up.
pub(super) struct Offer {
    pub(super) suite: SupportedCipherSuite,
    pub(super) version: u16,
}

impl Offer {
    /// Attaches the kernel's TLS to the socket, if both take the connection.
    /// Else it stays as it is, without a word, as with C.
    pub(super) fn attach(&self, socket: &Socket) -> bool {
        key_length(self.suite).is_some_and(|key| {
            setsockopt(socket, TcpUlp::default(), b"tls").is_ok() && kernel_takes(self.version, key)
        })
    }
}

/// A connection whose records the kernel does.
#[derive(Debug)]
pub(super) struct Records {
    version: u16,
    suite: SupportedCipherSuite,
    client: bool,
    /// The client's and the server's traffic secret of TLS 1.3.
    secrets: [Vec<u8>; 2],
    eof: bool,
    closing: bool,
    failed: bool,
    /// The peer has asked for a key update, which goes before what is written
    /// next: not while only a splice writes, as with C, whose library sends
    /// it when it writes. Asking again before that asks for nothing more.
    update: bool,
    /// What has arrived of a record which is not data.
    control: Vec<u8>,
    allowance: Allowance,
    /// Alerts in a row which were only warnings.
    warnings: u8,
}

/// An error of the TLS layer, as an I/O error.
fn broken(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

impl Records {
    pub(super) fn new(offer: &Offer, client: bool, secrets: &Traffic) -> Records {
        Records {
            version: offer.version,
            suite: offer.suite,
            client,
            secrets: secrets.take(),
            eof: false,
            closing: false,
            failed: false,
            update: false,
            control: Vec::new(),
            warnings: 0,
            allowance: Allowance {
                tokens: KEY_UPDATES.load(Ordering::Relaxed),
                since: Instant::now(),
            },
        }
    }

    /// Without keys nothing more can be said or heard.
    pub(super) fn lost(&mut self) {
        self.failed = true;
    }

    /// Gives the kernel the keys of both directions.
    pub(super) fn start(&mut self, socket: &Socket, secrets: rustls::ExtractedSecrets) {
        let (tx, rx) = (secrets.tx, secrets.rx);
        let set = |seq, secrets: &ConnectionTrafficSecrets, send: bool| {
            let Some(info) = crypto_info(self.version, seq, secrets) else {
                return false;
            };
            match send {
                true => setsockopt(socket, TcpTlsTx, &info).is_ok(),
                false => setsockopt(socket, TcpTlsRx, &info).is_ok(),
            }
        };
        self.failed = !(set(tx.0, &tx.1, true) && set(rx.0, &rx.1, false));
    }

    /// The keys after a key update of one direction: false if the kernel does
    /// not take new ones, as before Linux 6.14.
    fn update_keys(&mut self, socket: &Socket, send: bool) -> bool {
        let side = usize::from(self.client != send);
        let Some(key_len) = key_length(self.suite) else {
            return false;
        };
        let SupportedCipherSuite::Tls13(suite) = self.suite else {
            return false;
        };
        let secret = &self.secrets[side];
        if secret.is_empty() {
            return false;
        }
        let expand = |secret: &[u8], label: &[u8], out: &mut [u8]| {
            let length = u16::try_from(out.len()).unwrap_or_default().to_be_bytes();
            let label_length = [6 + u8::try_from(label.len()).unwrap_or_default()];
            suite
                .hkdf_provider
                .expander_for_okm(&OkmBlock::new(secret))
                .expand_slice(&[&length, &label_length, b"tls13 ", label, &[0]], out)
                .is_ok()
        };
        let mut next = vec![0; secret.len()];
        let mut key = [0; 32];
        let mut iv = [0; 12];
        let key_len = if key_len == 0 { 32 } else { key_len };
        if !expand(secret, b"traffic upd", &mut next)
            || !expand(&next, b"key", &mut key[..key_len])
            || !expand(&next, b"iv", &mut iv)
        {
            return false;
        }
        let iv = rustls::crypto::cipher::Iv::copy(&iv);
        let info = match (key_length(self.suite), key_len) {
            (Some(0), _) => crypto_info(
                self.version,
                0,
                &ConnectionTrafficSecrets::Chacha20Poly1305 {
                    key: key.into(),
                    iv,
                },
            ),
            (_, 32) => crypto_info(
                self.version,
                0,
                &ConnectionTrafficSecrets::Aes256Gcm {
                    key: key.into(),
                    iv,
                },
            ),
            _ => {
                let iv = iv.as_ref();
                let (Ok(salt), Ok(rest), Ok(key)) =
                    (iv[..4].try_into(), iv[4..].try_into(), key[..16].try_into())
                else {
                    return false;
                };
                Some(TlsCryptoInfo::Aes128Gcm(
                    libc::tls12_crypto_info_aes_gcm_128 {
                        info: libc::tls_crypto_info {
                            version: self.version,
                            cipher_type: libc::TLS_CIPHER_AES_GCM_128,
                        },
                        iv: rest,
                        key,
                        salt,
                        rec_seq: [0; 8],
                    },
                ))
            }
        };
        self.secrets[side] = next;
        info.is_some_and(|info| match send {
            true => setsockopt(socket, TcpTlsTx, &info).is_ok(),
            false => setsockopt(socket, TcpTlsRx, &info).is_ok(),
        })
    }

    /// Whether a read says so without the socket.
    pub(super) fn ended(&self) -> bool {
        self.eof || self.failed
    }

    /// Gives the connection up, telling the peer why.
    fn fail(
        &mut self,
        socket: &Socket,
        alert: AlertDescription,
        error: rustls::Error,
    ) -> io::Error {
        self.failed = true;
        let _ = send_record(socket.as_raw_fd(), 21, &[2, u8::from(alert)]);
        broken(error)
    }

    fn unexpected(&mut self, socket: &Socket) -> io::Error {
        let error = rustls::Error::General("unexpected message".into());
        self.fail(socket, AlertDescription::UnexpectedMessage, error)
    }

    /// Takes what has arrived of a record which is not data.
    fn take_control(
        &mut self,
        socket: &Socket,
        kind: TlsGetRecordType,
        bytes: &[u8],
    ) -> io::Result<()> {
        self.control.extend_from_slice(bytes);
        match kind {
            TlsGetRecordType::Alert => {
                let &[level, description] = self.control.as_slice() else {
                    if self.control.len() > 2 {
                        return Err(self.unexpected(socket));
                    }
                    return Ok(());
                };
                self.control.clear();
                let alert = AlertDescription::from(description);
                match alert {
                    AlertDescription::CloseNotify if self.version == 0x0304 || level == 1 => {
                        self.eof = true;
                    }
                    _ if level == 1 && self.version != 0x0304
                        || alert == AlertDescription::UserCanceled && self.version == 0x0304 =>
                    {
                        // C: MAX_WARN_ALERT_COUNT
                        self.warnings += 1;
                        if self.warnings >= 5 {
                            return Err(self.unexpected(socket));
                        }
                    }
                    _ => {
                        self.failed = true;
                        return Err(broken(rustls::Error::AlertReceived(alert)));
                    }
                }
            }
            TlsGetRecordType::Handshake => {
                self.warnings = 0;
                while let Some(&[kind, a, b, c]) = self.control.first_chunk() {
                    let length = u32::from_be_bytes([0, a, b, c]) as usize;
                    if length > 0x1_0000 {
                        return Err(self.unexpected(socket));
                    }
                    if self.control.len() < 4 + length {
                        break;
                    }
                    let message: Vec<u8> = self.control.drain(..4 + length).collect();
                    match kind {
                        // A new session ticket, which is not kept.
                        4 if self.client && self.version == 0x0304 => {}
                        // A key update, which ends its record.
                        24 if self.version == 0x0304 && self.control.is_empty() => {
                            self.key_update(socket, &message[4..])?;
                        }
                        _ => return Err(self.unexpected(socket)),
                    }
                }
            }
            _ => return Err(self.unexpected(socket)),
        }
        Ok(())
    }

    fn key_update(&mut self, socket: &Socket, body: &[u8]) -> io::Result<()> {
        let &[requested @ (0 | 1)] = body else {
            let error = rustls::Error::General("bad key update".into());
            return Err(self.fail(socket, AlertDescription::IllegalParameter, error));
        };
        let rate = KEY_UPDATES.load(Ordering::Relaxed);
        if !self.allowance.take(rate, Instant::now()) {
            // Killed, without a word to the peer.
            self.failed = true;
            return Err(broken(rustls::Error::General(
                "too many key updates".into(),
            )));
        }
        if !self.update_keys(socket, false) {
            let error = rustls::Error::General("key update".into());
            return Err(self.fail(socket, AlertDescription::InternalError, error));
        }
        self.update |= requested == 1;
        Ok(())
    }

    /// The key update the peer has asked for, if it goes out now.
    fn send_update(&mut self, socket: &Socket) -> io::Result<()> {
        if !self.update {
            return Ok(());
        }
        match send_record(socket.as_raw_fd(), 22, &[24, 0, 0, 1, 0]) {
            Ok(_) => {}
            Err(Errno::EAGAIN) => return Ok(()),
            Err(error) => return Err(io::Error::from(error)),
        }
        self.update = false;
        if !self.update_keys(socket, true) {
            self.failed = true;
            return Err(broken(rustls::Error::General("key update".into())));
        }
        Ok(())
    }

    /// Reads data which has arrived: `WouldBlock` if there is none, nothing at
    /// the end.
    pub(super) fn try_read(&mut self, socket: &Socket, buf: &mut [u8]) -> io::Result<usize> {
        for _ in 0..CONTROLS {
            if let Some(read) = self.next_record(socket, buf)? {
                return Ok(read);
            }
        }
        Err(io::ErrorKind::WouldBlock.into())
    }

    /// Takes the next record: `None` if it was not data.
    fn next_record(&mut self, socket: &Socket, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if self.failed {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        if self.eof || buf.is_empty() {
            return Ok(Some(0));
        }
        let mut space = nix::cmsg_space!(TlsGetRecordType);
        let (read, kind) = {
            let mut iov = [IoSliceMut::new(buf)];
            let received = recvmsg::<()>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut space),
                MsgFlags::MSG_DONTWAIT,
            );
            let message = match received {
                Ok(message) => message,
                Err(Errno::EBADMSG) => {
                    let error = rustls::Error::DecryptError;
                    return Err(self.fail(socket, AlertDescription::BadRecordMac, error));
                }
                Err(Errno::EMSGSIZE) => {
                    let error = rustls::Error::PeerSentOversizedRecord;
                    return Err(self.fail(socket, AlertDescription::RecordOverflow, error));
                }
                Err(Errno::EINVAL) => {
                    let error = rustls::Error::General("wrong version number".into());
                    return Err(self.fail(socket, AlertDescription::ProtocolVersion, error));
                }
                Err(error) => return Err(error.into()),
            };
            let kind = message.cmsgs().ok().and_then(|mut all| {
                all.find_map(|c| match c {
                    ControlMessageOwned::TlsGetRecordType(kind) => Some(kind),
                    _ => None,
                })
            });
            (message.bytes, kind)
        };
        match kind {
            None | Some(TlsGetRecordType::ApplicationData) => {
                // The peer closed without `close_notify`, which C takes
                // as the end all the same.
                self.eof |= read == 0;
                if read > 0 {
                    self.warnings = 0;
                }
                Ok(Some(read))
            }
            Some(kind) => {
                self.take_control(socket, kind, &buf[..read])?;
                Ok(None)
            }
        }
    }

    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..CONTROLS {
            if self.failed {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let mut guard = ready!(io.poll_read_ready(cx))?;
            let space = buf.initialize_unfilled();
            match guard.try_io(|io| self.next_record(io.get_ref(), space)) {
                Ok(read) => {
                    if let Some(read) = read? {
                        buf.advance(read);
                        return Poll::Ready(Ok(()));
                    }
                }
                Err(_would_block) => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Takes some of `data`, as far as the socket does.
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        io: &AsyncFd<Socket>,
        data: &[u8],
        more: bool,
    ) -> Poll<io::Result<usize>> {
        if self.failed || self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let flags = libc::MSG_NOSIGNAL | if more { libc::MSG_MORE } else { 0 };
        loop {
            let mut guard = ready!(io.poll_write_ready(cx))?;
            let sent = guard.try_io(|io| {
                self.send_update(io.get_ref())?;
                if self.update {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                io.get_ref().send_with_flags(data, flags)
            });
            match sent {
                Ok(sent) => {
                    if let Ok(sent) = &sent {
                        meter::count_sent(*sent);
                    }
                    return Poll::Ready(sent);
                }
                Err(_would_block) => {}
            }
        }
    }

    /// Sends `close_notify`, as far as the socket takes it at once.
    pub(super) fn close_notify(&mut self, socket: &Socket) {
        if !self.failed && !std::mem::replace(&mut self.closing, true) {
            let _ = send_record(socket.as_raw_fd(), 21, &[1, 0]);
        }
    }
}

/// Sends a record which is not data.
fn send_record(socket: RawFd, kind: u8, data: &[u8]) -> Result<usize, Errno> {
    /// A `cmsghdr` with one byte after it, aligned as it has to be.
    #[repr(C)]
    struct Control {
        header: libc::cmsghdr,
        kind: [u8; 8],
    }
    // SAFETY: structures of integers and pointers, for which zero is a value.
    let (mut control, mut message): (Control, libc::msghdr) = unsafe { std::mem::zeroed() };
    control.header.cmsg_level = libc::SOL_TLS;
    control.header.cmsg_type = libc::TLS_SET_RECORD_TYPE;
    // SAFETY: CMSG_LEN only computes.
    control.header.cmsg_len = unsafe { libc::CMSG_LEN(1) } as _;
    control.kind[0] = kind;
    let mut slice = [IoSlice::new(data)];
    message.msg_iov = slice.as_mut_ptr().cast();
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut control).cast();
    // SAFETY: CMSG_SPACE only computes.
    message.msg_controllen = unsafe { libc::CMSG_SPACE(1) } as _;
    // SAFETY: what `message` points to lives until the call returns, and
    // `IoSlice` has the layout of `iovec`.
    let sent = unsafe {
        libc::sendmsg(
            socket,
            &raw const message,
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        )
    };
    Errno::result(sent).map(isize::cast_unsigned)
}

#[cfg(test)]
mod tests {
    use super::{Allowance, Frame};
    use std::time::{Duration, Instant};

    #[test]
    fn key_updates_refill_with_time() {
        let start = Instant::now();
        let mut allowance = Allowance {
            tokens: 2,
            since: start,
        };
        assert!(allowance.take(2, start) && allowance.take(2, start));
        assert!(!allowance.take(2, start));
        assert!(allowance.take(2, start + Duration::from_millis(600)));
        assert!(!allowance.take(2, start + Duration::from_millis(600)));
        assert!(allowance.take(0, start));
    }

    #[test]
    fn frame_follows_records_split_anywhere() {
        let records = [23, 3, 3, 0, 2, 9, 9, 21, 3, 3, 0, 0, 22, 3, 3, 0, 1, 7];
        for step in 1..records.len() {
            let mut frame = Frame::default();
            for piece in records.chunks(step) {
                frame.took(piece);
            }
            assert!(frame.at_boundary(), "{step}");
        }
        let mut frame = Frame::default();
        frame.took(&records[..3]);
        assert_eq!((frame.at_boundary(), frame.want()), (false, 2));
        frame.took(&records[3..5]);
        assert_eq!((frame.at_boundary(), frame.want()), (false, 2));
    }
}
