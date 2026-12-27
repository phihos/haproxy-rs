//! The sessions of one server and server name, to be taken up again. C keeps
//! the last one of each server and thread and offers it only with the server
//! name it was made with; here each configuration has its own store, which is
//! made for one name.
//! C: ssl_sock.c: ssl_sess_new_srv_cb(), ssl_sock_srv_try_reuse_sess()

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rustls::NamedGroup;
use rustls::client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::ServerName;

/// How many TLS 1.3 tickets wait for a connection, each of which serves once.
const TICKETS: usize = 8;

/// What is said of a session of TLS 1.2 which rustls does not keep.
#[derive(Clone, Debug, Default)]
pub(super) struct Known {
    pub id: Vec<u8>,
    /// The group of its key exchange.
    pub group: Option<u16>,
}

#[derive(Default)]
struct Kept {
    known: Known,
    tls12: Option<Tls12ClientSessionValue>,
    tls13: VecDeque<Tls13ClientSessionValue>,
}

#[derive(Default)]
pub(super) struct Store(Mutex<Kept>, AtomicU64);

impl Store {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many tickets of TLS 1.3 there have ever been.
    pub(super) fn tickets(&self) -> u64 {
        self.1.load(Ordering::Relaxed)
    }

    pub(super) fn known(&self) -> Known {
        self.lock().known.clone()
    }

    pub(super) fn know(&self, known: Known) {
        self.lock().known = known;
    }

    /// After a handshake which failed (`ssl_sock_handle_hs_error()`).
    pub(super) fn forget(&self) {
        let mut kept = self.lock();
        kept.tls12 = None;
        kept.tls13.clear();
    }
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store")
    }
}

impl ClientSessionStore for Store {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.lock().tls12 = Some(value);
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.lock().tls12.clone()
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {
        self.lock().tls12 = None;
    }

    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        let mut kept = self.lock();
        if kept.tls13.len() == TICKETS {
            kept.tls13.pop_front();
        }
        kept.tls13.push_back(value);
        self.1.fetch_add(1, Ordering::Relaxed);
    }

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.lock().tls13.pop_back()
    }
}
