//! The sessions of one server, to be taken up again. C keeps the last one of
//! each thread, offers it only with the server name it was made with, and lets
//! a thread which has none take that of the thread which had one first.
//! C: ssl_sock.c: ssl_sess_new_srv_cb(), ssl_sock_srv_try_reuse_sess()

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustls::NamedGroup;
use rustls::client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::ServerName;

use super::verify::Verifier;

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
struct Slot {
    /// The server name its sessions were made with.
    sni: Option<Vec<u8>>,
    /// What verified the server: rustls takes a session up again only with
    /// the same one, so the configurations of all threads have to share it.
    verifier: Option<Arc<Verifier>>,
    known: Known,
    tls12: Option<Tls12ClientSessionValue>,
    tls13: VecDeque<Tls13ClientSessionValue>,
    /// How many tickets of TLS 1.3 there have ever been.
    tickets: u64,
}

impl Slot {
    fn is_empty(&self) -> bool {
        self.tls12.is_none() && self.tls13.is_empty()
    }

    fn clear(&mut self) {
        self.tls12 = None;
        self.tls13.clear();
    }

    /// What is kept from now on goes with `sni`.
    fn named(&mut self, sni: Option<&[u8]>) -> &mut Slot {
        if self.sni.as_deref() != sni {
            self.clear();
            self.known = Known::default();
            self.sni = sni.map(<[u8]>::to_vec);
        }
        self
    }
}

#[derive(Default)]
struct Kept {
    /// One for each thread which has connected.
    slots: Vec<Slot>,
    /// The thread which had a session first (`last_ssl_sess_tid`).
    first: Option<usize>,
}

impl Kept {
    fn slot(&mut self, thread: usize) -> &mut Slot {
        if thread >= self.slots.len() {
            self.slots.resize_with(thread + 1, Slot::default);
        }
        &mut self.slots[thread]
    }

    /// The slot whose session a connection of `thread` to `sni` offers: its
    /// own if it has one at all, else the first one's.
    ///
    /// A TLS 1.3 ticket which rustls has taken is gone, where OpenSSL offers
    /// its session again: a slot emptied that way is made up for by another.
    fn offering(&mut self, thread: usize, sni: Option<&[u8]>) -> Option<&mut Slot> {
        let owner = if self.slot(thread).is_empty() {
            let first = self.first?;
            if self.slot(first).is_empty() {
                let other = |s: &Slot| !s.is_empty() && s.sni.as_deref() == sni;
                self.slots.iter().position(other)?
            } else {
                first
            }
        } else {
            thread
        };
        let slot = self.slots.get_mut(owner)?;
        (slot.sni.as_deref() == sni).then_some(slot)
    }

    /// A session has been put into the slot of `thread`.
    fn stored(&mut self, thread: usize) {
        self.first.get_or_insert(thread);
    }
}

/// What all connections to one server keep and offer.
#[derive(Default)]
pub(super) struct Sessions(Mutex<Kept>);

impl Sessions {
    fn lock(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The verifier of the sessions made with `sni`, if any are kept.
    pub(super) fn verifier(&self, sni: Option<&[u8]>) -> Option<Arc<Verifier>> {
        let kept = self.lock();
        let mut named = kept.slots.iter().filter(|s| s.sni.as_deref() == sni);
        named.find_map(|s| s.verifier.clone())
    }

    /// A connection which may not keep its session takes the one of its thread
    /// with it (`CO_FL_SSL_NO_CACHED_INFO`).
    fn erase(&self, thread: usize) {
        let mut kept = self.lock();
        kept.slot(thread).clear();
        if kept.first == Some(thread) {
            kept.first = None;
        }
    }
}

/// The [`Sessions`] as the connections of one thread to one server name see
/// them.
pub(super) struct Store {
    pub(super) sessions: Arc<Sessions>,
    pub(super) thread: usize,
    pub(super) sni: Option<Vec<u8>>,
    /// Whether they are a health check's, which keeps nothing.
    pub(super) check: bool,
    pub(super) verifier: Arc<Verifier>,
}

impl Store {
    /// How many tickets of TLS 1.3 this thread has ever been given.
    pub(super) fn tickets(&self) -> u64 {
        self.sessions.lock().slot(self.thread).tickets
    }

    /// What is known of the session which would be offered now.
    pub(super) fn known(&self) -> Known {
        let mut kept = self.sessions.lock();
        let slot = kept.offering(self.thread, self.sni.as_deref());
        slot.map(|s| s.known.clone()).unwrap_or_default()
    }

    pub(super) fn know(&self, known: Known) {
        if self.check {
            return;
        }
        let mut kept = self.sessions.lock();
        let slot = kept.slot(self.thread);
        if slot.is_empty() || slot.sni == self.sni {
            slot.sni.clone_from(&self.sni);
            slot.known = known;
        }
    }

    /// After a handshake which failed (`ssl_sock_handle_hs_error()`).
    pub(super) fn forget(&self) {
        self.sessions.lock().slot(self.thread).clear();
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
        let mut kept = self.sessions.lock();
        let slot = kept.slot(self.thread).named(self.sni.as_deref());
        slot.verifier = Some(self.verifier.clone());
        slot.tls12 = Some(value);
        kept.stored(self.thread);
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let mut kept = self.sessions.lock();
        kept.offering(self.thread, self.sni.as_deref())?
            .tls12
            .clone()
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {
        self.sessions.lock().slot(self.thread).tls12 = None;
    }

    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        let mut kept = self.sessions.lock();
        let slot = kept.slot(self.thread).named(self.sni.as_deref());
        if slot.tls13.len() == TICKETS {
            slot.tls13.pop_front();
        }
        slot.verifier = Some(self.verifier.clone());
        slot.tls13.push_back(value);
        slot.tickets += 1;
        kept.stored(self.thread);
    }

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        let mut kept = self.sessions.lock();
        kept.offering(self.thread, self.sni.as_deref())?
            .tls13
            .pop_back()
    }
}

/// What a health check connects with: it offers nothing, and a session it is
/// given takes the one of its thread away.
#[derive(Debug)]
pub(super) struct Eraser {
    pub(super) sessions: Arc<Sessions>,
    pub(super) thread: usize,
}

impl ClientSessionStore for Eraser {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {
        self.sessions.erase(self.thread);
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, _: ServerName<'static>, _: Tls13ClientSessionValue) {
        self.sessions.erase(self.thread);
        // Counted, for one who watches for a ticket to come.
        self.sessions.lock().slot(self.thread).tickets += 1;
    }

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        None
    }
}

impl fmt::Debug for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sessions")
    }
}
