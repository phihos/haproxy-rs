//! Resumption: the session cache of the process (`tune.ssl.cachesize`,
//! `tune.ssl.lifetime`) and the tickets, with keys of our own or those of
//! `tls-ticket-keys`.
//!
//! Sessions and tickets carry the number of the context they were made in, so
//! that none is taken up under other certificates, verify settings or ignored
//! errors (`ssl_set_session_id_context()`). That alone decides: OpenSSL takes
//! a session up under any server name, where rustls asks for the name it was
//! made with, so the name in a stored session is rewritten to that of the
//! ClientHello. TLS 1.2 keeps telling the name of the first handshake
//! (`SSL_get_servername()`).
//! C: ssl_sock.c: sh_ssl_sess_*(), ssl_tlsext_ticket_key_cb()

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use graviola::aead::XChaCha20Poly1305;
use graviola::hashing::{Hash, HashContext, Sha256};
use rustls::server::{ProducesTickets, StoresServerSessions};

use super::Verification;

/// The lifetime OpenSSL gives sessions without `tune.ssl.lifetime`.
const DEFAULT_LIFETIME: u32 = 7200;

fn now() -> u64 {
    since_epoch().as_secs()
}

fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// How many sessions of lines with `allow-0rtt` are kept with
/// `tune.ssl.cachesize 0`.
const EARLY_SESSIONS: usize = 20000;

/// Which context a session belongs to.
pub type ContextId = [u8; 8];

struct Cached {
    value: Vec<u8>,
    expires: u64,
    /// Tells an entry of `order` from a newer one under the same key.
    age: u64,
}

#[derive(Default)]
struct Entries {
    by_key: HashMap<Vec<u8>, Cached>,
    /// The keys in the order they came, the oldest first.
    order: VecDeque<(u64, Vec<u8>)>,
    age: u64,
}

/// The cache of the process, shared by its threads.
pub struct Sessions {
    entries: Mutex<Entries>,
    /// `tune.ssl.cachesize`; 0 keeps nothing.
    size: usize,
    lifetime: u32,
    /// `SslCacheLookups` and `SslCacheMisses`.
    pub lookups: AtomicU64,
    pub misses: AtomicU64,
    /// Where those of early data are with `tune.ssl.cachesize 0`, for all
    /// lines.
    early: OnceLock<Arc<Sessions>>,
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sessions")
            .field("size", &self.size)
            .finish()
    }
}

impl Sessions {
    /// `lifetime` in seconds, 0 being OpenSSL's.
    pub fn new(size: usize, lifetime: u32) -> Sessions {
        Sessions {
            entries: Mutex::default(),
            size,
            lifetime: if lifetime == 0 {
                DEFAULT_LIFETIME
            } else {
                lifetime
            },
            lookups: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            early: OnceLock::new(),
        }
    }

    /// Where the sessions of lines with `allow-0rtt` are: rustls takes early
    /// data only with sessions which are kept, where OpenSSL has them in
    /// tickets and needs no cache.
    pub(super) fn for_early_data(self: &Arc<Sessions>) -> Arc<Sessions> {
        if self.size != 0 {
            return self.clone();
        }
        let made = || Arc::new(Sessions::new(EARLY_SESSIONS, self.lifetime));
        self.early.get_or_init(made).clone()
    }

    pub fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        if self.size == 0 {
            return false;
        }
        let mut entries = self.lock();
        entries.age += 1;
        let age = entries.age;
        // What has been taken or replaced leaves a stale place behind.
        while entries.by_key.len() >= self.size || entries.order.len() >= 2 * self.size {
            let Some((old, key)) = entries.order.pop_front() else {
                break;
            };
            if entries.by_key.get(&key).is_some_and(|c| c.age == old) {
                entries.by_key.remove(&key);
            }
        }
        entries.order.push_back((age, key.clone()));
        let expires = now() + u64::from(self.lifetime);
        entries.by_key.insert(
            key,
            Cached {
                value,
                expires,
                age,
            },
        );
        true
    }

    /// Its place in `order` is stale, as that of a replaced one.
    fn remove(&self, key: &[u8]) {
        self.lock().by_key.remove(key);
    }

    /// What is kept under `key`, without counting the lookup.
    fn peek(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lock()
            .by_key
            .get(key)
            .filter(|c| c.expires > now())
            .map(|c| c.value.clone())
    }

    pub(super) fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let found = self.peek(key);
        if found.is_none() {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }
}

/// Whether this connection's sessions may be taken up again: not after a
/// verification error, ignored or not.
pub type Allowed = Arc<dyn Fn() -> bool + Send + Sync>;

/// The server names of a ClientHello, as far as a session has to do with them.
#[derive(Clone, Default)]
pub(super) struct Name {
    /// What rustls takes it for: none for an address.
    compared: Option<Arc<str>>,
    /// The bytes the client sent.
    sent: Option<Arc<[u8]>>,
}

impl Name {
    /// `compared` is the name of `ClientHello::server_name()`.
    pub(super) fn new(compared: Option<&[u8]>, sent: Option<&[u8]>) -> Name {
        let compared = compared.and_then(|n| std::str::from_utf8(n).ok());
        Name {
            compared: compared.map(|n| n.to_ascii_lowercase().into()),
            sent: sent
                .filter(|n| n.len() <= usize::from(u8::MAX))
                .map(Into::into),
        }
    }
}

/// A session as rustls encodes it (`ServerSessionValue`): the name, the
/// version and suite, the master secret, and the rest.
struct Encoded<'a> {
    /// What comes after the name.
    rest: &'a [u8],
    secret: &'a [u8],
}

impl Encoded<'_> {
    fn of(value: &[u8]) -> Option<Encoded<'_>> {
        let rest = match value.split_first()? {
            (0, rest) => rest,
            (1, rest) => {
                let (&length, rest) = rest.split_first()?;
                rest.get(usize::from(length)..)?
            }
            _ => return None,
        };
        let (&length, secret) = rest.get(4..)?.split_first()?;
        let secret = secret.get(..usize::from(length))?;
        Some(Encoded { rest, secret })
    }

    /// The session with `name` in the place of its own.
    fn named(&self, name: Option<&str>) -> Vec<u8> {
        let name = name.and_then(|n| Some((u8::try_from(n.len()).ok()?, n)));
        match name {
            Some((length, name)) => [&[1, length], name.as_bytes(), self.rest].concat(),
            None => [&[0], self.rest].concat(),
        }
    }

    /// Tells the session from any other.
    fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.secret);
        let mut digest = [0; 32];
        digest.copy_from_slice(hash.finish().as_ref());
        digest
    }
}

/// What a session is kept with besides what rustls puts in it: the context it
/// belongs to, the group of its key exchange and the server name of its first
/// handshake.
#[derive(Clone)]
pub(super) struct Kept {
    pub context: ContextId,
    /// The group of this handshake, 0 for none known.
    pub group: u16,
    /// Told of the group and name of a session which is taken up.
    pub found: Arc<Verification>,
    /// Those of this handshake.
    pub name: Name,
}

impl Kept {
    fn wrap(&self, value: &[u8]) -> Vec<u8> {
        // A ticket or session made while one is taken up is that one still.
        let taken = Encoded::of(value).and_then(|e| self.found.session_name(&e.digest()));
        let name = taken.unwrap_or_else(|| self.name.sent.clone());
        let name = name.as_deref().unwrap_or_default();
        let length = [u8::try_from(name.len()).unwrap_or_default()];
        let group = self.group.to_be_bytes();
        // rustls' copy of the name is replaced when it is opened.
        let unnamed = Encoded::of(value).map(|e| e.named(None));
        let value = unnamed.as_deref().unwrap_or(value);
        [&self.context[..], &group, &length, name, value].concat()
    }

    pub(super) fn open(&self, value: &[u8]) -> Option<Vec<u8>> {
        let (context, rest) = value.split_first_chunk::<8>()?;
        let (group, rest) = rest.split_first_chunk::<2>()?;
        if *context != self.context {
            return None;
        }
        let (&length, rest) = rest.split_first()?;
        let (name, value) = rest.split_at_checked(usize::from(length))?;
        let session = Encoded::of(value)?;
        let name = (!name.is_empty()).then(|| name.into());
        self.found.set_session_name(session.digest(), name);
        let group = u16::from_be_bytes(*group);
        if group != 0 {
            self.found.set_session_group(group);
        }
        Some(session.named(self.name.compared.as_deref()))
    }
}

/// The session of a connection's last ticket, which goes when the connection
/// does: OpenSSL removes it for one which ends without `close_notify`, as
/// every QUIC one does.
pub(super) struct Last {
    sessions: Arc<Sessions>,
    key: Mutex<Option<Vec<u8>>>,
}

impl Last {
    pub(super) fn new(sessions: Arc<Sessions>) -> Arc<Last> {
        Arc::new(Last {
            sessions,
            key: Mutex::default(),
        })
    }

    fn key(&self) -> MutexGuard<'_, Option<Vec<u8>>> {
        self.key.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Last {
    pub(super) fn remove(&self) {
        if let Some(key) = self.key().take() {
            self.sessions.remove(&key);
        }
    }
}

impl Drop for Last {
    fn drop(&mut self) {
        self.remove();
    }
}

/// The cache as one context of a connection sees it.
pub(super) struct View {
    pub sessions: Arc<Sessions>,
    pub kept: Kept,
    pub allowed: Allowed,
    /// The `obfuscated_ticket_age` of a client which sends early data.
    pub early_age: Option<u32>,
    /// On a line with `allow-0rtt` and tickets, a session is kept sealed as a
    /// ticket of these keys would be: C's is one, which other keys, and these
    /// once they have moved on, do not open.
    pub sealed: Option<Arc<TicketKeys>>,
    /// Told the key of every session which is kept. rustls lets go of this
    /// view with the handshake, so the connection holds it too.
    pub last: Option<Arc<Last>>,
}

/// How far the age a client gives for its ticket may be below ours, and what
/// ours is raised by, in milliseconds (`tls_parse_ctos_psk()` of OpenSSL).
const AGE_ALLOWANCE: u64 = 10 * 1000;
const AGE_ROUNDING: u64 = 1000;

/// `session`, as rustls encodes it, which ends in the second it was made and
/// the offset of the ticket's age; made at the epoch if its ticket's age does
/// not admit early data here, which rustls then refuses and takes the session.
fn aged(mut session: Vec<u8>, obfuscated: u32, now_ms: u64) -> Vec<u8> {
    let Some(end) = session.len().checked_sub(12) else {
        return session;
    };
    let (made, offset) = session[end..].split_at_mut(8);
    let seconds = made.iter().fold(0_u64, |n, &b| n << 8 | u64::from(b));
    let offset = offset.iter().fold(0_u32, |n, &b| n << 8 | u32::from(b));
    let client = u64::from(obfuscated.wrapping_sub(offset));
    let server = now_ms.saturating_sub(seconds.saturating_mul(1000)) + AGE_ROUNDING;
    if client > server || client + AGE_ALLOWANCE < server {
        made.fill(0);
    }
    session
}

/// `session` made at the epoch, so that rustls takes it up and refuses early
/// data.
fn never_fresh(mut session: Vec<u8>) -> Vec<u8> {
    if let Some(end) = session.len().checked_sub(12) {
        session[end..end + 8].fill(0);
    }
    session
}

impl std::fmt::Debug for View {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("View")
    }
}

impl StoresServerSessions for View {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        // OpenSSL gives the client a session which it will not take, and so
        // one which is not kept is still said to be.
        if !(self.allowed)() {
            return true;
        }
        if let Some(last) = &self.last {
            *last.key() = Some(key.clone());
        }
        let value = match &self.sealed {
            Some(keys) => keys.ticket(&self.kept, &value, self.sessions.lifetime, true),
            None => Some(self.kept.wrap(&value)),
        };
        value.is_some_and(|value| self.sessions.put(key, value))
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let value = self.sessions.get(key)?;
        match &self.sealed {
            Some(keys) => keys.session(&self.kept, &value),
            None => self.kept.open(&value),
        }
    }

    // A session stays when it is taken up: OpenSSL removes one only for the
    // replay protection, which `allow-0rtt` turns off.
    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        // A ticket of a line without `allow-0rtt` which has the same keys:
        // taken, but without early data, which its session admits none of.
        let ticket = self.sealed.as_ref();
        if let Some(session) = ticket.and_then(|k| k.session(&self.kept, key)) {
            return Some(never_fresh(session));
        }
        let session = self.get(key)?;
        Some(match self.early_age {
            Some(age) => aged(session, age, since_epoch().as_millis() as u64),
            None => session,
        })
    }

    fn can_cache(&self) -> bool {
        self.sessions.size != 0
    }
}

/// One key of the tickets.
struct TicketKey {
    /// What a ticket starts with, to find its key.
    name: [u8; 16],
    key: [u8; 32],
    /// The line of the file it is made from, for `show tls-keys`.
    line: Vec<u8>,
}

impl TicketKey {
    fn of(line: &[u8]) -> Option<TicketKey> {
        let name = *line.first_chunk::<16>()?;
        let mut hash = Sha256::new();
        hash.update(b"ticket key");
        hash.update(line);
        let mut key = [0; 32];
        key.copy_from_slice(hash.finish().as_ref());
        Some(TicketKey {
            name,
            key,
            line: line.to_vec(),
        })
    }
}

/// The places of the keys (`TLS_TICKETS_NO`).
const PLACES: usize = 3;

struct Ring {
    keys: Vec<TicketKey>,
    /// The one new tickets are made with.
    current: usize,
}

/// The keys tickets are made with, which `set ssl tls-key` moves on.
pub struct TicketKeys {
    ring: RwLock<Ring>,
}

impl std::fmt::Debug for TicketKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TicketKeys")
    }
}

impl TicketKeys {
    fn of(keys: Vec<TicketKey>, current: usize) -> TicketKeys {
        TicketKeys {
            ring: RwLock::new(Ring { keys, current }),
        }
    }

    fn ring(&self) -> RwLockReadGuard<'_, Ring> {
        self.ring.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keys of this process. `None` without random numbers.
    pub fn random() -> Option<TicketKeys> {
        let mut name = [0; 16];
        let mut key = [0; 32];
        graviola::random::fill(&mut name).ok()?;
        graviola::random::fill(&mut key).ok()?;
        let line = Vec::new();
        Some(TicketKeys::of(vec![TicketKey { name, key, line }], 0))
    }

    /// The keys of a `tls-ticket-keys` file, each 48 or 80 bytes: a name of
    /// 16 and the secrets. As in C the last three count, each in the place
    /// its line comes to, and the last but one makes new tickets.
    pub fn from_file(lines: &[Vec<u8>]) -> Option<TicketKeys> {
        let mut places: [Option<TicketKey>; PLACES] = [None, None, None];
        for (at, line) in lines.iter().enumerate() {
            places[at % PLACES] = Some(TicketKey::of(line)?);
        }
        let keys: Vec<TicketKey> = places.into_iter().flatten().collect();
        let current = lines.len().saturating_sub(2) % PLACES;
        (!keys.is_empty()).then(|| TicketKeys::of(keys, current))
    }

    /// The lines from the oldest to the newest, `show tls-keys`.
    pub fn lines(&self) -> Vec<Vec<u8>> {
        let ring = self.ring();
        let count = ring.keys.len().max(1);
        (0..ring.keys.len())
            .filter_map(|i| ring.keys.get((ring.current + 2 + i) % count))
            .map(|k| k.line.clone())
            .collect()
    }

    /// `ssl_sock_update_tlskey_ref()`: the oldest key gives way, and the one
    /// after the current one makes new tickets. False for a key of another
    /// size than the file's.
    pub fn rotate(&self, line: &[u8]) -> bool {
        let mut ring = self.ring.write().unwrap_or_else(PoisonError::into_inner);
        let count = ring.keys.len();
        if count != PLACES || ring.keys.iter().any(|k| k.line.len() != line.len()) {
            return false;
        }
        let Some(key) = TicketKey::of(line) else {
            return false;
        };
        let at = (ring.current + 2) % count;
        ring.keys[at] = key;
        ring.current = (ring.current + 1) % count;
        true
    }

    fn seal(&self, plain: Vec<u8>) -> Option<Vec<u8>> {
        let ring = self.ring();
        let chosen = ring.keys.get(ring.current)?;
        let mut nonce = [0; 24];
        graviola::random::fill(&mut nonce).ok()?;
        let mut data = plain;
        let mut tag = [0; 16];
        XChaCha20Poly1305::new(chosen.key).encrypt(&nonce, &chosen.name, &mut data, &mut tag);
        Some([&chosen.name[..], &nonce, &data, &tag].concat())
    }

    fn open(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let (name, rest) = ticket.split_first_chunk::<16>()?;
        let (nonce, rest) = rest.split_first_chunk::<24>()?;
        let (data, tag) = rest.split_last_chunk::<16>()?;
        let ring = self.ring();
        let found = ring.keys.iter().find(|k| k.name == *name)?;
        let mut data = data.to_vec();
        XChaCha20Poly1305::new(found.key)
            .decrypt(nonce, name, &mut data, tag)
            .ok()?;
        Some(data)
    }

    /// A ticket which keeps `session` for `lifetime` seconds; one which may
    /// not be taken up has expired when it is made.
    fn ticket(&self, kept: &Kept, session: &[u8], lifetime: u32, allowed: bool) -> Option<Vec<u8>> {
        let expires = if allowed {
            now() + u64::from(lifetime)
        } else {
            0
        };
        self.seal([&expires.to_be_bytes()[..], &kept.wrap(session)].concat())
    }

    /// The session of a ticket which is still good in the context of `kept`.
    fn session(&self, kept: &Kept, ticket: &[u8]) -> Option<Vec<u8>> {
        let plain = self.open(ticket)?;
        let (expires, rest) = plain.split_first_chunk::<8>()?;
        (u64::from_be_bytes(*expires) > now())
            .then(|| kept.open(rest))
            .flatten()
    }
}

/// The tickets of one context of a connection.
pub(super) struct Tickets {
    pub keys: Arc<TicketKeys>,
    /// Where the lines with `allow-0rtt` keep theirs.
    pub sessions: Arc<Sessions>,
    pub kept: Kept,
    pub lifetime: u32,
    pub allowed: Allowed,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tickets")
    }
}

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let allowed = (self.allowed)();
        self.keys.ticket(&self.kept, plain, self.lifetime, allowed)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        // What a line with `allow-0rtt` which has these keys gave out is
        // kept, sealed with them.
        self.keys.session(&self.kept, ticket).or_else(|| {
            let kept = self.sessions.peek(ticket)?;
            self.keys.session(&self.kept, &kept)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(context: u8) -> Kept {
        Kept {
            context: [context; 8],
            group: 0x1d,
            found: Arc::default(),
            name: Name::default(),
        }
    }

    /// A session as rustls encodes one, made under `name`.
    fn session(name: &str, secret: u8) -> Vec<u8> {
        let sni = match name {
            "" => vec![0],
            _ => [&[1, name.len() as u8], name.as_bytes()].concat(),
        };
        [&sni[..], &[3, 4, 0x13, 1, 1, secret, 9]].concat()
    }

    fn view(sessions: &Arc<Sessions>, context: u8) -> View {
        View {
            sessions: sessions.clone(),
            kept: kept(context),
            allowed: Arc::new(|| true),
            early_age: None,
            sealed: None,
            last: None,
        }
    }

    #[test]
    fn a_ticket_after_a_verification_error_is_given_but_not_taken() {
        let tickets = Tickets {
            keys: Arc::new(TicketKeys::random().expect("keys")),
            sessions: Arc::new(Sessions::new(3, 0)),
            kept: kept(1),
            lifetime: 300,
            allowed: Arc::new(|| false),
        };
        let ticket = tickets.encrypt(&session("", 1)).expect("ticket");
        assert_eq!(tickets.decrypt(&ticket), None);
    }

    #[test]
    fn a_connection_may_take_its_last_session_with_it() {
        let sessions = Arc::new(Sessions::new(3, 0));
        let last = Last::new(sessions.clone());
        let ending = View {
            last: Some(last.clone()),
            ..view(&sessions, 1)
        };
        assert!(ending.put(vec![1], session("", 1)));
        assert!(ending.put(vec![2], session("", 2)));
        drop(ending);
        assert_eq!(view(&sessions, 1).get(&[2]), Some(session("", 2)));
        drop(last);
        assert_eq!(view(&sessions, 1).get(&[1]), Some(session("", 1)));
        assert_eq!(view(&sessions, 1).get(&[2]), None);
    }

    #[test]
    fn lines_with_and_without_early_data_share_their_keys() {
        let lines: Vec<Vec<u8>> = (1..=3_u8).map(|i| vec![i; 48]).collect();
        let keys = Arc::new(TicketKeys::from_file(&lines).expect("keys"));
        let sessions = Arc::new(Sessions::new(3, 0));
        let early = View {
            sealed: Some(keys.clone()),
            ..view(&sessions, 1)
        };
        let plain = Tickets {
            keys: keys.clone(),
            sessions: sessions.clone(),
            kept: kept(1),
            lifetime: 300,
            allowed: Arc::new(|| true),
        };
        // As rustls encodes one: the time it was made and the age's offset last.
        let made = [&session("", 1)[..], &[7; 12]].concat();
        let ticket = plain.encrypt(&made).expect("ticket");
        let taken = early.take(&ticket).expect("taken");
        assert_eq!(taken[taken.len() - 12..taken.len() - 4], [0; 8]);
        assert!(early.put(vec![1], made.clone()));
        assert_eq!(plain.decrypt(&[1]), Some(made.clone()));
        assert_eq!(early.get(&[1]), Some(made));
        // Neither other keys nor these, once theirs has gone, open it.
        let other = View {
            sealed: Some(Arc::new(TicketKeys::random().expect("keys"))),
            ..view(&sessions, 1)
        };
        assert_eq!(other.get(&[1]), None);
        assert_eq!(view(&sessions, 1).get(&[1]), None);
        assert!(keys.rotate(&[8; 48]) && keys.rotate(&[9; 48]));
        assert_eq!(early.get(&[1]), None);
        assert_eq!(plain.decrypt(&[1]), None);
    }

    #[test]
    fn a_ticket_of_the_wrong_age_admits_no_early_data() {
        // Made in second 100, with the offset 7.
        let session = [&[1, 2][..], &100_u64.to_be_bytes(), &7_u32.to_be_bytes()].concat();
        let kept = |age: u32, now_ms| aged(session.clone(), age.wrapping_add(7), now_ms) == session;
        assert!(kept(0, 100_000));
        assert!(kept(1000, 100_000));
        assert!(!kept(1001, 100_000));
        assert!(kept(11_000, 120_000 - 9000));
        assert!(!kept(0, 109_001));
        assert!(kept(0, 109_000));
        assert_eq!(aged(vec![1], 0, 0), [1]);
    }

    #[test]
    fn the_cache_is_bounded_and_keeps_contexts_apart() {
        let sessions = Arc::new(Sessions::new(3, 0));
        let first = view(&sessions, 1);
        for i in 0..10_u8 {
            assert!(first.put(vec![i], session("", i)));
        }
        assert_eq!(first.get(&[9]), Some(session("", 9)));
        assert_eq!(first.get(&[0]), None);
        assert_eq!(view(&sessions, 2).get(&[9]), None);
        assert_eq!(first.take(&[9]), Some(session("", 9)));
        assert_eq!(first.take(&[9]), Some(session("", 9)));
        for _ in 0..100 {
            first.put(vec![1], session("", 1));
        }
        assert!(sessions.lock().order.len() <= 6);
        let none = view(&Arc::new(Sessions::new(0, 0)), 1);
        assert!(!none.put(vec![1], session("", 1)));
    }

    #[test]
    fn a_session_takes_the_name_of_the_hello_and_keeps_that_of_the_first() {
        let sessions = Arc::new(Sessions::new(20, 0));
        let of = |name: &str| {
            let mut view = view(&sessions, 1);
            view.kept.name = Name::new(
                (!name.is_empty()).then_some(name.as_bytes()),
                (!name.is_empty()).then_some(name.as_bytes()),
            );
            view
        };
        assert!(of("A.test").put(vec![1], session("a.test", 7)));
        for name in ["", "b.test", "other.example"] {
            let next = of(name);
            assert_eq!(next.get(&[1]), Some(session(name, 7)));
            assert_eq!(
                next.kept.found.found().session_name.as_deref(),
                Some(&b"A.test"[..])
            );
            // Kept again, it is the session which was made as "A.test".
            assert!(next.put(vec![2], session(name, 7)));
            let third = of("c.test");
            assert_eq!(third.get(&[2]), Some(session("c.test", 7)));
            assert_eq!(
                third.kept.found.found().session_name.as_deref(),
                Some(&b"A.test"[..])
            );
            // Another one, after a resumption which was declined, is not.
            assert!(next.put(vec![3], session(name, 8)));
            let third = of("c.test");
            assert!(third.get(&[3]).is_some());
            assert_eq!(
                third.kept.found.found().session_name.as_deref(),
                (!name.is_empty()).then_some(name.as_bytes())
            );
        }
        // What does not read as a session is not taken up.
        assert!(of("").put(vec![4], vec![1, 200, 3]));
        assert_eq!(of("").get(&[4]), None);
    }

    #[test]
    fn tickets_open_in_their_context_with_their_key() {
        let lines: Vec<Vec<u8>> = (1..=4_u8).map(|i| vec![i; 48]).collect();
        let keys = Arc::new(TicketKeys::from_file(&lines).expect("keys"));
        assert_eq!(keys.ring().keys[keys.ring().current].name, [3; 16]);
        assert_eq!(keys.lines(), lines[1..]);
        let tickets = |context: u8, keys: &Arc<TicketKeys>| Tickets {
            keys: keys.clone(),
            sessions: Arc::new(Sessions::new(3, 0)),
            kept: kept(context),
            lifetime: 60,
            allowed: Arc::new(|| true),
        };
        let ticket = tickets(1, &keys).encrypt(&session("", 1)).expect("ticket");
        assert_eq!(tickets(1, &keys).decrypt(&ticket), Some(session("", 1)));
        assert_eq!(tickets(2, &keys).decrypt(&ticket), None);
        let other = Arc::new(TicketKeys::random().expect("keys"));
        assert_eq!(tickets(1, &other).decrypt(&ticket), None);
        assert!(!keys.rotate(&[9; 80]));
        assert!(keys.rotate(&[9; 48]));
        assert_eq!(keys.lines(), [vec![3; 48], vec![4; 48], vec![9; 48]]);
        assert_eq!(keys.ring().keys[keys.ring().current].name, [4; 16]);
        for length in 0..ticket.len() {
            assert_eq!(tickets(1, &keys).decrypt(&ticket[..length]), None);
        }
    }
}
