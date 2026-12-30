//! The resolutions of one `resolvers` section: which names are asked, when,
//! and what follows from the answers or their absence. No I/O: queries go
//! through [`Transmit`], servers are reached through [`World`], and time is
//! passed in as milliseconds.
//! C: resolvers.c: process_resolvers(), resolv_process_responses()

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hap_config::sections::resolvers::Hold;
use tokio::sync::Notify;

use super::answer::{Answers, Asked, Choice, Families, Outcome, Preference, ServerId};
use super::members::{Member, Srvrq, Updater};
use super::wire;

/// Why a server is put under maintenance (`SRV_ADM_STCHGC_DNS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    NoEntry,
    NoAddress,
    NxDomain,
    Timeout,
    Refused,
    Other,
}

impl Cause {
    pub fn text(self) -> &'static str {
        match self {
            Cause::NoEntry => "entry removed from SRV record",
            Cause::NoAddress => "No IP for server ",
            Cause::NxDomain => "DNS NX status",
            Cause::Timeout => "DNS timeout status",
            Cause::Refused => "DNS refused status",
            Cause::Other => "unspecified DNS error",
        }
    }
}

/// The address and port of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub address: Option<IpAddr>,
    pub port: u16,
    /// The port is added to that of the client.
    pub mapped: bool,
}

/// What a server has now.
#[derive(Debug, Clone, Copy)]
pub struct Current {
    pub target: Target,
    /// Its address is one of another family: nothing replaces it.
    pub foreign: bool,
    /// Under maintenance for what the resolver said (`RMAINT`).
    pub down: bool,
}

/// What the engine asks of the servers and of the process.
pub trait World {
    fn current(&mut self, server: ServerId) -> Current;
    /// `backend/server`
    fn name(&mut self, server: ServerId) -> String;
    /// The server has another name than the configuration gave it.
    fn renamed(&mut self, server: ServerId);
    fn set_down(&mut self, server: ServerId, cause: Cause);
    /// Gives the server a new address once the answers at hand are through.
    fn set_target(&mut self, server: ServerId, target: Target, by: Updater);
    fn set_weight(&mut self, server: ServerId, weight: u16);
    /// To the backend's log servers only.
    fn notice(&mut self, server: ServerId, message: Vec<u8>);
    /// To the global log servers.
    fn log(&mut self, message: String);
    /// Whether the process stops and the proxy with it.
    fn stopped(&mut self, proxy: usize) -> bool;
    fn stopping(&mut self) -> bool;
    fn random(&mut self) -> u16;
}

/// Where queries go.
pub trait Transmit {
    /// False if the query could not be sent or kept for sending.
    fn send(&mut self, nameserver: usize, stream: bool, query: &[u8]) -> bool;
}

/// The counters of one name server (`struct dns_counters`).
#[derive(Debug, Default)]
pub struct Counters {
    pub sent: AtomicU64,
    pub send_error: AtomicU64,
    pub valid: AtomicU64,
    pub update: AtomicU64,
    pub cname: AtomicU64,
    pub cname_error: AtomicU64,
    pub any_err: AtomicU64,
    pub nx: AtomicU64,
    pub timeout: AtomicU64,
    pub refused: AtomicU64,
    pub other: AtomicU64,
    pub invalid: AtomicU64,
    pub too_big: AtomicU64,
    pub truncated: AtomicU64,
    pub tcp_fallback: AtomicU64,
    pub outdated: AtomicU64,
}

pub fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// One name server as the engine sees it.
#[derive(Debug)]
pub struct Nameserver {
    pub name: Vec<u8>,
    /// Queries go as datagrams.
    pub datagram: bool,
    /// Over a stream: all of them, or those truncated as datagrams.
    pub stream: bool,
    pub counters: Arc<Counters>,
}

/// What the section says.
#[derive(Debug)]
pub struct Config {
    pub name: Vec<u8>,
    pub hold: Hold,
    pub timeout_resolve: u32,
    pub timeout_retry: u32,
    pub retries: i32,
    pub payload: u32,
    /// `tune.bufsize`, which bounds names and queries.
    pub bufsize: usize,
    pub families: Families,
}

/// How the last resolution ended (`RSLV_STATUS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    None,
    Valid,
    Invalid,
    Nx,
    Refused,
    Timeout,
    Other,
}

impl Status {
    /// Its number in C (`RSLV_STATUS_*`).
    pub fn number(self) -> u8 {
        match self {
            Status::None => 0,
            Status::Valid => 1,
            Status::Invalid => 2,
            Status::Nx => 4,
            Status::Refused => 5,
            Status::Timeout => 6,
            Status::Other => 7,
        }
    }
}

/// Which list a resolution is in, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Asking(i64),
    Waiting(i64),
}

/// One name and type being kept resolved (`struct resolv_resolution`).
#[derive(Debug)]
pub struct Resolution {
    /// `None` for a server which has an address and no name.
    pub labels: Option<Vec<u8>>,
    pub answers: Answers,
    pub requesters: Vec<u64>,
    pub status: Status,
    /// A query is out (`RSLV_STEP_RUNNING`).
    pub running: bool,
    preferred: u16,
    query_type: u16,
    query_id: Option<u16>,
    /// Attempts left.
    tries: i32,
    last_resolution: Option<u64>,
    last_query: u64,
    pub last_valid: u64,
    queries: u32,
    responses: u32,
    fallbacks: u32,
    place: Place,
}

/// What a [`Requester::Text`] is told.
pub trait Text: std::fmt::Debug + Send + Sync {
    /// The texts of an answer, or why there is none (`RSLV_STATUS_*`).
    fn answered(&self, texts: Result<Vec<Vec<u8>>, u8>);
}

/// Who wants a resolution.
#[derive(Debug, Clone)]
pub enum Requester {
    Server(ServerId),
    Srvrq(usize),
    /// A stream, which is woken when it is over.
    Stream(Arc<Notify>),
    /// One who reads the `TXT` records, and is told of every end.
    Text(Arc<dyn Text>),
}

#[derive(Debug)]
pub struct Request {
    pub owner: Requester,
    pub resolution: Option<u64>,
}

/// What a stream is to do about its resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    Wait,
    Done(Option<IpAddr>),
    /// The resolution is gone.
    Gone,
}

/// When C's millisecond clock, which starts 20 seconds short of wrapping,
/// reads 0.
const TICK_ZERO: u64 = 20_000;

/// Those of one kind by their numbers, which the engine gives out itself: no
/// name server chooses them, and all which wait are looked up every time the
/// section's task runs.
pub type ById<T> = HashMap<u64, T, BuildHasherDefault<IdHasher>>;

/// Spreads a number over the bits of a hash.
#[derive(Debug, Default)]
pub struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&byte| self.write_u64(byte.into()));
    }

    fn write_u64(&mut self, number: u64) {
        // Fibonacci hashing: the map takes its bits from both ends.
        let spread = (self.0 ^ number).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 = spread.rotate_left(26);
    }
}

pub struct Engine {
    pub config: Config,
    pub nameservers: Vec<Nameserver>,
    pub resolutions: ById<Resolution>,
    pub requests: ById<Request>,
    pub members: HashMap<ServerId, Member>,
    pub srvrqs: Vec<Srvrq>,
    asking: BTreeMap<i64, u64>,
    waiting: BTreeMap<i64, u64>,
    /// The places before and after all in the lists.
    head: i64,
    tail: i64,
    ids: HashMap<u16, u64>,
    names: HashMap<(Vec<u8>, u16), u64>,
    numbers: u64,
    /// When the task is to run next.
    pub expire: Option<u64>,
    /// When the next name from a server state file stops waiting.
    pub(super) named_due: Option<u64>,
    /// Something was asked of the task.
    pub wake: bool,
}

impl Engine {
    pub fn new(config: Config, nameservers: Vec<Nameserver>) -> Engine {
        Engine {
            config,
            nameservers,
            resolutions: ById::default(),
            requests: ById::default(),
            members: HashMap::new(),
            srvrqs: Vec::new(),
            asking: BTreeMap::new(),
            waiting: BTreeMap::new(),
            head: 0,
            tail: 0,
            ids: HashMap::new(),
            names: HashMap::new(),
            numbers: 0,
            expire: None,
            named_due: None,
            wake: false,
        }
    }

    fn number(&mut self) -> u64 {
        self.numbers += 1;
        self.numbers
    }

    /// The type asked first for a requester which prefers IPv4 or IPv6.
    pub fn address_type(&self, ipv4: bool) -> u16 {
        let families = self.config.families;
        if !families.ipv6 || (families.ipv4 && ipv4) {
            wire::TYPE_A
        } else {
            wire::TYPE_AAAA
        }
    }

    /// Gives the request the resolution of `labels` for `kind`, one there is
    /// or a new one (`resolv_pick_resolution()`).
    pub fn attach(&mut self, request: u64, labels: Option<Vec<u8>>, kind: u16, now: u64) {
        let known = labels
            .as_ref()
            .and_then(|l| self.names.get(&(l.clone(), kind)).copied());
        let id = known.unwrap_or_else(|| {
            let id = self.number();
            self.tail += 1;
            self.waiting.insert(self.tail, id);
            if let Some(labels) = &labels {
                self.names.insert((labels.clone(), kind), id);
            }
            let resolution = Resolution {
                labels,
                answers: Answers::default(),
                requesters: Vec::new(),
                status: Status::None,
                running: false,
                preferred: kind,
                query_type: kind,
                query_id: None,
                tries: 0,
                last_resolution: None,
                last_query: 0,
                last_valid: now,
                queries: 0,
                responses: 0,
                fallbacks: 0,
                place: Place::Waiting(self.tail),
            };
            self.resolutions.insert(id, resolution);
            id
        });
        if let Some(resolution) = self.resolutions.get_mut(&id) {
            resolution.requesters.push(request);
        }
        if let Some(request) = self.requests.get_mut(&request) {
            request.resolution = Some(id);
        }
    }

    pub fn add_request(&mut self, owner: Requester) -> u64 {
        let id = self.number();
        let request = Request {
            owner,
            resolution: None,
        };
        self.requests.insert(id, request);
        id
    }

    /// Takes the request from its resolution (`resolv_unlink_resolution()`).
    /// One nobody wants any more goes, unless a stream may find it again.
    pub fn unlink(&mut self, world: &mut dyn World, request: u64, now: u64) {
        let Some(entry) = self.requests.get_mut(&request) else {
            return;
        };
        let owner = entry.owner.clone();
        let Some(id) = entry.resolution.take() else {
            return;
        };
        if let Some(resolution) = self.resolutions.get_mut(&id) {
            resolution.requesters.retain(|&r| r != request);
        }
        self.detach(world, id, &owner, now);
        let Some(resolution) = self.resolutions.get_mut(&id) else {
            return;
        };
        if !resolution.requesters.is_empty() {
            return;
        }
        let kept = matches!(owner, Requester::Stream(_))
            && resolution.status == Status::Valid
            && self.config.hold.valid != 0;
        if kept {
            resolution.last_resolution.get_or_insert(now);
            self.wake = true;
        } else {
            self.drop_resolution(id);
        }
    }

    /// Forgets a resolution (`abort_resolution()`, `resolv_free_resolution()`).
    fn drop_resolution(&mut self, id: u64) {
        self.release_query_id(id);
        let Some(resolution) = self.resolutions.remove(&id) else {
            return;
        };
        match resolution.place {
            Place::Asking(at) => self.asking.remove(&at),
            Place::Waiting(at) => self.waiting.remove(&at),
        };
        if let Some(labels) = resolution.labels {
            self.names.remove(&(labels, resolution.preferred));
        }
        for request in resolution.requesters {
            if let Some(request) = self.requests.get_mut(&request) {
                request.resolution = None;
            }
        }
        self.cut_links(id, &resolution.answers);
    }

    /// The servers filed under records which go are not filed any more.
    fn cut_links(&mut self, id: u64, answers: &Answers) {
        for record in answers.records() {
            self.forget_links(&record.servers, id);
        }
    }

    fn release_query_id(&mut self, id: u64) {
        let resolution = self.resolutions.get_mut(&id);
        if let Some(query_id) = resolution.and_then(|r| r.query_id.take()) {
            self.ids.remove(&query_id);
        }
    }

    /// `resolv_reset_resolution()`
    fn reset(&mut self, id: u64, now: u64) {
        self.release_query_id(id);
        if let Some(resolution) = self.resolutions.get_mut(&id) {
            resolution.running = false;
            resolution.tries = 0;
            resolution.last_resolution = Some(now);
            resolution.queries = 0;
            resolution.responses = 0;
            resolution.fallbacks = 0;
            resolution.query_type = resolution.preferred;
        }
    }

    /// Moves a resolution to the end of a list, or to the front of the one of
    /// those which wait.
    fn place(&mut self, id: u64, asking: bool, front: bool) {
        let Some(resolution) = self.resolutions.get_mut(&id) else {
            return;
        };
        match resolution.place {
            Place::Asking(at) => self.asking.remove(&at),
            Place::Waiting(at) => self.waiting.remove(&at),
        };
        let at = if front {
            self.head -= 1;
            self.head
        } else {
            self.tail += 1;
            self.tail
        };
        if asking {
            resolution.place = Place::Asking(at);
            self.asking.insert(at, id);
        } else {
            resolution.place = Place::Waiting(at);
            self.waiting.insert(at, id);
        }
    }

    fn query(&mut self, world: &mut dyn World, id: u64, kind: u16) -> Option<Vec<u8>> {
        let resolution = self.resolutions.get(&id)?;
        let labels = resolution.labels.as_deref()?;
        let query = wire::query(
            resolution.query_id.unwrap_or(0),
            kind,
            self.config.payload,
            labels,
            self.config.bufsize,
        );
        if query.is_none() {
            // C prints the labels as a string.
            world.log(format!(
                "can not build the query message for {}, in resolvers {}.",
                String::from_utf8_lossy(labels),
                String::from_utf8_lossy(&self.config.name)
            ));
        }
        query
    }

    /// `resolv_send_query()`
    fn send(&mut self, world: &mut dyn World, out: &mut dyn Transmit, id: u64, now: u64) {
        let Some(resolution) = self.resolutions.get_mut(&id) else {
            return;
        };
        resolution.queries = 0;
        resolution.responses = 0;
        resolution.fallbacks = 0;
        resolution.last_query = now;
        let kind = resolution.query_type;
        let Some(query) = self.query(world, id, kind) else {
            return;
        };
        let mut queries = 0;
        for (number, nameserver) in self.nameservers.iter().enumerate() {
            if out.send(number, !nameserver.datagram, &query) {
                queries += 1;
            }
        }
        if let Some(resolution) = self.resolutions.get_mut(&id) {
            resolution.queries = queries;
        }
        self.place(id, true, false);
    }

    /// Asks a truncated question again over the stream of the name server.
    fn fall_back(
        &mut self,
        world: &mut dyn World,
        out: &mut dyn Transmit,
        (id, nameserver): (u64, usize),
        now: u64,
    ) -> bool {
        let Some(kind) = self.resolutions.get(&id).map(|r| r.answers.question_type) else {
            return false;
        };
        let Some(query) = self.query(world, id, kind) else {
            return false;
        };
        if !out.send(nameserver, true, &query) {
            return false;
        }
        if let Some(resolution) = self.resolutions.get_mut(&id) {
            resolution.queries += 1;
            resolution.fallbacks += 1;
            resolution.last_query = now;
        }
        self.place(id, true, false);
        count(&self.nameservers[nameserver].counters.tcp_fallback);
        true
    }

    /// Starts a resolution. False if it is not one to start
    /// (`resolv_run_resolution()`).
    fn run(&mut self, world: &mut dyn World, out: &mut dyn Transmit, id: u64, now: u64) -> bool {
        let Some(resolution) = self.resolutions.get(&id) else {
            return false;
        };
        let Some(labels) = &resolution.labels else {
            return false;
        };
        if resolution.running {
            return false;
        }
        let mut query_id = None;
        for _ in 0..100 {
            let candidate = world.random();
            if !self.ids.contains_key(&candidate) {
                query_id = Some(candidate);
                break;
            }
        }
        let Some(query_id) = query_id else {
            world.log(format!(
                "could not generate a query id for {}, in resolvers {}.",
                String::from_utf8_lossy(labels),
                String::from_utf8_lossy(&self.config.name)
            ));
            return false;
        };
        self.ids.insert(query_id, id);
        if let Some(resolution) = self.resolutions.get_mut(&id) {
            resolution.query_id = Some(query_id);
            resolution.running = true;
            resolution.query_type = resolution.preferred;
            resolution.tries = self.config.retries - 1;
        }
        self.send(world, out, id, now);
        true
    }

    /// Asks the task to resolve for this request soon, unless what it has is
    /// fresh (`resolv_trigger_resolution()`).
    pub fn trigger(&mut self, request: u64, now: u64) {
        let Some(request) = self.requests.get(&request) else {
            return;
        };
        // Only a server's resolution is made to run at once.
        let server = matches!(request.owner, Requester::Server(_) | Requester::Srvrq(_));
        let Some(resolution) = request
            .resolution
            .and_then(|id| self.resolutions.get_mut(&id))
        else {
            return;
        };
        let fresh = resolution
            .last_resolution
            .is_some_and(|last| last + u64::from(self.config.hold.valid) > now);
        if self.expire.is_none() || resolution.status != Status::Valid || !fresh {
            if !resolution.running && server {
                resolution.last_resolution = None;
            }
            self.wake = true;
        }
    }

    /// What has become of a stream's resolution
    /// (`resolv_action_do_resolve()`).
    pub fn poll(&mut self, request: u64, ipv4: bool) -> Poll {
        let families = self.config.families;
        let Some(resolution) = self
            .requests
            .get(&request)
            .and_then(|r| r.resolution)
            .and_then(|id| self.resolutions.get_mut(&id))
        else {
            return Poll::Gone;
        };
        if resolution.running || resolution.status == Status::None {
            return Poll::Wait;
        }
        if resolution.status != Status::Valid {
            return Poll::Done(None);
        }
        let preference = Preference {
            ipv4: Some(ipv4),
            ..Preference::default()
        };
        match resolution.answers.choose(&preference, None, families) {
            (Choice::Change(address), _) => Poll::Done(Some(address)),
            _ => Poll::Done(None),
        }
    }

    /// Whether what a resolution holds is valid and fresh.
    pub fn cached(&self, request: u64, now: u64) -> bool {
        self.requests
            .get(&request)
            .and_then(|r| r.resolution)
            .and_then(|id| self.resolutions.get(&id))
            .is_some_and(|r| {
                r.status == Status::Valid
                    && r.last_resolution
                        .is_some_and(|last| last + u64::from(self.config.hold.valid) > now)
            })
    }

    /// Tells every requester that the resolution failed, and forgets the
    /// records unless one of them wants them kept.
    fn fail(&mut self, world: &mut dyn World, id: u64, now: u64) {
        let Some(resolution) = self.resolutions.get(&id) else {
            return;
        };
        let mut keep = false;
        for request in resolution.requesters.clone() {
            keep |= self.failed(world, id, request, now);
        }
        if !keep && let Some(resolution) = self.resolutions.get_mut(&id) {
            let mut answers = std::mem::take(&mut resolution.answers);
            self.cut_links(id, &answers);
            answers.clear();
            if let Some(resolution) = self.resolutions.get_mut(&id) {
                resolution.answers = answers;
            }
        }
        self.reset(id, now);
        self.place(id, false, false);
    }

    fn succeed(&mut self, world: &mut dyn World, id: u64, nameserver: usize, now: u64) {
        let Some(resolution) = self.resolutions.get(&id) else {
            return;
        };
        // Only the first requester is served by the name server, the others
        // from the cache.
        let mut by = Some(nameserver);
        for request in resolution.requesters.clone() {
            self.succeeded(world, id, request, by.take(), now);
        }
        self.reset(id, now);
        self.place(id, false, false);
    }

    /// Takes one message from a name server (`resolv_process_responses()`).
    pub fn response(
        &mut self,
        world: &mut dyn World,
        out: &mut dyn Transmit,
        (number, stream): (usize, bool),
        message: &[u8],
        now: u64,
    ) {
        let Some(nameserver) = self.nameservers.get(number) else {
            return;
        };
        let counters = nameserver.counters.clone();
        let fallback = nameserver.datagram && nameserver.stream;
        let limit = if stream {
            wire::MAX_MESSAGE
        } else {
            self.config.payload as usize
        };
        if message.is_empty() {
            return;
        }
        if message.len() > limit {
            return count(&counters.too_big);
        }
        let Some(&[high, low]) = message.first_chunk::<2>() else {
            return count(&counters.invalid);
        };
        let Some(&id) = self.ids.get(&u16::from_be_bytes([high, low])) else {
            return count(&counters.outdated);
        };
        let Some(resolution) = self.resolutions.get_mut(&id) else {
            return;
        };
        if stream && fallback {
            resolution.fallbacks = resolution.fallbacks.saturating_sub(1);
        }
        resolution.responses += 1;
        let max_records = limit.saturating_sub(wire::HEADER) / wire::MIN_RECORD;
        let mut truncated_srv = stream || !fallback;
        let families = self.config.families;
        let outcome = loop {
            let Some(resolution) = self.resolutions.get_mut(&id) else {
                return;
            };
            let asked = Asked {
                labels: resolution.labels.as_deref().unwrap_or_default(),
                query_type: resolution.query_type,
                max_records,
                truncated_srv,
                families,
                now,
            };
            let outcome = resolution.answers.read(message, &asked);
            let (status, counter) = match outcome {
                Outcome::Valid => {
                    self.check_records(world, id, now);
                    break outcome;
                }
                Outcome::Invalid | Outcome::QueryCount | Outcome::WrongName => {
                    (Status::Invalid, &counters.invalid)
                }
                Outcome::NxDomain => (Status::Nx, &counters.nx),
                Outcome::Refused => (Status::Refused, &counters.refused),
                Outcome::NoAnswers => (Status::Other, &counters.any_err),
                Outcome::CnameError => (Status::Other, &counters.cname_error),
                Outcome::Error => (Status::Other, &counters.other),
                Outcome::Truncated => {
                    count(&counters.truncated);
                    let srv = resolution.answers.question_type == wire::TYPE_SRV;
                    if !stream && fallback && self.fall_back(world, out, (id, number), now) {
                        // Should the answer never come, it is a timeout.
                        if let Some(resolution) = self.resolutions.get_mut(&id) {
                            resolution.status = Status::Timeout;
                        }
                        return;
                    }
                    // With no other way, part of an SRV answer is used.
                    if !truncated_srv && srv {
                        truncated_srv = true;
                        continue;
                    }
                    if let Some(resolution) = self.resolutions.get_mut(&id) {
                        resolution.status = Status::Other;
                    }
                    break outcome;
                }
            };
            resolution.status = status;
            count(counter);
            break outcome;
        };
        let Some(resolution) = self.resolutions.get_mut(&id) else {
            return;
        };
        if outcome == Outcome::Valid {
            resolution.status = Status::Valid;
            resolution.last_valid = now;
            count(&counters.valid);
            return self.succeed(world, id, number, now);
        }
        // Errors count once every name server has answered.
        if resolution.responses < resolution.queries {
            return;
        }
        if resolution.preferred != resolution.query_type {
            if resolution.tries == 0 {
                self.fail(world, id, now);
            }
        } else if families.ipv4 && families.ipv6 {
            // The other family is asked at once.
            let other = match resolution.preferred {
                wire::TYPE_A => wire::TYPE_AAAA,
                wire::TYPE_AAAA => wire::TYPE_A,
                _ => return,
            };
            resolution.query_type = other;
            self.send(world, out, id, now);
        }
    }

    /// Retries what has waited too long for an answer and starts what is due
    /// (`process_resolvers()`).
    pub fn process(&mut self, world: &mut dyn World, out: &mut dyn Transmit, now: u64) {
        self.expire_named(world, now);
        let retry = u64::from(self.config.timeout_retry);
        while let Some((_, &id)) = self.asking.first_key_value() {
            let Some(resolution) = self.resolutions.get_mut(&id) else {
                self.asking.pop_first();
                continue;
            };
            if resolution.requesters.is_empty() {
                self.drop_resolution(id);
                continue;
            }
            if resolution.last_query + retry > now {
                break;
            }
            if resolution.responses == 0 {
                for nameserver in &self.nameservers {
                    count(&nameserver.counters.timeout);
                }
            }
            if resolution.tries <= 0 {
                if resolution.responses == 0 {
                    resolution.status = Status::Timeout;
                }
                self.fail(world, id, now);
                continue;
            }
            let families = self.config.families;
            if resolution.responses == 0
                || resolution.fallbacks != 0
                || resolution.preferred != resolution.query_type
            {
                resolution.query_type = resolution.preferred;
                resolution.tries -= 1;
            } else if resolution.preferred == wire::TYPE_A && families.ipv6 {
                resolution.query_type = wire::TYPE_AAAA;
            } else if resolution.preferred == wire::TYPE_AAAA && families.ipv4 {
                resolution.query_type = wire::TYPE_A;
            } else {
                resolution.tries -= 1;
            }
            self.send(world, out, id, now);
        }

        let waiting: Vec<u64> = self.waiting.values().copied().collect();
        let stopping = world.stopping();
        let resolve = u64::from(self.config.timeout_resolve);
        let valid = u64::from(self.config.hold.valid);
        for id in waiting {
            let Some(resolution) = self.resolutions.get(&id) else {
                continue;
            };
            if stopping && !self.wanted(world, &resolution.requesters) {
                self.reset(id, now);
                continue;
            }
            let last = resolution.last_resolution;
            if resolution.requesters.is_empty() {
                // One kept for streams goes once it is stale.
                if last.is_none_or(|last| last + valid <= now) {
                    self.drop_resolution(id);
                }
                continue;
            }
            if last.is_some_and(|last| last + resolve > now) {
                continue;
            }
            if !self.run(world, out, id, now) {
                if let Some(resolution) = self.resolutions.get_mut(&id) {
                    resolution.last_resolution = Some(now);
                }
                self.place(id, false, true);
            }
        }
        self.update_expire(now);
    }

    /// Whether a soft stop still has use for a resolution.
    fn wanted(&self, world: &mut dyn World, requesters: &[u64]) -> bool {
        requesters.iter().any(
            |request| match self.requests.get(request).map(|r| &r.owner) {
                Some(Requester::Server(server)) => !world.stopped(server.0),
                Some(Requester::Srvrq(at)) => !world.stopped(self.srvrqs[*at].proxy),
                Some(Requester::Stream(_) | Requester::Text(_)) => true,
                None => false,
            },
        )
    }

    /// `resolv_update_resolvers_timeout()`
    pub fn update_expire(&mut self, now: u64) {
        let asking = self
            .asking
            .first_key_value()
            .and_then(|(_, id)| self.resolutions.get(id))
            .map(|first| {
                let resolve = now + u64::from(self.config.timeout_resolve);
                resolve.min(first.last_query + u64::from(self.config.timeout_retry))
            });
        let waiting = self.waiting.values().filter_map(|id| {
            let resolution = self.resolutions.get(id)?;
            let wait = if resolution.requesters.is_empty() {
                self.config.hold.valid
            } else {
                self.config.timeout_resolve
            };
            // One which has never run counts from C's tick 0: the clock it
            // counts in wraps 20 seconds after the start.
            let from = resolution.last_resolution.unwrap_or(TICK_ZERO);
            Some(from + u64::from(wait))
        });
        let named = self.named_due;
        self.expire = asking.into_iter().chain(waiting).chain(named).min();
    }
}

#[cfg(test)]
#[path = "engine/tests.rs"]
mod tests;
