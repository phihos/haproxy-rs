//! What requests and responses allow: who may be answered from the cache, what
//! may be stored and for how long, and conditional requests.
//! C: http_ana.c: http_check_{request,response}_for_cacheability; cache.c:
//! sha1_hosturi, http_calc_maxage, should_send_notmodified_response

use hap_core::number::{parse_i64, strtol};
use hap_http::header::etags_match;
use hap_http::message::{HeaderPos, LineFlags, Message};
use hap_http::method::Method;
use sha1::{Digest, Sha1};

use crate::date;
use crate::vary::{SECONDARY_KEY_LEN, SecondaryKey};

/// `CACHE_ENTRY_MAX_AGE`
pub(crate) const MAX_AGE: u32 = 2_147_483_648;

/// The values of the header `name`, each comma separated value on its own
/// unless `full`.
pub(crate) fn values<'a>(
    message: &'a Message,
    name: &'a [u8],
    full: bool,
) -> impl Iterator<Item = &'a [u8]> {
    let first = message.find_header(name, None, full);
    let next = move |at: &HeaderPos| message.find_header(name, Some(at), full);
    std::iter::successors(first, next).map(move |at| message.header_value(&at))
}

/// The first value of the header `name`.
pub(crate) fn first<'a>(message: &'a Message, name: &'a [u8], full: bool) -> Option<&'a [u8]> {
    values(message, name, full).next()
}

fn is(value: &[u8], word: &str) -> bool {
    value.eq_ignore_ascii_case(word.as_bytes())
}

fn begins(value: &[u8], word: &str) -> bool {
    value.get(..word.len()).is_some_and(|start| is(start, word))
}

/// What a transaction says about caching (`TX_CACHE*` and `TX_CACHEABLE`).
#[derive(Debug, Clone)]
pub struct Txn {
    /// Of the request as it came; rules which rewrite it change nothing here.
    pub method: Method,
    pub version_11: bool,
    /// `TX_CACHEABLE`: at least part of the response may be stored.
    cacheable: bool,
    /// `TX_CACHE_COOK`
    cookie_cacheable: bool,
    /// The response is not to be taken from the cache.
    ignore: bool,
    /// The request forbids caches to store the response.
    no_store: bool,
    /// The primary key, once a `cache-use` rule has made it.
    pub key: Option<[u8; 20]>,
    /// Of all headers the cache knows until a response says which count.
    pub secondary: SecondaryKey,
    pub has_secondary: bool,
}

impl Default for Txn {
    fn default() -> Txn {
        Txn::new(Method::Other, false)
    }
}

impl Txn {
    pub fn new(method: Method, version_11: bool) -> Txn {
        let safe = matches!(
            method,
            Method::Get | Method::Head | Method::Options | Method::Trace
        );
        Txn {
            method,
            version_11,
            cacheable: safe,
            cookie_cacheable: safe,
            ignore: false,
            no_store: false,
            key: None,
            secondary: [0; SECONDARY_KEY_LEN],
            has_secondary: false,
        }
    }

    /// Whether the request may be answered from the cache.
    pub fn ignores(&self) -> bool {
        self.ignore
    }

    /// Whether the response may be stored, as far as is known.
    pub fn storable(&self) -> bool {
        self.cacheable && self.cookie_cacheable
    }

    /// `nocache`: what carries a cookie for one client is to be private.
    /// True if anything of the response could have been stored.
    pub fn keep_private(&mut self) -> bool {
        let shared = self.cacheable;
        if shared {
            self.forbid();
        }
        shared
    }

    fn forbid(&mut self) {
        self.cacheable = false;
        self.cookie_cacheable = false;
    }

    /// What a `cache-use` rule reads of the request before anything.
    pub fn check_request(&mut self, request: &Message) {
        if !self.version_11 || !matches!(self.method, Method::Get | Method::Head) {
            self.ignore = true;
        }
        if !self.cacheable && self.ignore {
            return;
        }
        let pragma = first(request, b"pragma", true).is_some_and(|v| is(v, "no-cache"));
        if first(request, b"authorization", true).is_some() {
            self.forbid();
            self.ignore = true;
        }
        let mut cache_control = false;
        for value in values(request, b"cache-control", false) {
            cache_control = true;
            if ["max-age", "no-cache", "max-stale", "min-fresh"]
                .iter()
                .any(|word| begins(value, word))
            {
                self.ignore = true;
            } else if begins(value, "no-store") {
                self.forbid();
                self.no_store = true;
            }
        }
        if !cache_control && pragma {
            self.ignore = true;
        }
    }

    /// Makes the primary key: a hash of the absolute URI (`sha1_hosturi`).
    /// False, and the key left as it was, if the request has none.
    pub fn hash_request(&mut self, request: &Message, seed: u64) -> bool {
        let Some(line) = request.request_line() else {
            return false;
        };
        if line.uri.is_empty() {
            return false;
        }
        let mut hash = Sha1::new();
        hash.update(seed.to_le_bytes());
        if !line.flags.has(LineFlags::HAS_AUTHORITY) {
            let Some(host) = first(request, b"host", false) else {
                return false;
            };
            hash.update(b"https://");
            hash.update(host);
        }
        hash.update(&line.uri);
        self.key = Some(hash.finalize().into());
        true
    }

    /// The statuses which are not cacheable unless a header says so.
    pub fn response_status(&mut self, status: u16) {
        if !matches!(
            status,
            200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501
        ) {
            self.forbid();
        }
    }

    /// What the response's headers allow. `status` is the one the client gets.
    pub fn check_response(&mut self, response: &Message, status: u16) {
        if status < 200 {
            self.forbid();
            return;
        }
        if first(response, b"pragma", true).is_some_and(|v| is(v, "no-cache")) {
            self.forbid();
            return;
        }
        let mut fresh = false;
        let mut null_max_age = false;
        let mut shared_max_age = false;
        let mut forbidden = false;
        let mut no_cookie = false;
        for value in values(response, b"cache-control", false) {
            if is(value, "public") {
                self.cacheable = true;
                self.cookie_cacheable = true;
            } else if is(value, "max-age=0") {
                // A `s-maxage` may still override it.
                null_max_age = true;
            } else if is(value, "no-cache=\"set-cookie\"") {
                no_cookie = true;
            } else if ["private", "no-cache", "no-store"].iter().any(|word| {
                is(value, word) || begins(value, word) && value.get(word.len()) == Some(&b'=')
            }) || is(value, "s-maxage=0")
            {
                forbidden = true;
            } else if begins(value, "s-maxage") {
                fresh = true;
                shared_max_age = true;
            } else if begins(value, "max-age") {
                fresh = true;
            }
        }
        if null_max_age && !shared_max_age || forbidden || self.no_store {
            self.forbid();
        }
        if no_cookie {
            self.cookie_cacheable = false;
        }
        let has = |name: &[u8]| first(response, name, false).is_some();
        // Neither a lifetime nor a validator: nothing to store (RFC 7234#3).
        if !fresh && !has(b"expires") && !has(b"etag") && !has(b"last-modified") {
            self.cacheable = false;
        }
    }
}

/// The value of `word=value` if `sample` is that directive (`directive_value`).
fn directive<'a>(sample: &'a [u8], word: &str) -> Option<&'a [u8]> {
    let name = sample.get(..word.len())?;
    let alike = name
        .iter()
        .zip(word.as_bytes())
        .all(|(&s, &w)| s == w || s ^ w == 0x20);
    let value = sample[word.len()..].strip_prefix(b"=")?;
    (alike && !value.is_empty()).then_some(value)
}

/// A delta-seconds value, which may be quoted.
fn delta(value: &[u8]) -> Option<i64> {
    let text = value.strip_prefix(b"\"").unwrap_or(value);
    let (number, used) = strtol(text, 10);
    (number >= 0 && used != 0).then_some(number)
}

/// How long a response lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lifetime {
    /// Seconds the cache keeps it from its generation; not stored if not
    /// positive.
    pub effective: i64,
    /// The lifetime the response announces, or else the cache's (C's `int`).
    pub announced: i32,
    /// The lifetime counts from the response's generation, so its `Age` is
    /// taken off.
    pub age_relative: bool,
}

/// `http_calc_maxage()`, `max_age` being the cache's.
pub fn lifetime(response: &Message, max_age: u32, now: i64) -> Lifetime {
    let refused = Lifetime {
        effective: -1,
        announced: 0,
        age_relative: false,
    };
    let mut shared = None;
    let mut private = None;
    for value in values(response, b"cache-control", false) {
        for (word, found) in [("s-maxage", &mut shared), ("max-age", &mut private)] {
            if let Some(text) = directive(value, word) {
                let Some(number) = delta(text) else {
                    return refused;
                };
                *found = Some(number);
            }
        }
    }
    let mut expires = None;
    if shared.is_none()
        && private.is_none()
        && let Some(value) = first(response, b"expires", true)
    {
        // A date in the past, or no date at all, is already expired. C keeps
        // the seconds in an `int`: beyond 68 years they may come out negative,
        // which then counts as no `Expires` at all.
        let at = date::seconds(value);
        let left = at.map_or(0, |at| (at - now).max(0) as i32);
        expires = (left >= 0).then_some(left);
    }
    let age_relative = shared.is_some() || private.is_some() || expires.is_none();
    let most = i64::from(max_age);
    // C compares a `long` with the cache's unsigned value and returns an
    // `int`.
    let bounded = |announced: i64| Lifetime {
        effective: i64::from(announced.min(most) as i32),
        announced: announced as i32,
        age_relative,
    };
    match (shared, private, expires) {
        (Some(value), ..) | (None, Some(value), _) => bounded(value),
        (None, None, Some(value)) => Lifetime {
            effective: i64::from((value as u32).min(max_age) as i32),
            announced: value,
            age_relative,
        },
        (None, None, None) => Lifetime {
            effective: i64::from(max_age as i32),
            announced: max_age as i32,
            age_relative,
        },
    }
}

/// The `Age` of a response and what it leaves of its lifetime, `None` where it
/// is not to be stored: the age is no number or beyond the lifetime.
pub fn stored_age(response: &Message, life: &mut Lifetime) -> Option<u32> {
    let Some(value) = first(response, b"age", false) else {
        return Some(0);
    };
    let age = parse_i64(value).filter(|&age| age >= 0)?;
    let age = age.min(i64::from(MAX_AGE)) as u32;
    if age > life.announced as u32 {
        return None;
    }
    // It already spent that of the lifetime in caches on the way.
    let left = life.announced.wrapping_sub(age as i32);
    if life.age_relative && life.effective > i64::from(left) {
        life.effective = i64::from(left);
    }
    Some(age)
}

/// What a later `If-Modified-Since` is compared with.
pub fn last_modified(response: &Message, now: i64) -> i64 {
    let date_of = |name: &[u8]| first(response, name, true).and_then(date::seconds);
    date_of(b"last-modified")
        .filter(|&at| at != 0)
        .or_else(|| date_of(b"date"))
        .filter(|&at| at != 0)
        .unwrap_or(now)
}

/// Whether a conditional request is answered `304 Not Modified`. `etag` is the
/// stored response's.
pub fn not_modified(request: &Message, etag: Option<&[u8]>, last_modified: i64) -> bool {
    let mut any = false;
    for value in values(request, b"if-none-match", false) {
        any = true;
        if value == b"*" {
            return true;
        }
        let Some(etag) = etag.filter(|e| !e.is_empty()) else {
            break;
        };
        if etags_match(etag, value) {
            return true;
        }
    }
    !any && first(request, b"if-modified-since", true)
        .and_then(date::seconds)
        .is_some_and(|since| last_modified <= since)
}
