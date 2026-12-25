//! The `Cookie` headers of a request: which server its cookie names, what the
//! server is not to see of it, and what `capture cookie` takes.
//! C: http_ana.c: http_manage_client_side_cookies()

use hap_config::proxy::persistence::CookieFlags;
use hap_core::base64::decode_30bits;

use super::ClientCookie;
use super::parse::{Pair, delete_values};

/// What a server's cookie is followed by in prefix mode (`COOKIE_DELIM`).
pub(super) const DELIM: u8 = b'~';
/// What the dates of an expiring cookie follow (`COOKIE_DELIM_DATE`).
pub(super) const DELIM_DATE: u8 = b'|';

fn memchr(needle: u8, text: &[u8]) -> Option<usize> {
    text.iter().position(|&c| c == needle)
}

/// What the first server with a cookie is like.
pub(super) enum Found {
    /// It takes the request; `up` unless it is down and used anyway.
    Use {
        server: usize,
        up: bool,
    },
    /// Servers with it are down.
    Down,
    None,
}

/// What the scan goes by.
pub(super) struct Rules<'a> {
    /// The backend's cookie, empty without one.
    pub name: &'a [u8],
    pub flags: CookieFlags,
    pub max_idle: u32,
    pub max_life: u32,
    /// `capture cookie` of the frontend.
    pub capture: Option<(&'a [u8], u32)>,
    pub ignore: bool,
    pub lookup: &'a dyn Fn(&[u8]) -> Found,
    /// Seconds since the epoch.
    pub now: i64,
}

/// What the scan finds, over all the headers of a request.
#[derive(Debug, Default)]
pub(super) struct Seen {
    pub state: ClientCookie,
    /// The server is decided: before the scan, or by a cookie.
    pub assigned: bool,
    pub server: Option<usize>,
    pub last_date: i32,
    pub first_date: i32,
    pub captured: Option<Vec<u8>>,
}

/// A date of a cookie: five characters of 4-second units.
fn date(text: &[u8]) -> Option<i32> {
    decode_30bits(text)
        .filter(|&value| value > 0)
        .map(|value| (value as i32).wrapping_shl(2))
}

impl Rules<'_> {
    /// `capture cookie` takes the first pair which begins with its name.
    fn take_capture(&self, seen: &mut Seen, text: &[u8], pair: &Pair) {
        let Some((name, length)) = self.capture else {
            return;
        };
        let whole = &text[pair.att_beg..pair.val_end];
        if seen.captured.is_none() && whole.len() >= name.len() && whole.starts_with(name) {
            seen.captured = Some(whole[..whole.len().min(length as usize)].to_vec());
        }
    }

    /// Where the server's part of the persistence cookie at `pair` ends, with
    /// the dates read and checked.
    fn server_part(&self, seen: &mut Seen, text: &[u8], pair: &Pair) -> usize {
        let value = &text[pair.val_beg..pair.val_end];
        if self.flags.contains(CookieFlags::PREFIX) {
            return pair.val_beg + memchr(DELIM, value).unwrap_or(value.len());
        }
        let mut end = pair.val_end;
        if let Some(bar) = memchr(DELIM_DATE, value) {
            end = pair.val_beg + bar;
            let last = &value[bar + 1..];
            if let Some(last_date) = date(last) {
                seen.last_date = last_date;
            }
            if let Some(second) = memchr(DELIM_DATE, last)
                && last.len() - second > 5
                && let Some(first_date) = date(&last[second + 1..])
            {
                seen.first_date = first_date;
            }
        }
        // C subtracts in `long` and compares as `int`.
        let age = |then: i32| self.now.wrapping_sub(then.into()) as i32;
        let ahead = |then: i32| i64::from(then).wrapping_sub(self.now) as i32;
        let expired = |then: i32, limit: u32| {
            then != 0 && limit != 0 && (age(then) > limit as i32 || ahead(then) > 86400)
        };
        let stale = if expired(seen.first_date, self.max_life) {
            Some(ClientCookie::Old)
        } else if expired(seen.last_date, self.max_idle) {
            Some(ClientCookie::Expired)
        } else {
            None
        };
        if let Some(stale) = stale {
            seen.state = stale;
            (seen.first_date, seen.last_date) = (0, 0);
            return pair.val_beg;
        }
        end
    }

    /// Looks for the server of the persistence cookie whose server's part is
    /// `value`.
    fn find_server(&self, seen: &mut Seen, value: &[u8]) {
        let found = if value.is_empty() || self.ignore || seen.assigned {
            Found::None
        } else {
            (self.lookup)(value)
        };
        match found {
            Found::Use { server, up } => {
                seen.state = if up {
                    ClientCookie::Valid
                } else {
                    ClientCookie::Down
                };
                seen.assigned = true;
                seen.server = Some(server);
                return;
            }
            Found::Down => seen.state = ClientCookie::Down,
            Found::None => {}
        }
        // C tests the bits of three states, which are all the field has: what
        // an earlier cookie of the request has said stays.
        if seen.state == ClientCookie::None {
            seen.state = if self.ignore || seen.assigned {
                ClientCookie::Unused
            } else {
                ClientCookie::Invalid
            };
        }
    }

    /// Goes through the cookies of one header, whose value of `length` bytes
    /// without blanks around it starts at `start` of `text`. Returns the
    /// length of what is to be sent on, from the start of `text`, if it is no
    /// longer `length`.
    pub fn header(
        &self,
        seen: &mut Seen,
        text: &mut Vec<u8>,
        start: usize,
        length: usize,
    ) -> Option<usize> {
        let mut end = start + length;
        // Where to delete from, and whether anything of the header is to stay.
        let mut delete_from = None;
        let mut preserve = false;
        let mut prev = start;
        let mut first = true;
        while prev < end {
            let mut pair = Pair::scan(text, prev, end, first, b",;");
            first = false;
            // Attributes of the cookie before them.
            if pair.att_beg < end && text[pair.att_beg] == b'$' {
                prev = pair.next;
                continue;
            }
            // A cookie without a value is not ours.
            if pair.equal == pair.next {
                preserve = true;
                if let Some(mut from) = delete_from.take() {
                    let gone = delete_values(text, start, end, &mut from, prev);
                    pair.next -= gone;
                    end -= gone;
                }
                prev = pair.next;
                continue;
            }
            end -= pair.strip(text);
            self.take_capture(seen, text, &pair);
            let named = !self.name.is_empty() && &text[pair.att_beg..pair.att_end] == self.name;
            if named {
                let delim = self.server_part(seen, text, &pair);
                self.find_server(seen, &text[pair.val_beg..delim]);
                if self.flags.contains(CookieFlags::PREFIX) && delim != pair.val_end {
                    // The server never sees its own name.
                    let gone = delim + 1 - pair.val_beg;
                    text.drain(pair.val_beg..delim + 1);
                    pair.next -= gone;
                    end -= gone;
                    delete_from = None;
                    preserve = true;
                } else if delete_from.is_none()
                    && self
                        .flags
                        .contains(CookieFlags::INSERT | CookieFlags::INDIRECT)
                {
                    delete_from = Some(prev);
                }
            } else {
                preserve = true;
                if let Some(mut from) = delete_from.take() {
                    let gone = delete_values(text, start, end, &mut from, prev);
                    pair.next -= gone;
                    end -= gone;
                }
            }
            prev = pair.next;
        }
        if let Some(from) = delete_from {
            end = if preserve { from } else { start };
        }
        let left = end - start;
        (left != length).then_some(left)
    }
}
