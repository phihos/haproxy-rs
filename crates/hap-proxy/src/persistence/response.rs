//! The `Set-Cookie` headers of a response, of which only the first pair of each
//! counts.
//! C: http_ana.c: http_manage_server_side_cookies()

use hap_config::proxy::persistence::CookieFlags;
use hap_core::base64::encode_30bits;

use super::parse::Pair;
use super::request::{DELIM, DELIM_DATE};

/// What the scan of one header goes by.
pub(super) struct Rules<'a> {
    /// The backend's cookie, empty without one.
    pub name: &'a [u8],
    pub flags: CookieFlags,
    /// `capture cookie` of the frontend.
    pub capture: Option<(&'a [u8], u32)>,
    pub ignore: bool,
    /// The request went to the server its cookie or a rule names.
    pub direct: bool,
    /// Whether a server answers, and its cookie.
    pub server: Option<Option<&'a [u8]>>,
}

/// What is to happen to a header.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Change {
    /// It is not the persistence cookie.
    None,
    /// It is, and stays as it is.
    Found,
    Delete,
    /// The new value.
    Replace(Vec<u8>),
}

/// What the scan of one header says.
#[derive(Debug)]
pub(super) struct Scanned {
    /// The length the value has now, from the start of `text`, if the blanks
    /// around the `=` have gone.
    pub shortened: Option<usize>,
    pub change: Change,
}

impl Rules<'_> {
    /// Looks at the value of `length` bytes which starts at `start` of `text`.
    pub fn header(
        &self,
        captured: &mut Option<Vec<u8>>,
        text: &mut Vec<u8>,
        start: usize,
        length: usize,
    ) -> Scanned {
        let mut scanned = Scanned {
            shortened: None,
            change: Change::None,
        };
        let mut end = start + length;
        if start >= end {
            return scanned;
        }
        let mut pair = Pair::scan(text, start, end, true, b";");
        // A name without a `=`.
        if pair.equal == pair.val_end {
            return scanned;
        }
        let gone = pair.strip(text);
        if gone != 0 {
            end -= gone;
            scanned.shortened = Some(end - start);
        }
        if let Some((name, length)) = self.capture {
            let whole = &text[pair.att_beg..pair.val_end];
            if captured.is_none() && whole.len() >= name.len() && whole.starts_with(name) {
                *captured = Some(whole[..whole.len().min(length as usize)].to_vec());
            }
        }
        if self.ignore || self.name.is_empty() || &text[pair.att_beg..pair.att_end] != self.name {
            return scanned;
        }
        let flags = self.flags;
        let cookie = self.server.flatten();
        scanned.change = if flags.contains(CookieFlags::PRESERVE) {
            Change::Found
        } else if self.server.is_some() && flags.contains(CookieFlags::INSERT)
            || self.direct && flags.contains(CookieFlags::INDIRECT)
        {
            Change::Delete
        } else if let Some(cookie) = cookie
            && flags.contains(CookieFlags::REWRITE)
        {
            let new = [&text[..pair.val_beg], cookie, &text[pair.val_end..end]].concat();
            Change::Replace(new)
        } else if let Some(cookie) = cookie
            && flags.contains(CookieFlags::PREFIX)
        {
            let new = [
                &text[..pair.val_beg],
                cookie,
                &[DELIM],
                &text[pair.val_beg..end],
            ]
            .concat();
            Change::Replace(new)
        } else {
            Change::Found
        };
        scanned
    }
}

/// What goes into an inserted cookie.
pub(super) struct Insert<'a> {
    pub name: &'a [u8],
    /// The server's cookie; without one the client's is to be removed.
    pub cookie: Option<&'a [u8]>,
    pub flags: CookieFlags,
    pub domain: Option<&'a [u8]>,
    pub attributes: Option<&'a [u8]>,
    pub max_idle: u32,
    pub max_life: u32,
    pub first_date: i32,
    /// Seconds since the epoch.
    pub now: i64,
}

impl Insert<'_> {
    /// The value of the `Set-Cookie` header.
    pub fn value(&self) -> Vec<u8> {
        let mut value = self.name.to_vec();
        match self.cookie {
            None => value.extend(b"=; Expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/"),
            Some(cookie) => {
                value.push(b'=');
                value.extend(cookie);
                if self.max_idle != 0 || self.max_life != 0 {
                    // Rounded up to the next 4 seconds.
                    let now = (self.now.wrapping_add(3) >> 2) as u32;
                    value.push(DELIM_DATE);
                    value.extend(encode_30bits(now));
                    if self.max_life != 0 {
                        let first = match self.first_date {
                            0 => now,
                            date => (date >> 2) as u32,
                        };
                        value.push(DELIM_DATE);
                        value.extend(encode_30bits(first));
                    }
                }
                value.extend(b"; path=/");
            }
        }
        if let Some(domain) = self.domain {
            value.extend(b"; domain=");
            value.extend(domain);
        }
        if self.flags.contains(CookieFlags::HTTPONLY) {
            value.extend(b"; HttpOnly");
        }
        if self.flags.contains(CookieFlags::SECURE) {
            value.extend(b"; Secure");
        }
        if let Some(attributes) = self.attributes {
            value.extend(b"; ");
            value.extend(attributes);
        }
        value
    }
}
