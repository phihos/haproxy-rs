//! A decoded list of fields, as HPACK and QPACK give it, what the hardening
//! settings make of its fields, and the conversion of a trailer list.
//! C: http-hdr-t.h, http.h, http_htx.c: http_trailers_to_htx

use crate::message::Text;
use std::borrow::Cow;

use crate::chars::{is_token, trim_lws};
use crate::h1::{Hardening, Options};
use crate::message::{Block, Field, Message};

/// A pseudo-header. C also reserves a number for `Host`, which never comes
/// out of a decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pseudo {
    Authority = 1,
    Method = 2,
    Path = 3,
    Scheme = 4,
    Status = 5,
    Protocol = 7,
}

impl Pseudo {
    pub fn name(self) -> &'static [u8] {
        match self {
            Pseudo::Authority => b":authority",
            Pseudo::Method => b":method",
            Pseudo::Path => b":path",
            Pseudo::Scheme => b":scheme",
            Pseudo::Status => b":status",
            Pseudo::Protocol => b":protocol",
        }
    }

    pub fn from_name(name: &[u8]) -> Option<Pseudo> {
        [
            Pseudo::Authority,
            Pseudo::Method,
            Pseudo::Path,
            Pseudo::Scheme,
            Pseudo::Status,
            Pseudo::Protocol,
        ]
        .into_iter()
        .find(|p| p.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name<'a> {
    /// A pseudo-header the decoder knew from the index alone.
    Pseudo(Pseudo),
    /// Any other name, including pseudo-headers spelled out. Not empty.
    Literal(Cow<'a, [u8]>),
}

impl Name<'_> {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Name::Pseudo(p) => p.name(),
            Name::Literal(n) => n,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header<'a> {
    pub name: Name<'a>,
    pub value: Cow<'a, [u8]>,
}

impl<'a> Header<'a> {
    /// A field with a spelled out name.
    pub fn literal(name: &'a [u8], value: &'a [u8]) -> Header<'a> {
        Header {
            name: Name::Literal(Cow::Borrowed(name)),
            value: Cow::Borrowed(value),
        }
    }
}

/// The settings a conversion follows, and which hardening conditions it met
/// (`found`) and acted on (`fixed`). Both only grow; the caller resets them.
/// C: http_hdng_chk
#[derive(Debug, Clone, Copy)]
pub struct Checks<'a> {
    pub options: &'a Options,
    pub found: Hardening,
    pub fixed: Hardening,
}

impl<'a> Checks<'a> {
    pub fn new(options: &'a Options) -> Checks<'a> {
        Checks {
            options,
            found: Hardening::NONE,
            fixed: Hardening::NONE,
        }
    }

    /// Notes that the condition of `check` is met and says whether to act on
    /// it. C: http_harden
    pub fn harden(&mut self, check: Hardening) -> bool {
        self.found.0 |= check.0;
        let enabled = self.options.hardening.has(check);
        if enabled {
            self.fixed.0 |= check.0;
        }
        enabled
    }

    /// NUL, CR and LF are never allowed in a value, other controls if the
    /// check is off. C: http_header_has_forbidden_char
    pub fn value_is_forbidden(&mut self, value: &[u8]) -> bool {
        value.iter().any(|&c| {
            matches!(c, 0 | b'\r' | b'\n')
                || ((c < 0x20 || c == 0x7f)
                    && c != b'\t'
                    // C does not even note the condition when the check is off
                    && self.options.hardening.has(Hardening::REJ_CTL_IN_HDR)
                    && self.harden(Hardening::REJ_CTL_IN_HDR))
        })
    }
}

/// Why a trailer list is refused. C: HTTP_PRS_*
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrailerError {
    Name = 1,
    Value = 2,
    Pseudo = 3,
    Forbidden = 4,
    TooMany = 5,
    TooLarge = 6,
}

/// Fields that change framing or routing.
const FORBIDDEN_TRAILERS: [&[u8]; 8] = [
    b"host",
    b"content-length",
    b"connection",
    b"proxy-connection",
    b"keep-alive",
    b"upgrade",
    b"te",
    b"transfer-encoding",
];

fn starts_with_x(name: &[u8]) -> bool {
    matches!(name, [b'x' | b'X', b'-', ..])
}

/// Appends a trailer section to the message, which is unchanged on error.
/// `upper_case_names` is set for HTTP/1 only. C: http_trailers_to_htx
pub fn trailers_to_message(
    list: &[Header<'_>],
    out: &mut Message,
    upper_case_names: bool,
    checks: &mut Checks<'_>,
) -> Result<(), TrailerError> {
    let before = out.clone();
    let result = add_trailers(list, out, upper_case_names, checks);
    if result.is_err() {
        *out = before;
    }
    result
}

fn add_trailers(
    list: &[Header<'_>],
    out: &mut Message,
    upper_case_names: bool,
    checks: &mut Checks<'_>,
) -> Result<(), TrailerError> {
    for header in list {
        let name = match &header.name {
            Name::Literal(n) if !n.starts_with(b":") => n,
            _ => return Err(TrailerError::Pseudo),
        };
        for &c in name.iter() {
            if (!upper_case_names && c.is_ascii_uppercase())
                || !is_token(c)
                || (c == b'_' && checks.harden(Hardening::REJ_USCORE_TLR_NAM))
            {
                return Err(TrailerError::Name);
            }
        }
        if FORBIDDEN_TRAILERS
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
        {
            return Err(TrailerError::Forbidden);
        }
        if checks.value_is_forbidden(&header.value) {
            return Err(TrailerError::Value);
        }
        if checks.harden(Hardening::DEL_ALL_TLR) {
            continue;
        }
        if checks.found.has(Hardening::REJ_USCORE_TLR_NAM)
            && name.contains(&b'_')
            && checks.harden(Hardening::DEL_USCORE_TLR_NAM)
        {
            continue;
        }
        if checks.options.hardening.has(Hardening::DEL_UNREG_TLR)
            && starts_with_x(name)
            && checks.harden(Hardening::DEL_UNREG_TLR)
        {
            continue;
        }
        out.push(Block::Trailer(Field {
            name: Text::lowercased(name),
            value: trim_lws(&header.value).into(),
        }))
        .map_err(|_| TrailerError::TooMany)?;
    }
    if list.len() > checks.options.max_headers {
        return Err(TrailerError::TooMany);
    }
    out.push(Block::EndOfTrailers)
        .map_err(|_| TrailerError::TooLarge)
}
