//! What `bind` and `server` lines, and the global TLS defaults of C, read the
//! same way: protocol lists, versions, QUIC congestion control.
//! C: cfgparse-ssl.c, cfgparse-quic.c, ssl_sock.c

use hap_core::msg;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::global::System;
use crate::proxy::server::{Congestion, TLS_VERSIONS, TlsVersions};

/// The wire form of a list of protocols (`ssl_sock_parse_alpn()`), or the name
/// that is too long.
pub(crate) fn protocols(value: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    let mut out = Vec::with_capacity(value.len() + 1);
    let mut names = value.split(|&c| c == b',').peekable();
    while let Some(name) = names.next() {
        // A final comma ends the list.
        if name.is_empty() && names.peek().is_none() && !out.is_empty() {
            break;
        }
        if name.len() > 255 {
            return Err(name.to_vec());
        }
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    Ok(out)
}

/// `alpn_remove_token()`: drops the names equal to `token`, or starting with
/// it if `prefix`. True if there was one.
pub(crate) fn remove_protocol(list: &mut Vec<u8>, token: &[u8], prefix: bool) -> bool {
    let mut kept = Vec::with_capacity(list.len());
    let mut at = 0;
    while let Some(&length) = list.get(at) {
        let Some(name) = list.get(at + 1..at + 1 + usize::from(length)) else {
            break;
        };
        let found = if prefix {
            name.starts_with(token)
        } else {
            name == token
        };
        if !found {
            kept.push(length);
            kept.extend_from_slice(name);
        }
        at += 1 + usize::from(length);
    }
    let removed = kept.len() != list.len();
    *list = kept;
    removed
}

/// The number of a version name, 1 being SSLv3.
pub(crate) fn version(name: &[u8]) -> Option<u8> {
    let at = TLS_VERSIONS.iter().position(|v| v.as_bytes() == name)?;
    Some(at as u8 + 1)
}

/// `force-tlsv1x` and `no-tlsv1x`: false if `word` names no version.
pub(crate) fn version_option(word: &[u8], versions: &mut TlsVersions) -> bool {
    let Some(at) = word.iter().position(|&c| c == b'-') else {
        return false;
    };
    let version = TLS_VERSIONS
        .iter()
        .position(|known| word[at + 1..] == *known.to_ascii_lowercase().replace('.', "").as_bytes())
        .map(|at| at as u8 + 1);
    match version {
        Some(v) if word.starts_with(b"no-") => versions.disabled |= 1 << (v - 1),
        Some(v) if word.starts_with(b"force-") => (versions.min, versions.max) = (v, v),
        _ => return false,
    }
    true
}

/// Which of TLS 1.2 and 1.3, all that rustls has, the limits leave. Without
/// `ssl-min-ver` a `bind` line starts at TLS 1.2 (`ssl_initial_ctx()`).
pub(crate) fn served(versions: &TlsVersions) -> (bool, bool) {
    let left = |number: u8| {
        versions.disabled & (1 << (number - 1)) == 0
            && (versions.min == 0 || number >= versions.min)
            && (versions.max == 0 || number <= versions.max)
    };
    (left(4), left(5))
}

/// A file name under `ca-base` or `crt-base`: absolute ones and those of
/// stores (`@`) stay.
pub(crate) fn based(base: Option<&Vec<u8>>, name: &[u8]) -> Vec<u8> {
    match base {
        Some(base) if !name.starts_with(b"/") && !name.starts_with(b"@") => {
            [base, &b"/"[..], name].concat()
        }
        _ => name.to_vec(),
    }
}

impl TlsVersions {
    /// The limits of a `crt-list` line, which override those of its line.
    pub(crate) fn of_entry(&self, entry: Option<&TlsVersions>) -> TlsVersions {
        let mut versions = *self;
        if let Some(entry) = entry {
            if entry.min > 0 {
                versions.min = entry.min;
            }
            if entry.max > 0 {
                versions.max = entry.max;
            }
        }
        versions
    }

    /// What the `ssl-default-*-options` add to a line's own.
    pub(crate) fn add_defaults(&mut self, defaults: &TlsVersions) {
        self.disabled |= defaults.disabled;
        if self.min == 0 {
            self.min = defaults.min;
        }
        if self.max == 0 {
            self.max = defaults.max;
        }
    }
}

/// What is left of the versions when the bits of `disabled` are taken out.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Range {
    /// Some version is left.
    pub any: bool,
    /// The disabled versions that have enabled ones on both sides, one for
    /// each gap.
    pub holes: Vec<&'static str>,
}

pub(crate) fn version_range(disabled: u8) -> Range {
    // The reference's OpenSSL has no SSLv3.
    let disabled = disabled | 1;
    let mut range = Range::default();
    let mut hole = None;
    for (at, name) in TLS_VERSIONS.iter().enumerate() {
        if disabled & (1 << at) != 0 {
            if range.any {
                hole = Some(*name);
            }
            continue;
        }
        range.any = true;
        range.holes.extend(hole.take());
    }
    range
}

pub(crate) fn read(system: &dyn System, name: &[u8]) -> io::Result<Vec<u8>> {
    system.read_file(Path::new(OsStr::from_bytes(name)))
}

/// Why `quic-cc-algo` refused its value. The messages have no final period.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CcError {
    Message(Vec<u8>),
    /// `nocc` without `expose-experimental-directives`, which is reported on
    /// its own: this is the alert.
    Experimental(Vec<u8>),
}

/// `parse_cc_algo()`: `<algorithm>[([<window>][,])]`. True if something
/// experimental was used.
pub(crate) fn congestion(
    keyword: &[u8],
    value: &[u8],
    experimental_allowed: bool,
) -> Result<(Congestion, bool), CcError> {
    let message = CcError::Message;
    if value.is_empty() {
        return Err(message(msg!(
            "'{}' : missing control congestion algorithm",
            keyword
        )));
    }
    let name_len = value.iter().position(|&c| c == b'(').unwrap_or(value.len());
    let mut experimental = false;
    let algorithm = match &value[..name_len] {
        b"newreno" => "newreno",
        b"cubic" => "cubic",
        b"bbr" => "bbr",
        b"nocc" => {
            if !experimental_allowed {
                return Err(CcError::Experimental(
                    [
                        b"'",
                        value,
                        b"' algo is experimental, must be allowed via a global \
                          'expose-experimental-directives'",
                    ]
                    .concat(),
                ));
            }
            experimental = true;
            "nocc"
        }
        _ => {
            return Err(CcError::Message(
                [b"'", value, b"' : unknown control congestion algorithm"].concat(),
            ));
        }
    };
    let mut max_window = None;
    let mut at = name_len;
    if value.get(at) == Some(&b'(') {
        at += 1;
        if value.get(at) != Some(&b')') {
            let mut closed = false;
            if value.get(at) != Some(&b',') {
                let (size, used) =
                    window(keyword, value.get(at..).unwrap_or_default()).map_err(message)?;
                max_window = Some(size);
                at += used;
                match value.get(at) {
                    Some(b')') => closed = true,
                    Some(b',') => {}
                    _ => {
                        return Err(message(msg!(
                            "'{}' : cannot parse max-window argument for '{}' \
                             algorithm",
                            keyword,
                            algorithm
                        )));
                    }
                }
            }
            if !closed && value.get(at + 1) != Some(&b')') {
                return Err(message(msg!(
                    "'{}' : too many argument for '{}' algorithm",
                    keyword,
                    algorithm
                )));
            }
        }
    }
    let congestion = Congestion {
        algorithm,
        max_window,
    };
    Ok((congestion, experimental))
}

/// The window of `quic-cc-algo name(window,)`, read as `strtoul(.., 0)` does.
fn window(keyword: &[u8], text: &[u8]) -> Result<(u64, usize), Vec<u8>> {
    let (value, mut end) = hap_core::number::strtol(text, 0);
    if end == 0 {
        return Err(msg!(
            "'{}' : could not parse congestion window value",
            keyword
        ));
    }
    let mut size = value as u64;
    let shift = match text.get(end) {
        Some(b'k') => 10,
        Some(b'm') => 20,
        Some(b'g') => 30,
        _ => 0,
    };
    if shift > 0 {
        size = size.wrapping_shl(shift);
        end += 1;
    }
    if !(10240..=4 << 30).contains(&size) {
        return Err(msg!("'{}' : should be between 10k and 4g", keyword));
    }
    Ok((size, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_lists() {
        let mut list = protocols(b"h2,http/1.1,h2c,").expect("list");
        assert_eq!(list, b"\x02h2\x08http/1.1\x03h2c");
        assert!(remove_protocol(&mut list, b"h2", false));
        assert_eq!(list, b"\x08http/1.1\x03h2c");
        assert!(remove_protocol(&mut list, b"h", true));
        assert!(list.is_empty());
    }

    #[test]
    fn versions_and_holes() {
        let mut versions = TlsVersions::default();
        assert!(version_option(b"no-tlsv12", &mut versions));
        assert!(!version_option(b"no-tlsv14", &mut versions));
        assert_eq!(version_range(versions.disabled).holes, ["TLSv1.2"]);
        assert!(!version_range(0x1e).any);
    }
}
