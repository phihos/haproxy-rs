//! What `bind` and `server` lines, and the global TLS defaults of C, read the
//! same way: protocol lists, versions, certificate stores, QUIC congestion
//! control.
//! C: cfgparse-ssl.c, cfgparse-quic.c, ssl_sock.c, ssl_ckch.c

use std::ffi::OsStr;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::global::System;
use crate::proxy::server::{Congestion, TLS_VERSIONS, TlsVersions};
use crate::text::os_error;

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

/// `ssl_store_load_locations_file()`: whether a CA or CRL file, or a
/// directory of them, can be had; else why not.
pub(crate) fn check_store(system: &dyn System, name: &[u8]) -> Result<(), String> {
    if name == b"@system-ca" {
        return Ok(());
    }
    match read(system, name) {
        Ok(content) if pem_object(&content) => Ok(()),
        Ok(_) => Err("no certificate or crl found".to_string()),
        Err(e) if e.kind() == ErrorKind::IsADirectory => Ok(()),
        Err(e) => Err(os_error(&e)),
    }
}

/// Whether there is anything a certificate store would take.
fn pem_object(content: &[u8]) -> bool {
    content
        .split(|&c| c == b'\n')
        .any(|line| line.starts_with(b"-----BEGIN ") && line.ends_with(b"-----"))
}

pub(crate) fn read(system: &dyn System, name: &[u8]) -> io::Result<Vec<u8>> {
    system.read_file(Path::new(OsStr::from_bytes(name)))
}

/// `ssl_sock_load_srv_cert()`, `ssl_sock_load_cert()`: why a certificate
/// cannot be had at all. Loading it belongs to the TLS implementation.
pub(crate) fn missing_certificate(system: &dyn System, name: &[u8]) -> Option<String> {
    match read(system, name) {
        Err(e) if e.kind() != ErrorKind::IsADirectory => Some(format!(
            "unable to stat SSL certificate from file '{}' : {}.",
            String::from_utf8_lossy(name),
            os_error(&e)
        )),
        _ => None,
    }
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
    keyword: &str,
    value: &[u8],
    experimental_allowed: bool,
) -> Result<(Congestion, bool), CcError> {
    let message = |text: String| CcError::Message(text.into_bytes());
    if value.is_empty() {
        return Err(message(format!(
            "'{keyword}' : missing control congestion algorithm"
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
                        return Err(message(format!(
                            "'{keyword}' : cannot parse max-window argument for '{algorithm}' \
                             algorithm"
                        )));
                    }
                }
            }
            if !closed && value.get(at + 1) != Some(&b')') {
                return Err(message(format!(
                    "'{keyword}' : too many argument for '{algorithm}' algorithm"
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
fn window(keyword: &str, text: &[u8]) -> Result<(u64, usize), String> {
    let (value, mut end) = hap_core::number::strtol(text, 0);
    if end == 0 {
        return Err(format!(
            "'{keyword}' : could not parse congestion window value"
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
        return Err(format!("'{keyword}' : should be between 10k and 4g"));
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
