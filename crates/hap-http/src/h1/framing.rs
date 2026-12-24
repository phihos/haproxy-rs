//! `Transfer-Encoding`, `Connection` and `Upgrade`: what they say about a message.
//! The serializer side uses the same functions on the values it sends.
//! C: h1.c: h1_parse_xfer_enc_header, h1_parse_connection_header,
//! h1_parse_upgrade_header

use super::options::Hardening;
use super::state::MsgFlags;
use crate::chars::{is_lws, trim_lws_end};
use crate::header::{filter_list, value_end};

/// A `Transfer-Encoding` value that is wrong. `fatal` ones cannot be accepted by
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadEncoding {
    pub fatal: bool,
}

/// Records the codings of one `Transfer-Encoding` value in `flags`.
pub fn parse_transfer_encoding(flags: &mut MsgFlags, value: &[u8]) -> Result<(), BadEncoding> {
    if value.is_empty() {
        return Err(BadEncoding { fatal: false });
    }
    flags.set(MsgFlags::XFER_ENC);
    let mut bad = false;
    let mut at = 0;
    while at < value.len() {
        if is_lws(value[at]) {
            at += 1;
            continue;
        }
        let end = at + value_end(&value[at..]);
        // a comma at the end means the last value is empty
        bad |= end + 1 == value.len();
        let word = trim_lws_end(&value[at..end]);
        flags.clear(MsgFlags::CHNK);
        if word.is_empty() {
            bad = true;
        } else if word.eq_ignore_ascii_case(b"chunked") {
            // chunked must not be applied twice
            bad |= flags.has(MsgFlags::TE_CHUNKED);
            flags.set(MsgFlags::TE_CHUNKED | MsgFlags::CHNK);
        } else {
            // a request must end with chunked
            if flags.0 & (MsgFlags::RESP | MsgFlags::TE_CHUNKED) == MsgFlags::TE_CHUNKED {
                return Err(BadEncoding { fatal: true });
            }
            flags.set(MsgFlags::TE_OTHER);
        }
        at = end + 1;
    }
    if bad {
        Err(BadEncoding { fatal: false })
    } else {
        Ok(())
    }
}

/// Records the `close`, `keep-alive` and `upgrade` tokens of a `Connection`
/// value. With `CLEAN_CONN_HDR` in `flags` the first two are removed from it, in
/// place. Returns the length of what is left; a header left empty is dropped.
pub fn parse_connection(flags: &mut MsgFlags, value: &mut [u8]) -> usize {
    let clean = flags.has(MsgFlags::CLEAN_CONN_HDR);
    let len = filter_list(value, |word| {
        if word.eq_ignore_ascii_case(b"keep-alive") {
            flags.set(MsgFlags::CONN_KAL);
        } else if word.eq_ignore_ascii_case(b"close") {
            flags.set(MsgFlags::CONN_CLO);
        } else {
            if word.eq_ignore_ascii_case(b"upgrade") {
                flags.set(MsgFlags::CONN_UPG);
            }
            return false;
        }
        clean
    });
    if !clean {
        return value.len();
    }
    value[len..].fill(b' ');
    len
}

/// Looks for `websocket` in an `Upgrade` value and removes the protocols that must
/// not be forwarded, in place. Returns the length of what is left.
pub fn parse_upgrade(
    flags: &mut MsgFlags,
    value: &mut [u8],
    mut harden: impl FnMut(Hardening) -> bool,
) -> usize {
    let clean = flags.has(MsgFlags::CLEAN_CONN_HDR);
    let len = filter_list(value, |word| {
        if word.eq_ignore_ascii_case(b"websocket") {
            flags.set(MsgFlags::UPG_WEBSOCKET);
            false
        } else if clean && (word.eq_ignore_ascii_case(b"h2c") || word.eq_ignore_ascii_case(b"h2")) {
            true
        } else {
            !word.eq_ignore_ascii_case(b"webtransport") && harden(Hardening::REJ_UNEXP_REQ_UPG)
        }
    });
    if clean {
        value[len..].fill(b' ');
    }
    if len > 0 {
        flags.set(MsgFlags::UPG_HDR);
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    fn te(flags: u32, values: &[&str]) -> (u32, Result<(), BadEncoding>) {
        let mut f = MsgFlags(flags);
        let mut result = Ok(());
        for v in values {
            result = parse_transfer_encoding(&mut f, v.as_bytes());
            if result.is_err() {
                break;
            }
        }
        (f.0 & !flags, result)
    }

    #[test]
    fn transfer_encodings() {
        let chunked = MsgFlags::XFER_ENC | MsgFlags::TE_CHUNKED | MsgFlags::CHNK;
        assert_eq!(te(0, &["CHUNKED"]), (chunked, Ok(())));
        assert_eq!(te(0, &["gzip, chunked"]).0, chunked | MsgFlags::TE_OTHER);
        let soft = Err(BadEncoding { fatal: false });
        for bad in [
            &[""][..],
            &["chunked,"],
            &["chunked, chunked"],
            &[",chunked"],
        ] {
            assert_eq!(te(0, bad).1, soft, "{bad:?}");
        }
        let fatal = Err(BadEncoding { fatal: true });
        assert_eq!(te(0, &["chunked", "gzip"]).1, fatal);
        let (f, r) = te(MsgFlags::RESP, &["chunked, gzip"]);
        assert_eq!((f & MsgFlags::CHNK, r), (0, Ok(())));
    }

    #[test]
    fn connection_tokens() {
        let mut flags = MsgFlags(MsgFlags::CLEAN_CONN_HDR);
        let mut value = b"close, foo, keep-alive, upgrade".to_vec();
        let len = parse_connection(&mut flags, &mut value);
        assert_eq!(&value[..len], b"foo,upgrade");
        assert!(value[len..].iter().all(|&c| c == b' '));
        for mask in [MsgFlags::CONN_CLO, MsgFlags::CONN_KAL, MsgFlags::CONN_UPG] {
            assert!(flags.has(mask));
        }
        let mut kept = b"close".to_vec();
        assert_eq!(parse_connection(&mut MsgFlags(0), &mut kept), 5);
        assert_eq!(kept, b"close");
    }

    #[test]
    fn upgrade_tokens() {
        let mut flags = MsgFlags(MsgFlags::CLEAN_CONN_HDR);
        let mut value = b"h2c, x, websocket".to_vec();
        let len = parse_upgrade(&mut flags, &mut value, |_| false);
        assert_eq!(&value[..len], b"x,websocket");
        assert!(flags.has(MsgFlags::UPG_WEBSOCKET) && flags.has(MsgFlags::UPG_HDR));
        let mut value = b"x, websocket, webtransport".to_vec();
        let len = parse_upgrade(&mut flags, &mut value, |_| true);
        assert_eq!(&value[..len], b"websocket,webtransport");
    }
}
