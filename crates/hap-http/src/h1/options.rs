//! What the parser accepts and refuses: accepted violations
//! (`option accept-unsafe-violations-in-http-*` and
//! `acceptable-http-*-violations`), `http-hardening` checks and size limits.
//! C: http.c, http-t.h

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// Which side of a transaction an option applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
    Both,
}

/// Violations that are accepted, one bit each, numbered as `HTTP_VIO_*`. The
/// runtime gives the parser the global mask if the proxy has the option to accept
/// violations, and [`Violations::NONE`] otherwise. An accepted violation is still
/// reported for capture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Violations(pub u32);

macro_rules! bits {
    ($type:ident: $($name:ident = $bit:expr, $word:literal, $dir:ident;)*) => {
        impl $type {
            $(pub const $name: $type = $type(1 << $bit);)*
            /// Configuration keyword, bit and direction, in the order of C.
            pub const KEYWORDS: &[(&str, $type, Direction)] =
                &[$(($word, $type::$name, Direction::$dir)),*];
        }
    };
}

bits! { Violations:
    URL_FRAGMENT = 0, "fragment-in-url", Request;
    URL_NON_ASCII = 1, "non-ascii-in-url", Request;
    STATUS_LONG = 2, "long-status-code", Response;
    STATUS_SHORT = 3, "short-status-code", Response;
    HEADER_NAME_NON_TOKEN = 4, "non-token-in-header-name", Both;
    HEADER_VALUE_NUL = 5, "nul-in-header-value", Both;
    TRANSFER_ENCODING = 6, "inconsistent-transfer-encoding", Response;
    AUTHORITY_UNPARSABLE = 7, "unparsable-authority", Request;
    CONNECT_AUTHORITY = 8, "invalid-connect-authority", Request;
    AUTHORITY_EMPTY_HOST = 9, "empty-authority-host", Request;
    AUTHORITY_HOST_MISMATCH = 10, "mismatch-authority-host", Request;
    VERSION_STRING = 11, "invalid-version-string", Both;
    WEBSOCKET_KEY = 12, "invalid-websocket-key", Both;
    HTTP10_STATUS_1XX = 13, "http-1.0-status-1xx", Response;
    TRACE_CONTENT = 14, "trace-with-content", Request;
}

impl Violations {
    pub const NONE: Violations = Violations(0);
    /// The default of the global masks.
    pub const ALL: Violations = Violations(!0);

    pub fn allows(self, violation: Violations) -> bool {
        self.0 & violation.0 != 0
    }
}

/// `http-hardening` checks, one bit each, numbered as `HTTP_HRD_*`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Hardening(pub u32);

bits! { Hardening:
    REJ_DUP_HOST_HDR = 0, "reject-duplicate-host-header", Request;
    REJ_LCASE_METHOD = 1, "reject-lowercase-method", Request;
    REJ_USCORE_HDR_NAM = 2, "reject-underscore-in-header-name", Both;
    REJ_USCORE_TLR_NAM = 3, "reject-underscore-in-trailer-name", Both;
    DEL_USCORE_HDR_NAM = 4, "delete-underscore-in-header-name", Both;
    DEL_USCORE_TLR_NAM = 5, "delete-underscore-in-trailer-name", Both;
    DEL_UNREG_HDR = 6, "delete-unregistered-header-fields", Both;
    DEL_UNREG_TLR = 7, "delete-unregistered-trailer-fields", Both;
    DEL_ALL_TLR = 8, "delete-all-trailer-fields", Both;
    REJ_HDR_FOLD = 9, "reject-header-trailer-folding", Both;
    REJ_CTL_IN_HDR = 10, "reject-ctl-in-header-trailer", Both;
    REJ_CL_TE = 11, "reject-content-length-with-te", Both;
    REJ_CL_LEAD_ZERO = 12, "reject-content-length-leading-zero", Both;
    REJ_CL_DUP = 13, "reject-duplicate-content-length", Both;
    REJ_FORB_PAYLOAD = 14, "reject-forbidden-payload", Response;
    REJ_OOR_STATUS = 15, "reject-out-of-range-status", Response;
    REJ_ADV_METH = 16, "reject-advanced-methods", Request;
    REJ_UNEXP_REQ_PLD = 17, "reject-unexpected-request-payload", Request;
    REJ_UNEXP_REQ_UPG = 18, "reject-unexpected-request-upgrade", Request;
}

impl Hardening {
    pub const NONE: Hardening = Hardening(0);
    pub const ALL_REJECT: Hardening = Hardening(
        Self::REJ_DUP_HOST_HDR.0
            | Self::REJ_LCASE_METHOD.0
            | Self::REJ_USCORE_HDR_NAM.0
            | Self::REJ_USCORE_TLR_NAM.0
            | Self::REJ_HDR_FOLD.0
            | Self::REJ_CTL_IN_HDR.0
            | Self::REJ_CL_TE.0
            | Self::REJ_CL_LEAD_ZERO.0
            | Self::REJ_CL_DUP.0
            | Self::REJ_FORB_PAYLOAD.0
            | Self::REJ_OOR_STATUS.0
            | Self::REJ_ADV_METH.0
            | Self::REJ_UNEXP_REQ_PLD.0
            | Self::REJ_UNEXP_REQ_UPG.0,
    );
    pub const ALL_DELETE: Hardening = Hardening(
        Self::DEL_USCORE_HDR_NAM.0
            | Self::DEL_USCORE_TLR_NAM.0
            | Self::DEL_UNREG_HDR.0
            | Self::DEL_UNREG_TLR.0
            | Self::DEL_ALL_TLR.0,
    );
    pub const ALL: Hardening = Hardening(!0);

    /// The implicit `trusted` profile.
    pub const TRUSTED: Hardening = Hardening::NONE;
    /// The implicit `untrusted` profile.
    pub const UNTRUSTED: Hardening = Hardening(
        Self::REJ_LCASE_METHOD.0
            | Self::REJ_HDR_FOLD.0
            | Self::REJ_CTL_IN_HDR.0
            | Self::DEL_USCORE_HDR_NAM.0
            | Self::DEL_USCORE_TLR_NAM.0
            | Self::REJ_CL_TE.0
            | Self::REJ_CL_LEAD_ZERO.0
            | Self::REJ_CL_DUP.0
            | Self::REJ_FORB_PAYLOAD.0
            | Self::REJ_OOR_STATUS.0,
    );
    /// The implicit `basic-web` profile.
    pub const BASIC_WEB: Hardening = Hardening(
        Self::UNTRUSTED.0
            | Self::DEL_UNREG_HDR.0
            | Self::DEL_UNREG_TLR.0
            | Self::DEL_ALL_TLR.0
            | Self::REJ_ADV_METH.0
            | Self::REJ_UNEXP_REQ_PLD.0
            | Self::REJ_UNEXP_REQ_UPG.0,
    );

    pub fn has(self, check: Hardening) -> bool {
        self.0 & check.0 != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub accept: Violations,
    pub hardening: Hardening,
    /// `h1-accept-payload-with-any-method`: HTTP/1.0 GET, HEAD and DELETE may
    /// carry a body.
    pub payload_with_any_method: bool,
    /// `h1-do-not-close-on-insecure-transfer-encoding`.
    pub keep_alive_on_te_with_cl: bool,
    /// `tune.http.maxhdr`, including the end of headers.
    pub max_headers: usize,
    /// `tune.bufsize`.
    pub buffer_size: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            accept: Violations::NONE,
            hardening: Hardening::TRUSTED,
            payload_with_any_method: false,
            keep_alive_on_te_with_cl: false,
            max_headers: 101,
            buffer_size: 16384,
        }
    }
}

/// The checks of an `http-hardening` profile, which `set http-hardening` may
/// change under those who read with them. Clones are the same profile.
#[derive(Debug, Clone, Default)]
pub struct LiveHardening(Arc<AtomicU32>);

impl LiveHardening {
    pub fn new(checks: Hardening) -> LiveHardening {
        LiveHardening(Arc::new(AtomicU32::new(checks.0)))
    }

    /// The checks as they are now.
    pub fn get(&self) -> Hardening {
        Hardening(self.0.load(Ordering::Relaxed))
    }

    /// Turns `checks` on or off, for all who hold the profile.
    pub fn set(&self, checks: Hardening, on: bool) {
        if on {
            self.0.fetch_or(checks.0, Ordering::Relaxed);
        } else {
            self.0.fetch_and(!checks.0, Ordering::Relaxed);
        }
    }
}

impl PartialEq for LiveHardening {
    fn eq(&self, other: &LiveHardening) -> bool {
        self.get() == other.get()
    }
}

impl Eq for LiveHardening {}
