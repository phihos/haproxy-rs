//! HTTP dates in headers.

use hap_core::time::{parse_http_date, timegm};

/// The seconds since the epoch of an HTTP date in any of its three forms.
pub(crate) fn seconds(value: &[u8]) -> Option<i64> {
    parse_http_date(value).map(|tm| timegm(&tm))
}
