//! When a certificate is renewed, and how `acme status` writes times.
//! C: acme.c: acme_schedule_date(), cli_acme_status_io_handler()

use std::time::{SystemTime, UNIX_EPOCH};

use hap_core::time::gmtime;
use hap_tls::x509::{Certificate, unix_time};

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub(crate) fn not_after(certificate: &Certificate) -> i64 {
    unix_time(&certificate.not_after).unwrap_or(-1)
}

/// A twelfth of the validity before the certificate expires, or a week where
/// that cannot be told.
pub(crate) fn date(certificate: &Certificate) -> i64 {
    let end = not_after(certificate);
    let start = unix_time(&certificate.not_before).unwrap_or(-1);
    let margin = if end >= 0 && start >= 0 && end > start {
        (end - start) / 12
    } else {
        7 * 24 * 60 * 60
    };
    if end > margin { end - margin } else { 1 }
}

pub(crate) fn will_expire(certificate: &Certificate) -> bool {
    date(certificate) <= now()
}

/// `%Y-%m-%dT%H:%M:%SZ`
pub(crate) fn text(time: i64) -> String {
    let tm = gmtime(time);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.year,
        tm.month + 1,
        tm.day,
        tm.hour,
        tm.minute,
        tm.second
    )
}

/// What is left until `time`, or nothing.
pub(crate) fn left(time: i64) -> String {
    let remain = time.saturating_sub(now()).max(0);
    format!(
        "{}d {}h{:02}m{:02}s",
        remain / 86400,
        remain % 86400 / 3600,
        remain % 3600 / 60,
        remain % 60
    )
}
