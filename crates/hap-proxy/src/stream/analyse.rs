//! What the `trace` filter is told of the analysers a stream goes through.
//! C: filters.c: flt_pre_analyze, flt_post_analyze

use super::Stream;
use crate::filters::analysers as ana;

/// Tells the filters of the analyser `bit`, which is about to run.
pub(crate) fn before(stream: &Stream<'_>, bit: u32) {
    if let Some(filters) = &stream.filters {
        filters.before(bit);
    }
}

/// The analyser `bit` is through.
pub(crate) fn after(stream: &Stream<'_>, bit: u32) {
    if let Some(filters) = &stream.filters {
        filters.after(bit);
    }
}

/// The analyser `bit` runs without waiting.
pub(crate) fn passes(stream: &Stream<'_>, bit: u32) {
    if let Some(filters) = &stream.filters {
        filters.passes(bit);
    }
}

/// The request is about to be forwarded (`http_process_request`): its body follows.
pub(super) fn forwarding(stream: &Stream<'_>) {
    if let Some(filters) = &stream.filters {
        filters.before(ana::REQ_HTTP_INNER);
        filters.drops(ana::REQ_FLT_XFER_DATA);
        filters.expects(ana::REQ_FLT_HTTP_HDRS | ana::REQ_HTTP_XFER_BODY);
        filters.after(ana::REQ_HTTP_INNER);
    }
}
