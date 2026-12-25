//! The keywords the runtime cannot answer yet. The methods behind them have a
//! default for "not there", so without this list a rule would silently see
//! nothing. Parsing notes each use in [`ParseEnv::unanswered`]; `-c` accepts
//! it and a start refuses it, as for unserved settings.
//!
//! An item that implements a method in `hap-proxy` removes its line.
//!
//! [`ParseEnv::unanswered`]: crate::expr::ParseEnv::unanswered

/// What is missing, and the keywords that wait for it. Aliases of log-formats
/// are written `%name`.
#[rustfmt::skip]
pub(crate) const UNANSWERED: &[(&str, &[&str])] = &[
    ("Context::process_uuid for the worker", &["worker_id"]),
    ("Context::measure: CpuCalls, CpuTime, Latency", &["cpu_calls", "cpu_ns_avg", "cpu_ns_tot", "lat_ns_avg", "lat_ns_tot"]),
    ("Context::measure: CpuUsageThread, CpuUsageGroup, CpuUsageProcess", &["cpu_usage_grp", "cpu_usage_proc", "cpu_usage_thr"]),
    ("TLS: the sample data of the connections (samples-tls)", &[
        "ssl_bc_session_key", "ssl_bc_unique_id", "ssl_fc_session_key", "ssl_fc_unique_id",
    ]),
    ("Internal state of the multiplexers and their events (samples-connection)", &[
        "bs.debug_str", "fc_saved_syn", "fs.debug_str", "term_events",
    ]),
    ("FastCGI applications", &[
        "fcgi.docroot", "fcgi.index",
    ]),
    ("SPOE", &[
        "spoe.engine-id",
    ]),
];

/// The entry of the list for `keyword`, if it is on it.
pub(crate) fn unanswered(keyword: &str) -> Option<&'static str> {
    UNANSWERED
        .iter()
        .flat_map(|(_, names)| names.iter())
        .copied()
        .find(|&name| name == keyword)
}

#[cfg(test)]
#[path = "served/tests.rs"]
mod tests;
