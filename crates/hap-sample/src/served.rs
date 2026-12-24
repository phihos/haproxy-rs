//! The keywords the runtime cannot answer yet. The methods behind them have a
//! default for "not there", so without this list a rule would silently see
//! nothing. Parsing notes each use in [`ParseEnv::unanswered`]; `-c` accepts
//! it and a start refuses it, as for unserved settings.
//!
//! An item that implements a method in `hap-proxy` removes its line.
//!
//! [`ParseEnv::unanswered`]: crate::expr::ParseEnv::unanswered

/// What is missing, and the keywords that wait for it. Aliases of log-formats
/// are written `%name`, and `when` with the condition it asks about.
#[rustfmt::skip]
pub(crate) const UNANSWERED: &[(&str, &[&str])] = &[
    ("Context::check_user, Context::user_groups", &["http_auth", "http_auth_group"]),
    ("Context::hardening", &["bs.hdng.fixed", "bs.hdng.found", "fs.hdng.fixed", "fs.hdng.found"]),
    ("Context::process_uuid for the worker", &["worker_id"]),
    ("Context::pp_unique_id", &["fc_pp_unique_id"]),
    ("Names::listener with the name of the bind line", &["so_name"]),
    ("Context::condition", &["when(normal)", "when(error)", "when(forwarded)", "when(toapplet)", "when(processed)"]),
    ("Context::debug_event", &["debug"]),
    ("Context::measure: Connections", &["act_conn"]),
    ("Context::measure: CpuCalls, CpuTime, Latency", &["cpu_calls", "cpu_ns_avg", "cpu_ns_tot", "lat_ns_avg", "lat_ns_tot"]),
    ("Context::measure: CpuUsageThread, CpuUsageGroup, CpuUsageProcess", &["cpu_usage_grp", "cpu_usage_proc", "cpu_usage_thr"]),
    ("Context::measure: the four byte counts", &["bytes_in", "bytes_out", "req.bytes_in", "req.bytes_out", "res.bytes_in", "res.bytes_out"]),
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
