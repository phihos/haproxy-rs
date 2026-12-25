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
        "ocsp_check_err_str", "ssl_bc_session_key",
        "ssl_bc_unique_id", "ssl_fc_session_key", "ssl_fc_unique_id",
    ]),
    ("Connection and stream data (samples-connection)", &[
        "accept_date", "bc_dst", "bc_dst_port",
        "bc_http_major", "bc_nb_streams", "bc_rtt", "bc_rttvar",
        "bc_settings_streams_limit", "bc_src", "bc_src_port", "bs.aborted", "bs.debug_str", "bs.id",
        "bs.rst_code",
        "dst_conn", "dst_is_local", "fc_dst_is_local", "fc_fackets", "fc_http_major", "fc_lost",
        "fc_nb_streams", "fc_rcvd_proxy", "fc_reordering",
        "fc_retrans", "fc_rtt", "fc_rttvar", "fc_sacked", "fc_saved_syn",
        "fc_settings_streams_limit", "fc_src_is_local", "fc_unacked",
        "fs.aborted", "fs.debug_str", "fs.id", "fs.rst_code", "internal.htx.data",
        "internal.htx.free", "internal.htx.free_data", "internal.htx.has_eom",
        "internal.htx.nbblks", "internal.htx.size", "internal.htx.used", "internal.htx_blk.data",
        "internal.htx_blk.hdrname", "internal.htx_blk.hdrval", "internal.htx_blk.size",
        "internal.htx_blk.start_line", "internal.htx_blk.type", "internal.strm.is_htx",
        "last_entity", "last_rule_file", "last_rule_line", "request_date", "src_is_local",
        "term_events", "txn.id32",
        "waiting_entity",
    ]),
    ("FastCGI applications", &[
        "fcgi.docroot", "fcgi.index",
    ]),
    ("SPOE", &[
        "spoe.engine-id",
    ]),
    ("Digests, ciphers and JSON web tokens (samples-crypto)", &[
        "aes_cbc_dec", "aes_cbc_enc", "aes_gcm_dec", "aes_gcm_enc", "digest", "hmac",
        "jwt_decrypt_cert", "jwt_decrypt_jwk", "jwt_decrypt_secret", "jwt_header_query",
        "jwt_payload_query", "jwt_verify", "jwt_verify_cert", "jwt_verify_secret", "secure_memcmp",
        "sha2",
    ]),
    ("Protocol, packet and Forwarded parsers (samples-binary-protocols)", &[
        "eth.data", "eth.dst", "eth.hdr", "eth.proto", "eth.src", "eth.vlan", "fix_is_valid",
        "fix_tag_value", "ip.data", "ip.df", "ip.dst", "ip.fp", "ip.hdr", "ip.proto", "ip.src",
        "ip.tos", "ip.ttl", "ip.ver", "mqtt_field_value", "mqtt_is_valid", "protobuf",
        "rfc7239_field", "rfc7239_is_valid", "rfc7239_n2nn", "rfc7239_n2np", "rfc7239_nn",
        "rfc7239_np", "tcp.dst", "tcp.flags", "tcp.options.mss", "tcp.options.sack",
        "tcp.options.tsopt", "tcp.options.tsval", "tcp.options.wscale", "tcp.options.wsopt",
        "tcp.options_list", "tcp.seq", "tcp.src", "tcp.win", "ungrpc",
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
