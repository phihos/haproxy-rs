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
    ("Names::listener with the name of the bind line", &["so_name"]),
    ("Context::condition", &["when(normal)", "when(error)", "when(forwarded)", "when(toapplet)", "when(processed)"]),
    ("Context::debug_event", &["debug"]),
    ("Context::measure: Connections", &["act_conn"]),
    ("Context::measure: CpuCalls, CpuTime, Latency", &["cpu_calls", "cpu_ns_avg", "cpu_ns_tot", "lat_ns_avg", "lat_ns_tot"]),
    ("Context::measure: CpuUsageThread, CpuUsageGroup, CpuUsageProcess", &["cpu_usage_grp", "cpu_usage_proc", "cpu_usage_thr"]),
    ("Context::measure: the four byte counts", &["bytes_in", "bytes_out", "req.bytes_in", "req.bytes_out", "res.bytes_in", "res.bytes_out"]),
    ("TLS: the sample data of the connections (samples-tls)", &[
        "curve2name", "ocsp_check_err_str", "ssl_bc", "ssl_bc_alg_keysize", "ssl_bc_alpn",
        "ssl_bc_cipher", "ssl_bc_client_early_traffic_secret",
        "ssl_bc_client_handshake_traffic_secret", "ssl_bc_client_random",
        "ssl_bc_client_traffic_secret_0", "ssl_bc_curve", "ssl_bc_early_exporter_secret",
        "ssl_bc_err", "ssl_bc_err_str", "ssl_bc_exporter_secret", "ssl_bc_is_resumed", "ssl_bc_npn",
        "ssl_bc_protocol", "ssl_bc_server_handshake_traffic_secret", "ssl_bc_server_random",
        "ssl_bc_server_traffic_secret_0", "ssl_bc_session_id", "ssl_bc_session_key", "ssl_bc_sni",
        "ssl_bc_unique_id", "ssl_bc_use_keysize", "ssl_c_ca_err", "ssl_c_ca_err_depth",
        "ssl_c_chain_der", "ssl_c_der", "ssl_c_err", "ssl_c_i_dn", "ssl_c_key_alg",
        "ssl_c_notafter", "ssl_c_notbefore", "ssl_c_policies", "ssl_c_r_dn", "ssl_c_s_dn",
        "ssl_c_san", "ssl_c_serial", "ssl_c_sha1", "ssl_c_sig_alg", "ssl_c_used", "ssl_c_verify",
        "ssl_c_version", "ssl_f_der", "ssl_f_i_dn", "ssl_f_key_alg", "ssl_f_notafter",
        "ssl_f_notbefore", "ssl_f_s_dn", "ssl_f_serial", "ssl_f_sha1", "ssl_f_sig_alg",
        "ssl_f_version", "ssl_fc", "ssl_fc_alg_keysize", "ssl_fc_alpn", "ssl_fc_cipher",
        "ssl_fc_cipherlist_bin", "ssl_fc_cipherlist_hex", "ssl_fc_cipherlist_str",
        "ssl_fc_cipherlist_xxh", "ssl_fc_client_early_traffic_secret",
        "ssl_fc_client_handshake_traffic_secret", "ssl_fc_client_random",
        "ssl_fc_client_traffic_secret_0", "ssl_fc_crtname", "ssl_fc_curve",
        "ssl_fc_early_exporter_secret", "ssl_fc_early_rcvd", "ssl_fc_ecformats_bin",
        "ssl_fc_eclist_bin", "ssl_fc_err", "ssl_fc_err_str", "ssl_fc_exporter_secret",
        "ssl_fc_extlist_bin", "ssl_fc_has_crt", "ssl_fc_has_early", "ssl_fc_has_sni",
        "ssl_fc_is_resumed", "ssl_fc_npn", "ssl_fc_protocol", "ssl_fc_protocol_hello_id",
        "ssl_fc_server_handshake_traffic_secret", "ssl_fc_server_random",
        "ssl_fc_server_traffic_secret_0", "ssl_fc_session_id", "ssl_fc_session_key",
        "ssl_fc_sigalgs_bin", "ssl_fc_sni", "ssl_fc_supported_versions_bin", "ssl_fc_unique_id",
        "ssl_fc_use_keysize", "ssl_s_chain_der", "ssl_s_der", "ssl_s_i_dn", "ssl_s_key_alg",
        "ssl_s_notafter", "ssl_s_notbefore", "ssl_s_s_dn", "ssl_s_serial", "ssl_s_sha1",
        "ssl_s_sig_alg", "ssl_s_version", "x509_v_err_str",
    ]),
    ("Stick tables and tracked counters (stick-table-store)", &[
        "in_table", "sc0_bytes_in_rate", "sc0_bytes_out_rate", "sc0_clr_gpc0", "sc0_clr_gpc1",
        "sc0_conn_cnt", "sc0_conn_cur", "sc0_conn_rate", "sc0_get_gpc0", "sc0_get_gpc1",
        "sc0_get_gpt0", "sc0_glitch_cnt", "sc0_glitch_rate", "sc0_gpc0_rate", "sc0_gpc1_rate",
        "sc0_http_err_cnt", "sc0_http_err_rate", "sc0_http_fail_cnt", "sc0_http_fail_rate",
        "sc0_http_req_cnt", "sc0_http_req_rate", "sc0_inc_gpc0", "sc0_inc_gpc1", "sc0_kbytes_in",
        "sc0_kbytes_out", "sc0_key", "sc0_sess_cnt", "sc0_sess_rate", "sc0_tracked", "sc0_trackers",
        "sc1_bytes_in_rate", "sc1_bytes_out_rate", "sc1_clr_gpc", "sc1_clr_gpc0", "sc1_clr_gpc1",
        "sc1_conn_cnt", "sc1_conn_cur", "sc1_conn_rate", "sc1_get_gpc0", "sc1_get_gpc1",
        "sc1_get_gpt0", "sc1_glitch_cnt", "sc1_glitch_rate", "sc1_gpc0_rate", "sc1_gpc1_rate",
        "sc1_http_err_cnt", "sc1_http_err_rate", "sc1_http_fail_cnt", "sc1_http_fail_rate",
        "sc1_http_req_cnt", "sc1_http_req_rate", "sc1_inc_gpc0", "sc1_inc_gpc1", "sc1_kbytes_in",
        "sc1_kbytes_out", "sc1_key", "sc1_sess_cnt", "sc1_sess_rate", "sc1_tracked", "sc1_trackers",
        "sc2_bytes_in_rate", "sc2_bytes_out_rate", "sc2_clr_gpc0", "sc2_clr_gpc1", "sc2_conn_cnt",
        "sc2_conn_cur", "sc2_conn_rate", "sc2_get_gpc0", "sc2_get_gpc1", "sc2_get_gpt0",
        "sc2_glitch_cnt", "sc2_glitch_rate", "sc2_gpc0_rate", "sc2_gpc1_rate", "sc2_http_err_cnt",
        "sc2_http_err_rate", "sc2_http_fail_cnt", "sc2_http_fail_rate", "sc2_http_req_cnt",
        "sc2_http_req_rate", "sc2_inc_gpc0", "sc2_inc_gpc1", "sc2_kbytes_in", "sc2_kbytes_out",
        "sc2_key", "sc2_sess_cnt", "sc2_sess_rate", "sc2_tracked", "sc2_trackers",
        "sc_bytes_in_rate", "sc_bytes_out_rate", "sc_clr_gpc", "sc_clr_gpc0", "sc_clr_gpc1",
        "sc_conn_cnt", "sc_conn_cur", "sc_conn_rate", "sc_get_gpc", "sc_get_gpc0", "sc_get_gpc1",
        "sc_get_gpt", "sc_get_gpt0", "sc_glitch_cnt", "sc_glitch_rate", "sc_gpc0_rate",
        "sc_gpc1_rate", "sc_gpc_rate", "sc_http_err_cnt", "sc_http_err_rate", "sc_http_fail_cnt",
        "sc_http_fail_rate", "sc_http_req_cnt", "sc_http_req_rate", "sc_inc_gpc", "sc_inc_gpc0",
        "sc_inc_gpc1", "sc_kbytes_in", "sc_kbytes_out", "sc_key", "sc_sess_cnt", "sc_sess_rate",
        "sc_tracked", "sc_trackers", "src_bytes_in_rate", "src_bytes_out_rate", "src_clr_gpc",
        "src_clr_gpc0", "src_clr_gpc1", "src_conn_cnt", "src_conn_cur", "src_conn_rate",
        "src_get_gpc", "src_get_gpc0", "src_get_gpc1", "src_get_gpt", "src_get_gpt0",
        "src_glitch_cnt", "src_glitch_rate", "src_gpc0_rate", "src_gpc1_rate", "src_gpc_rate",
        "src_http_err_cnt", "src_http_err_rate", "src_http_fail_cnt", "src_http_fail_rate",
        "src_http_req_cnt", "src_http_req_rate", "src_inc_gpc", "src_inc_gpc0", "src_inc_gpc1",
        "src_kbytes_in", "src_kbytes_out", "src_sess_cnt", "src_sess_rate", "src_updt_conn_cnt",
        "table_avl", "table_bytes_in_rate", "table_bytes_out_rate", "table_clr_gpc",
        "table_clr_gpc0", "table_clr_gpc1", "table_cnt", "table_conn_cnt", "table_conn_cur",
        "table_conn_rate", "table_expire", "table_glitch_cnt", "table_glitch_rate", "table_gpc",
        "table_gpc0", "table_gpc0_rate", "table_gpc1", "table_gpc1_rate", "table_gpc_rate",
        "table_gpt", "table_gpt0", "table_http_err_cnt", "table_http_err_rate",
        "table_http_fail_cnt", "table_http_fail_rate", "table_http_req_cnt", "table_http_req_rate",
        "table_idle", "table_inc_gpc", "table_inc_gpc0", "table_inc_gpc1", "table_kbytes_in",
        "table_kbytes_out", "table_server_id", "table_sess_cnt", "table_sess_rate",
        "table_trackers",
    ]),
    ("Connection and stream data (samples-connection)", &[
        "accept_date", "bc_dst", "bc_dst_port", "bc_err", "bc_err_name", "bc_err_str",
        "bc_glitches", "bc_http_major", "bc_nb_streams", "bc_reused", "bc_rtt", "bc_rttvar",
        "bc_settings_streams_limit", "bc_src", "bc_src_port", "bs.aborted", "bs.debug_str", "bs.id",
        "bs.rst_code", "cur_client_timeout", "cur_connect_timeout", "cur_max_retries",
        "cur_queue_timeout", "cur_server_timeout", "cur_tarpit_timeout", "cur_tunnel_timeout",
        "dst_conn", "dst_is_local", "fc_dst_is_local", "fc_err",
        "fc_err_name", "fc_err_str", "fc_fackets", "fc_glitches", "fc_http_major", "fc_lost",
        "fc_nb_streams", "fc_rcvd_proxy", "fc_reordering",
        "fc_retrans", "fc_rtt", "fc_rttvar", "fc_sacked", "fc_saved_syn",
        "fc_settings_streams_limit", "fc_src_is_local", "fc_unacked",
        "fs.aborted", "fs.debug_str", "fs.id", "fs.rst_code", "internal.htx.data",
        "internal.htx.free", "internal.htx.free_data", "internal.htx.has_eom",
        "internal.htx.nbblks", "internal.htx.size", "internal.htx.used", "internal.htx_blk.data",
        "internal.htx_blk.hdrname", "internal.htx_blk.hdrval", "internal.htx_blk.size",
        "internal.htx_blk.start_line", "internal.htx_blk.type", "internal.strm.is_htx",
        "last_entity", "last_rule_file", "last_rule_line", "request_date", "src_is_local",
        "term_events", "txn.conn_retries", "txn.id32", "txn.redispatched", "txn.sess_term_state",
        "waiting_entity",
    ]),
    ("The priority of queued streams (server-queues)", &[
        "prio_class", "prio_offset",
    ]),
    ("The cache", &[
        "res.cache_hit", "res.cache_name",
    ]),
    ("Compression", &[
        "res.comp", "res.comp_algo",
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
