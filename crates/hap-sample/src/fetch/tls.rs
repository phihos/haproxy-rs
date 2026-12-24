//! Fetches about TLS connections and certificates. Declared only: `served.rs`
//! has them.
//! C: ssl_sample.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::expr::ParseEnv;
use crate::place::use_ as U;
use crate::registry::{Fetch, later_fetch as fetch, spec};
use crate::sample::SmpType as T;

/// Only one format of distinguished names is supported (`val_dnfmt`).
fn check_dn_format(args: &mut Vec<Arg>, _: &mut ParseEnv) -> Result<(), String> {
    match args.str_at(2) {
        Some(format) if !format.is_empty() && format != b"rfc2253" => Err(
            "only rfc2253 or a blank value are currently supported as the format argument."
                .to_string(),
        ),
        _ => Ok(()),
    }
}

const SINT_0: Spec = spec(0, &[A::Sint]);
const STR_0: Spec = spec(0, &[A::Str]);
const STR_SINT_STR_0: Spec = spec(0, &[A::Str, A::Sint, A::Str]);

#[rustfmt::skip]
pub(super) const LATER: &[Fetch] = &[
    // src/ssl_sample.c
    fetch("ssl_bc", NONE, None, T::Bool, U::L5SRV),
    fetch("ssl_bc_alg_keysize", NONE, None, T::Sint, U::L5SRV),
    fetch("ssl_bc_alpn", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_cipher", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_client_early_traffic_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_client_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_client_random", NONE, None, T::Bin, U::L5SRV),
    fetch("ssl_bc_client_traffic_secret_0", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_curve", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_early_exporter_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_err", NONE, None, T::Sint, U::L5SRV),
    fetch("ssl_bc_err_str", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_exporter_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_is_resumed", NONE, None, T::Bool, U::L5SRV),
    fetch("ssl_bc_npn", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_protocol", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_server_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_server_random", NONE, None, T::Bin, U::L5SRV),
    fetch("ssl_bc_server_traffic_secret_0", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_bc_session_id", NONE, None, T::Bin, U::L5SRV),
    fetch("ssl_bc_session_key", NONE, None, T::Bin, U::L5SRV),
    fetch("ssl_bc_sni", NONE, None, T::Str, U::L5SRV),
    fetch("ssl_bc_unique_id", NONE, None, T::Bin, U::L5SRV),
    fetch("ssl_bc_use_keysize", NONE, None, T::Sint, U::L5SRV),
    fetch("ssl_c_ca_err", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_c_ca_err_depth", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_c_chain_der", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_c_der", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_c_err", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_c_i_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_c_key_alg", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_c_notafter", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_c_notbefore", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_c_policies", STR_0, None, T::Str, U::L5CLI),
    fetch("ssl_c_r_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_c_s_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_c_san", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_c_serial", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_c_sha1", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_c_sig_alg", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_c_used", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_c_verify", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_c_version", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_f_der", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_f_i_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_f_key_alg", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_f_notafter", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_f_notbefore", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_f_s_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_f_serial", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_f_sha1", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_f_sig_alg", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_f_version", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_fc", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_fc_alg_keysize", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_fc_alpn", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_cipher", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_cipherlist_bin", SINT_0, None, T::Str, U::L5CLI),
    fetch("ssl_fc_cipherlist_hex", SINT_0, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_cipherlist_str", SINT_0, None, T::Str, U::L5CLI),
    fetch("ssl_fc_cipherlist_xxh", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_fc_client_early_traffic_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_client_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_client_random", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_client_traffic_secret_0", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_crtname", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_curve", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_early_exporter_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_early_rcvd", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_fc_ecformats_bin", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_eclist_bin", SINT_0, None, T::Str, U::L5CLI),
    fetch("ssl_fc_err", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_fc_err_str", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_exporter_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_extlist_bin", SINT_0, None, T::Str, U::L5CLI),
    fetch("ssl_fc_has_crt", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_fc_has_early", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_fc_has_sni", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_fc_is_resumed", NONE, None, T::Bool, U::L5CLI),
    fetch("ssl_fc_npn", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_protocol", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_protocol_hello_id", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_fc_server_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_server_random", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_server_traffic_secret_0", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_session_id", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_session_key", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_sigalgs_bin", SINT_0, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_sni", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_fc_supported_versions_bin", SINT_0, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_unique_id", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_fc_use_keysize", NONE, None, T::Sint, U::L5CLI),
    fetch("ssl_s_chain_der", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_s_der", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_s_i_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_s_key_alg", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_s_notafter", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_s_notbefore", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_s_s_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    fetch("ssl_s_serial", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_s_sha1", NONE, None, T::Bin, U::L5CLI),
    fetch("ssl_s_sig_alg", NONE, None, T::Str, U::L5CLI),
    fetch("ssl_s_version", NONE, None, T::Sint, U::L5CLI),
];
