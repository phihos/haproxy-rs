//! Fetches about TLS connections and certificates, those of the client's
//! connection; the ones of the server's are declared only, and `served.rs` has
//! them.
//! C: ssl_sample.c

use crate::args::{Arg, ArgType as A, Args, NONE, Spec};
use crate::context::Context;
use crate::expr::ParseEnv;
use crate::place::use_ as U;
use crate::registry::{Fetch, later_fetch, new_fetch, spec};
use crate::sample::{Data, Sample, SmpType as T, flag};
use hap_tls::connection::ConnectionData;
use hap_tls::hello::Capture;
use hap_tls::x509::{self, Certificate, Name};
use sha1::{Digest, Sha1};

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

/// A string which C marks as constant, valid for the session.
fn constant(smp: &mut Sample, text: impl Into<Vec<u8>>) -> bool {
    smp.set_str(text);
    smp.flags = flag::VOL_SESS | flag::CONST;
    true
}

fn binary(smp: &mut Sample, bytes: impl Into<Vec<u8>>) -> bool {
    smp.data = Data::Bin(bytes.into());
    smp.flags = flag::VOL_SESS;
    true
}

fn number(smp: &mut Sample, value: impl Into<i64>) -> bool {
    smp.set_sint(value.into());
    smp.flags = flag::VOL_SESS;
    true
}

fn boolean(smp: &mut Sample, value: bool) -> bool {
    smp.set_bool(value);
    smp.flags = 0;
    true
}

/// `smp` given what `of` makes of the connection, if it has TLS.
fn with(
    smp: &mut Sample,
    ctx: &mut dyn Context,
    of: impl FnOnce(&mut Sample, &ConnectionData, usize) -> bool,
) -> bool {
    let limit = ctx.bufsize();
    ctx.tls().is_some_and(|tls| of(smp, tls, limit))
}

/// The same, once the handshake has completed.
fn when_established(
    smp: &mut Sample,
    ctx: &mut dyn Context,
    of: impl FnOnce(&mut Sample, &ConnectionData, usize) -> bool,
) -> bool {
    with(smp, ctx, |smp, tls, limit| {
        if !tls.established {
            smp.flags |= flag::MAY_CHANGE;
            return false;
        }
        of(smp, tls, limit)
    })
}

fn fc(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    boolean(smp, ctx.client_is_tls())
}

fn fc_has_sni(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let sni = ctx.tls().is_some_and(|tls| tls.server_name.is_some());
    boolean(smp, sni)
}

fn fc_is_resumed(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    let resumed = ctx.tls().is_some_and(|tls| tls.resumed);
    boolean(smp, resumed)
}

/// Neither is there anything received early nor is it waited for.
fn fc_early(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, _, _| boolean(smp, false))
}

fn fc_has_crt(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    when_established(smp, ctx, |smp, tls, _| {
        smp.set_bool(tls.verification.presented);
        smp.flags = flag::VOL_SESS;
        true
    })
}

fn fc_alg_keysize(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        tls.cipher_bits().is_some_and(|bits| number(smp, bits))
    })
}

fn fc_cipher(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| constant(smp, tls.cipher_name()))
}

fn fc_protocol(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| constant(smp, tls.version))
}

fn fc_curve(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    when_established(smp, ctx, |smp, tls, _| {
        tls.group_name().is_some_and(|name| constant(smp, name))
    })
}

fn fc_alpn(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        tls.alpn.as_ref().is_some_and(|a| constant(smp, a.clone()))
    })
}

/// NPN is not offered by anything that is served.
fn fc_npn(_: &[Arg], _: &mut Sample, _: &mut dyn Context) -> bool {
    false
}

fn fc_session_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        !tls.session_id.is_empty() && binary(smp, tls.session_id.clone()) && {
            smp.flags |= flag::CONST;
            true
        }
    })
}

/// 32 bytes, zeros for one which was never there.
fn random(smp: &mut Sample, value: Option<[u8; 32]>) -> bool {
    smp.data = Data::Bin(value.unwrap_or_default().to_vec());
    smp.flags = flag::VOL_TEST;
    true
}

fn fc_client_random(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| random(smp, tls.client_random))
}

fn fc_server_random(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| random(smp, tls.server_random))
}

fn fc_sni(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        // Read as a C string.
        tls.server_name.as_ref().is_some_and(|name| {
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            constant(smp, &name[..end])
        })
    })
}

fn fc_crtname(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        tls.certificate_name
            .as_ref()
            .is_some_and(|name| constant(smp, &name[..]))
    })
}

fn fc_err(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| number(smp, tls.error))
}

fn fc_err_str(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        tls.error_text.as_ref().is_some_and(|text| {
            smp.set_str(text.as_str());
            smp.flags = flag::VOL_SESS;
            true
        })
    })
}

/// One of the lists of the captured ClientHello, without its GREASE values if
/// `args` ask for that.
fn captured(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    list: fn(&Capture) -> &[u8],
) -> bool {
    with(smp, ctx, |smp, tls, limit| {
        let Some(capture) = &tls.capture else {
            return false;
        };
        if args.sint_at(0).is_some_and(|filter| filter != 0) {
            binary(smp, x509::without_grease(list(capture), limit))
        } else {
            binary(smp, list(capture));
            smp.flags = flag::VOL_TEST | flag::CONST;
            true
        }
    })
}

fn cipherlist_bin(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, |c| &c.ciphers)
}

fn cipherlist_hex(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    cipherlist_bin(args, smp, ctx) && {
        let Data::Bin(bytes) = &smp.data else {
            return false;
        };
        let hex = bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
        binary(smp, hex.into_bytes())
    }
}

fn cipherlist_str(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    cipherlist_bin(args, smp, ctx) && {
        let Data::Bin(bytes) = &smp.data else {
            return false;
        };
        let names: Vec<String> = bytes
            .chunks_exact(2)
            .map(|pair| {
                let id = u16::from_be_bytes([pair[0], pair[1]]);
                match x509::cipher_name(id) {
                    Some(name) => name.to_string(),
                    None => format!("UNKNOWN({id:04x})"),
                }
            })
            .collect();
        smp.set_str(names.join(",").into_bytes());
        true
    }
}

fn cipherlist_xxh(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        tls.capture
            .as_ref()
            .is_some_and(|c| number(smp, c.ciphers_hash as i64))
    })
}

fn protocol_hello_id(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        tls.capture.as_ref().is_some_and(|c| number(smp, c.version))
    })
}

fn extlist(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, |c| &c.extensions)
}

fn eclist(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, |c| &c.curves)
}

fn ecformats(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(&[], smp, ctx, |c| &c.point_formats)
}

fn supported_versions(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, |c| &c.supported_versions)
}

fn sigalgs(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    captured(args, smp, ctx, |c| &c.signature_algorithms)
}

fn secret(
    smp: &mut Sample,
    ctx: &mut dyn Context,
    of: fn(&ConnectionData) -> &Option<String>,
) -> bool {
    when_established(smp, ctx, |smp, tls, _| {
        of(tls).as_ref().is_some_and(|text| {
            smp.set_str(text.as_str());
            smp.flags = flag::VOL_TEST | flag::CONST;
            true
        })
    })
}

fn client_early(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.client_early_traffic)
}

fn client_handshake(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.client_handshake_traffic)
}

fn server_handshake(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.server_handshake_traffic)
}

fn client_traffic(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.client_traffic)
}

fn server_traffic(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.server_traffic)
}

fn exporter(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.exporter)
}

fn early_exporter(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    secret(smp, ctx, |t| &t.secrets.early_exporter)
}

/// The numbers of the verification keep only this much (`SSL_SOCK_*_TO_ST`).
fn error_number(code: u32) -> i64 {
    code.min(127).into()
}

fn c_ca_err(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        number(smp, error_number(tls.verification.ca_error))
    })
}

fn c_ca_err_depth(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        number(smp, tls.verification.ca_depth.min(15) as i64)
    })
}

fn c_err(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        number(smp, error_number(tls.verification.certificate_error))
    })
}

fn c_verify(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    when_established(smp, ctx, |smp, tls, _| number(smp, tls.verification.result))
}

fn c_used(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    with(smp, ctx, |smp, tls, _| {
        smp.set_bool(tls.peer.is_some());
        smp.flags = flag::VOL_SESS;
        true
    })
}

/// Whose certificate a fetch is about.
type Of = fn(&ConnectionData) -> Option<&Certificate>;

fn peer(tls: &ConnectionData) -> Option<&Certificate> {
    tls.peer.as_deref()
}

fn own(tls: &ConnectionData) -> Option<&Certificate> {
    tls.own.as_deref()
}

fn certificate(
    smp: &mut Sample,
    ctx: &mut dyn Context,
    whose: Of,
    of: impl FnOnce(&mut Sample, &Certificate, usize) -> bool,
) -> bool {
    with(smp, ctx, |smp, tls, limit| {
        whose(tls).is_some_and(|certificate| of(smp, certificate, limit))
    })
}

fn der(smp: &mut Sample, ctx: &mut dyn Context, whose: Of) -> bool {
    certificate(smp, ctx, whose, |smp, c, limit| {
        c.der.len() <= limit && binary(smp, &c.der[..])
    })
}

fn c_chain_der(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    when_established(smp, ctx, |smp, tls, limit| {
        let mut chain = Vec::new();
        for der in &tls.peer_chain {
            if chain.len() + der.len() > limit {
                break;
            }
            chain.extend_from_slice(der);
        }
        !tls.peer_chain.is_empty() && binary(smp, chain)
    })
}

fn serial(smp: &mut Sample, ctx: &mut dyn Context, whose: Of) -> bool {
    certificate(smp, ctx, whose, |smp, c, _| binary(smp, x509::serial(c)))
}

fn sha1(smp: &mut Sample, ctx: &mut dyn Context, whose: Of) -> bool {
    certificate(smp, ctx, whose, |smp, c, _| {
        binary(smp, Sha1::digest(&c.der).to_vec())
    })
}

fn date(smp: &mut Sample, ctx: &mut dyn Context, whose: Of, end: bool) -> bool {
    certificate(smp, ctx, whose, |smp, c, _| {
        let time = if end { &c.not_after } else { &c.not_before };
        x509::date(time).is_some_and(|text| {
            smp.set_str(text);
            smp.flags = flag::VOL_SESS;
            true
        })
    })
}

fn version(smp: &mut Sample, ctx: &mut dyn Context, whose: Of) -> bool {
    certificate(smp, ctx, whose, |smp, c, _| number(smp, c.version))
}

fn algorithm(
    smp: &mut Sample,
    ctx: &mut dyn Context,
    whose: Of,
    name: fn(&Certificate) -> Option<&'static str>,
) -> bool {
    certificate(smp, ctx, whose, |smp, c, _| {
        name(c).is_some_and(|name| constant(smp, name))
    })
}

/// The part of a distinguished name the arguments ask for: one entry, the
/// RFC 2253 form, or all of it.
fn name_part(args: &[Arg], name: &Name, limit: usize) -> Option<Vec<u8>> {
    let given = |at| args.str_at(at).filter(|s| !s.is_empty());
    if let Some(entry) = given(0) {
        let position = args.sint_at(1).unwrap_or(1);
        // An `int` in C.
        x509::dn_entry(name, entry, i64::from(position as i32))
            .filter(|value| value.len() <= limit)
            .map(<[u8]>::to_vec)
    } else if given(2).is_some() {
        x509::dn_rfc2253(name).filter(|value| value.len() <= limit)
    } else {
        x509::dn_oneline(name, limit)
    }
}

fn distinguished(
    args: &[Arg],
    smp: &mut Sample,
    ctx: &mut dyn Context,
    whose: Of,
    name: fn(&Certificate) -> &Name,
) -> bool {
    certificate(smp, ctx, whose, |smp, c, limit| {
        name_part(args, name(c), limit).is_some_and(|text| {
            smp.set_str(text);
            smp.flags = flag::VOL_SESS;
            true
        })
    })
}

fn c_r_dn(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    distinguished(args, smp, ctx, |t| t.root.as_deref(), |c| &c.subject)
}

fn c_san(_: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    certificate(smp, ctx, peer, |smp, c, limit| {
        x509::subject_alt_names(c, limit.saturating_sub(1)).is_some_and(|text| {
            smp.set_str(text);
            smp.flags = flag::VOL_SESS;
            true
        })
    })
}

fn c_policies(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
    certificate(smp, ctx, peer, |smp, c, limit| {
        let wanted = args.str_at(0).unwrap_or_default();
        x509::policies(c, wanted, limit).is_some_and(|text| {
            smp.set_str(text);
            smp.flags = flag::VOL_SESS;
            true
        })
    })
}

/// `ssl_c_*` and `ssl_f_*`, which differ in whose certificate they read.
macro_rules! of_certificate {
    ($name:ident, $body:expr) => {
        mod $name {
            use super::*;

            pub fn c(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
                ($body)(args, smp, ctx, peer)
            }

            pub fn f(args: &[Arg], smp: &mut Sample, ctx: &mut dyn Context) -> bool {
                ($body)(args, smp, ctx, own)
            }
        }
    };
}

of_certificate!(x_der, |_, smp, ctx, whose| der(smp, ctx, whose));
of_certificate!(x_serial, |_, smp, ctx, whose| serial(smp, ctx, whose));
of_certificate!(x_sha1, |_, smp, ctx, whose| sha1(smp, ctx, whose));
of_certificate!(x_notafter, |_, smp, ctx, whose| date(smp, ctx, whose, true));
of_certificate!(x_notbefore, |_, smp, ctx, whose| date(
    smp, ctx, whose, false
));
of_certificate!(x_version, |_, smp, ctx, whose| version(smp, ctx, whose));
of_certificate!(x_sig_alg, |_, smp, ctx, whose| algorithm(
    smp,
    ctx,
    whose,
    x509::signature_algorithm_name
));
of_certificate!(x_key_alg, |_, smp, ctx, whose| algorithm(
    smp,
    ctx,
    whose,
    x509::key_algorithm_name
));
of_certificate!(x_i_dn, |args, smp, ctx, whose| distinguished(
    args,
    smp,
    ctx,
    whose,
    |c| &c.issuer
));
of_certificate!(x_s_dn, |args, smp, ctx, whose| distinguished(
    args,
    smp,
    ctx,
    whose,
    |c| &c.subject
));

const DN: Spec = STR_SINT_STR_0;
const CHECK_DN: Option<crate::registry::CheckFn> = Some(check_dn_format);
#[rustfmt::skip]
pub(super) const TABLE: &[Fetch] = &[
    new_fetch("ssl_c_der", NONE, None, T::Bin, U::L5CLI, x_der::c),
    new_fetch("ssl_f_der", NONE, None, T::Bin, U::L5CLI, x_der::f),
    new_fetch("ssl_c_i_dn", DN, CHECK_DN, T::Str, U::L5CLI, x_i_dn::c),
    new_fetch("ssl_f_i_dn", DN, CHECK_DN, T::Str, U::L5CLI, x_i_dn::f),
    new_fetch("ssl_c_key_alg", NONE, None, T::Str, U::L5CLI, x_key_alg::c),
    new_fetch("ssl_f_key_alg", NONE, None, T::Str, U::L5CLI, x_key_alg::f),
    new_fetch("ssl_c_notafter", NONE, None, T::Str, U::L5CLI, x_notafter::c),
    new_fetch("ssl_f_notafter", NONE, None, T::Str, U::L5CLI, x_notafter::f),
    new_fetch("ssl_c_notbefore", NONE, None, T::Str, U::L5CLI, x_notbefore::c),
    new_fetch("ssl_f_notbefore", NONE, None, T::Str, U::L5CLI, x_notbefore::f),
    new_fetch("ssl_c_s_dn", DN, CHECK_DN, T::Str, U::L5CLI, x_s_dn::c),
    new_fetch("ssl_f_s_dn", DN, CHECK_DN, T::Str, U::L5CLI, x_s_dn::f),
    new_fetch("ssl_c_serial", NONE, None, T::Bin, U::L5CLI, x_serial::c),
    new_fetch("ssl_f_serial", NONE, None, T::Bin, U::L5CLI, x_serial::f),
    new_fetch("ssl_c_sha1", NONE, None, T::Bin, U::L5CLI, x_sha1::c),
    new_fetch("ssl_f_sha1", NONE, None, T::Bin, U::L5CLI, x_sha1::f),
    new_fetch("ssl_c_sig_alg", NONE, None, T::Str, U::L5CLI, x_sig_alg::c),
    new_fetch("ssl_f_sig_alg", NONE, None, T::Str, U::L5CLI, x_sig_alg::f),
    new_fetch("ssl_c_version", NONE, None, T::Sint, U::L5CLI, x_version::c),
    new_fetch("ssl_f_version", NONE, None, T::Sint, U::L5CLI, x_version::f),
    new_fetch("ssl_c_ca_err", NONE, None, T::Sint, U::L5CLI, c_ca_err),
    new_fetch("ssl_c_ca_err_depth", NONE, None, T::Sint, U::L5CLI, c_ca_err_depth),
    new_fetch("ssl_c_chain_der", NONE, None, T::Bin, U::L5CLI, c_chain_der),
    new_fetch("ssl_c_err", NONE, None, T::Sint, U::L5CLI, c_err),
    new_fetch("ssl_c_policies", STR_0, None, T::Str, U::L5CLI, c_policies),
    new_fetch("ssl_c_r_dn", DN, CHECK_DN, T::Str, U::L5CLI, c_r_dn),
    new_fetch("ssl_c_san", NONE, None, T::Str, U::L5CLI, c_san),
    new_fetch("ssl_c_used", NONE, None, T::Bool, U::L5CLI, c_used),
    new_fetch("ssl_c_verify", NONE, None, T::Sint, U::L5CLI, c_verify),
    new_fetch("ssl_fc", NONE, None, T::Bool, U::L5CLI, fc),
    new_fetch("ssl_fc_alg_keysize", NONE, None, T::Sint, U::L5CLI, fc_alg_keysize),
    new_fetch("ssl_fc_alpn", NONE, None, T::Str, U::L5CLI, fc_alpn),
    new_fetch("ssl_fc_cipher", NONE, None, T::Str, U::L5CLI, fc_cipher),
    new_fetch("ssl_fc_cipherlist_bin", SINT_0, None, T::Str, U::L5CLI, cipherlist_bin),
    new_fetch("ssl_fc_cipherlist_hex", SINT_0, None, T::Bin, U::L5CLI, cipherlist_hex),
    new_fetch("ssl_fc_cipherlist_str", SINT_0, None, T::Str, U::L5CLI, cipherlist_str),
    new_fetch("ssl_fc_cipherlist_xxh", NONE, None, T::Sint, U::L5CLI, cipherlist_xxh),
    new_fetch("ssl_fc_client_early_traffic_secret", NONE, None, T::Str, U::L5CLI, client_early),
    new_fetch("ssl_fc_client_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI, client_handshake),
    new_fetch("ssl_fc_client_random", NONE, None, T::Bin, U::L5CLI, fc_client_random),
    new_fetch("ssl_fc_client_traffic_secret_0", NONE, None, T::Str, U::L5CLI, client_traffic),
    new_fetch("ssl_fc_crtname", NONE, None, T::Str, U::L5CLI, fc_crtname),
    new_fetch("ssl_fc_curve", NONE, None, T::Str, U::L5CLI, fc_curve),
    new_fetch("ssl_fc_early_exporter_secret", NONE, None, T::Str, U::L5CLI, early_exporter),
    new_fetch("ssl_fc_early_rcvd", NONE, None, T::Bool, U::L5CLI, fc_early),
    new_fetch("ssl_fc_ecformats_bin", NONE, None, T::Str, U::L5CLI, ecformats),
    new_fetch("ssl_fc_eclist_bin", SINT_0, None, T::Str, U::L5CLI, eclist),
    new_fetch("ssl_fc_err", NONE, None, T::Sint, U::L5CLI, fc_err),
    new_fetch("ssl_fc_err_str", NONE, None, T::Str, U::L5CLI, fc_err_str),
    new_fetch("ssl_fc_exporter_secret", NONE, None, T::Str, U::L5CLI, exporter),
    new_fetch("ssl_fc_extlist_bin", SINT_0, None, T::Str, U::L5CLI, extlist),
    new_fetch("ssl_fc_has_crt", NONE, None, T::Bool, U::L5CLI, fc_has_crt),
    new_fetch("ssl_fc_has_early", NONE, None, T::Bool, U::L5CLI, fc_early),
    new_fetch("ssl_fc_has_sni", NONE, None, T::Bool, U::L5CLI, fc_has_sni),
    new_fetch("ssl_fc_is_resumed", NONE, None, T::Bool, U::L5CLI, fc_is_resumed),
    new_fetch("ssl_fc_npn", NONE, None, T::Str, U::L5CLI, fc_npn),
    new_fetch("ssl_fc_protocol", NONE, None, T::Str, U::L5CLI, fc_protocol),
    new_fetch("ssl_fc_protocol_hello_id", NONE, None, T::Sint, U::L5CLI, protocol_hello_id),
    new_fetch("ssl_fc_server_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI, server_handshake),
    new_fetch("ssl_fc_server_random", NONE, None, T::Bin, U::L5CLI, fc_server_random),
    new_fetch("ssl_fc_server_traffic_secret_0", NONE, None, T::Str, U::L5CLI, server_traffic),
    new_fetch("ssl_fc_session_id", NONE, None, T::Bin, U::L5CLI, fc_session_id),
    new_fetch("ssl_fc_sigalgs_bin", SINT_0, None, T::Bin, U::L5CLI, sigalgs),
    new_fetch("ssl_fc_sni", NONE, None, T::Str, U::L5CLI, fc_sni),
    new_fetch("ssl_fc_supported_versions_bin", SINT_0, None, T::Bin, U::L5CLI, supported_versions),
    new_fetch("ssl_fc_use_keysize", NONE, None, T::Sint, U::L5CLI, fc_alg_keysize),
];

#[rustfmt::skip]
pub(super) const LATER: &[Fetch] = &[
    later_fetch("ssl_bc", NONE, None, T::Bool, U::L5SRV),
    later_fetch("ssl_bc_alg_keysize", NONE, None, T::Sint, U::L5SRV),
    later_fetch("ssl_bc_alpn", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_cipher", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_client_early_traffic_secret", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_client_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_client_random", NONE, None, T::Bin, U::L5SRV),
    later_fetch("ssl_bc_client_traffic_secret_0", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_curve", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_early_exporter_secret", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_err", NONE, None, T::Sint, U::L5SRV),
    later_fetch("ssl_bc_err_str", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_exporter_secret", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_is_resumed", NONE, None, T::Bool, U::L5SRV),
    later_fetch("ssl_bc_npn", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_protocol", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_server_handshake_traffic_secret", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_server_random", NONE, None, T::Bin, U::L5SRV),
    later_fetch("ssl_bc_server_traffic_secret_0", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_bc_session_id", NONE, None, T::Bin, U::L5SRV),
    later_fetch("ssl_bc_session_key", NONE, None, T::Bin, U::L5SRV),
    later_fetch("ssl_bc_sni", NONE, None, T::Str, U::L5SRV),
    later_fetch("ssl_bc_unique_id", NONE, None, T::Bin, U::L5SRV),
    later_fetch("ssl_bc_use_keysize", NONE, None, T::Sint, U::L5SRV),
    later_fetch("ssl_fc_session_key", NONE, None, T::Bin, U::L5CLI),
    later_fetch("ssl_fc_unique_id", NONE, None, T::Bin, U::L5CLI),
    later_fetch("ssl_s_chain_der", NONE, None, T::Bin, U::L5CLI),
    later_fetch("ssl_s_der", NONE, None, T::Bin, U::L5CLI),
    later_fetch("ssl_s_i_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    later_fetch("ssl_s_key_alg", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_s_notafter", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_s_notbefore", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_s_s_dn", STR_SINT_STR_0, Some(check_dn_format), T::Str, U::L5CLI),
    later_fetch("ssl_s_serial", NONE, None, T::Bin, U::L5CLI),
    later_fetch("ssl_s_sha1", NONE, None, T::Bin, U::L5CLI),
    later_fetch("ssl_s_sig_alg", NONE, None, T::Str, U::L5CLI),
    later_fetch("ssl_s_version", NONE, None, T::Sint, U::L5CLI),
];
