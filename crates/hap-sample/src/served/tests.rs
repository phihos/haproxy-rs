use std::cell::Cell;
use std::collections::BTreeMap;

use super::*;
use crate::acl::AclSet;
use crate::args::ArgType;
use crate::context::{Condition, Context, Direction, Measure};
use crate::expr::{Expr, ParseEnv};
use crate::logformat::{self, ALIASES};
use crate::place::val;
use crate::registry::{converters, fetches};
use crate::sample::{Sample, SmpType, opt};
use hap_http::message::{Block, LineFlags, Message, RequestLine};

/// Every keyword that is not on the list, and why the runtime answers it. A
/// new keyword, or one that gets a new method, belongs here or on the list.
const ANSWERED: &[(&str, &str)] = &[
    (
        "constants, or the arguments alone",
        "always_false always_true nbproc proc str bool int ipv4 ipv6 bin meth wait_end acl",
    ),
    (
        "the process: clock, environment, host name, pid, thread, random, stop",
        "env date date_us hostname pid thread tgroup rand stopping uptime uuid",
    ),
    ("the variables", "var dump_all_vars set-var unset-var"),
    ("the connections of the process", "act_conn"),
    (
        "what is known of the client's TLS and the error of its connection",
        "ssl_c_der ssl_f_der ssl_c_i_dn ssl_f_i_dn ssl_c_key_alg ssl_f_key_alg ssl_c_notafter \
         ssl_f_notafter ssl_c_notbefore ssl_f_notbefore ssl_c_s_dn ssl_f_s_dn ssl_c_serial \
         ssl_f_serial ssl_c_sha1 ssl_f_sha1 ssl_c_sig_alg ssl_f_sig_alg ssl_c_version ssl_f_version \
         ssl_c_ca_err ssl_c_ca_err_depth ssl_c_chain_der ssl_c_err ssl_c_policies ssl_c_r_dn \
         ssl_c_san ssl_c_used ssl_c_verify ssl_fc ssl_fc_alg_keysize ssl_fc_alpn ssl_fc_cipher \
         ssl_fc_cipherlist_bin ssl_fc_cipherlist_hex ssl_fc_cipherlist_str ssl_fc_cipherlist_xxh \
         ssl_fc_client_early_traffic_secret ssl_fc_client_handshake_traffic_secret \
         ssl_fc_client_random ssl_fc_client_traffic_secret_0 ssl_fc_crtname ssl_fc_curve \
         ssl_fc_early_exporter_secret ssl_fc_early_rcvd ssl_fc_ecformats_bin ssl_fc_eclist_bin \
         ssl_fc_err ssl_fc_err_str ssl_fc_exporter_secret ssl_fc_extlist_bin ssl_fc_has_crt \
         ssl_fc_has_early ssl_fc_has_sni ssl_fc_is_resumed ssl_fc_npn ssl_fc_protocol \
         ssl_fc_protocol_hello_id ssl_fc_server_handshake_traffic_secret ssl_fc_server_random \
         ssl_fc_server_traffic_secret_0 ssl_fc_session_id ssl_fc_sigalgs_bin ssl_fc_sni \
         ssl_fc_supported_versions_bin ssl_fc_use_keysize fc_err fc_err_name fc_err_str curve2name \
         x509_v_err_str",
    ),
    (
        "what is known of the connection to the server, its TLS and its error",
        "bc_err bc_err_name bc_err_str ssl_bc ssl_bc_alg_keysize ssl_bc_alpn ssl_bc_cipher \
         ssl_bc_client_early_traffic_secret ssl_bc_client_handshake_traffic_secret \
         ssl_bc_client_random ssl_bc_client_traffic_secret_0 ssl_bc_curve \
         ssl_bc_early_exporter_secret ssl_bc_err ssl_bc_err_str ssl_bc_exporter_secret \
         ssl_bc_is_resumed ssl_bc_npn ssl_bc_protocol ssl_bc_server_handshake_traffic_secret \
         ssl_bc_server_random ssl_bc_server_traffic_secret_0 ssl_bc_session_id ssl_bc_sni \
         ssl_bc_use_keysize ssl_s_chain_der ssl_s_der ssl_s_i_dn ssl_s_key_alg ssl_s_notafter \
         ssl_s_notbefore ssl_s_s_dn ssl_s_serial ssl_s_sha1 ssl_s_sig_alg ssl_s_version",
    ),
    (
        "the proxies and servers the runtime runs",
        "nbsrv be_conn be_conn_free be_sess_rate connslots queue avg_queue fe_conn fe_req_rate \
         fe_sess_rate be_connect_timeout be_max_retries be_queue_timeout be_server_timeout \
         be_tarpit_timeout be_tunnel_timeout fe_client_timeout fe_tarpit_timeout fe_defbe \
         srv_conn srv_conn_free srv_is_up srv_queue srv_sess_rate srv_weight srv_iweight \
         srv_uweight fe_exists",
    ),
    (
        "the client's addresses",
        "src src_port dst dst_port base32+src url32+src",
    ),
    (
        "the connection's own addresses and what its PROXY protocol header carried",
        "fc_src fc_src_port fc_dst fc_dst_port fc_pp_authority fc_pp_tlv fc_pp_unique_id",
    ),
    (
        "the names and ids of the stream; so_id is the listener's",
        "so_id so_name fe_id fe_name be_id be_name srv_id srv_name",
    ),
    (
        "the request or response alone",
        "base base32 baseq hdr hdr_cnt hdr_ip hdr_val http_first_req method path pathq query \
         req.proto_http req_proto_http req.ver req_ver res.ver resp_ver req.fhdr req.fhdr_cnt \
         req.hdr req.hdr_cnt req.hdr_ip req.hdr_names req.hdr_val res.fhdr res.fhdr_cnt res.hdr \
         res.hdr_cnt res.hdr_ip res.hdr_names res.hdr_val shdr shdr_cnt shdr_ip shdr_val status \
         url url32 url_ip url_port url_param urlp urlp_val cook cookie cook_cnt cook_val req.cook \
         req.cook_cnt req.cook_val req.cook_names res.cook res.cook_cnt res.cook_val \
         res.cook_names scook scook_cnt scook_val req.body req.body_len req.body_size \
         req.body_param req.hdrs req.hdrs_bin res.body res.body_len res.body_size res.hdrs \
         res.hdrs_bin http_auth_type http_auth_user http_auth_pass http_auth_bearer \
         capture.res.ver",
    ),
    (
        "what the stream keeps for its log: captures, request line, statuses, compression, the cache, unique id, timers, \
         queue lengths, retries, priority",
        "capture.req.hdr capture.req.method capture.req.uri capture.req.ver capture.res.hdr \
         res.comp res.comp_algo res.cache_hit res.cache_name server_status txn.status unique-id txn.timer.total txn.timer.user bc.timer.connect \
         bc_be_queue bc_srv_queue fc.timer.handshake fc.timer.total req.timer.idle req.timer.tq \
         req.timer.hdr req.timer.queue res.timer.data res.timer.hdr cur_max_retries txn.conn_retries txn.redispatched \
         prio_class prio_offset",
    ),
    (
        "the bytes of a TCP stream, which C does not give in HTTP mode either",
        "distcc_body distcc_param payload payload_lv rdp_cookie rdp_cookie_cnt req_len req.len \
         req.payload req.payload_lv req.rdp_cookie req.rdp_cookie_cnt res.len res.payload \
         res.payload_lv rep_ssl_hello_type req_ssl_hello_type req_ssl_sni req_ssl_ver \
         req.ssl_ec_ext req.ssl_st_ext req.ssl_hello_type req.ssl_sni req.ssl_cipherlist \
         req.ssl_supported_groups req.ssl_sigalgs req.ssl_keyshare_groups req.ssl_alpn \
         req.ssl_ver res.ssl_hello_type",
    ),
    (
        "C's defaults, and the settings that change them are refused",
        "h2_enabled quic_enabled",
    ),
    (
        "what the streams count and the parsers report",
        "bs.hdng.fixed bs.hdng.found fs.hdng.fixed fs.hdng.found bytes_in bytes_out \
         req.bytes_in req.bytes_out res.bytes_in res.bytes_out bc_reused",
    ),
    (
        "C gives nothing without the master-worker mode",
        "master_id",
    ),
    (
        "converters of the value, the pattern files, the captures and the time zone; bool and \
         date are also the names of fetches above",
        "add_item b64dec base64 concat ub64enc ub64dec upper lower length base2 be2dec le2dec \
         be2hex be_sort has_ctl hex hex2i bytes field word param regsub sha1 strcmp host_only \
         port_only reverse reverse_dom iif cut_crlf ltrim rtrim tr and or xor cpl not odd \
         even add sub mul div mod neg htonl crc32 crc32c djb2 sdbm wt6 xxh3 xxh32 xxh64 ipmask \
         ltime ms_ltime us_ltime utime ms_utime us_utime json json_query http_date \
         hdng_rej_name capture-req capture-res language url_dec url_enc map map_str map_beg \
         map_sub map_dir map_dom map_end map_reg map_regm map_int map_ip map_str_int \
         map_beg_int map_sub_int map_dir_int map_dom_int map_end_int map_reg_int map_int_int \
         map_ip_int map_str_ip map_beg_ip map_sub_ip map_dir_ip map_dom_ip map_end_ip \
         map_reg_ip map_int_ip map_ip_ip map_str_key map_beg_key map_sub_key map_dir_key \
         map_dom_key map_end_key map_reg_key map_int_key map_ip_key",
    ),
    (
        "when(stopping) and when(acl) ask nothing of the stream themselves",
        "when",
    ),
    (
        "aliases: what the stream keeps for its log, or what C writes too without TLS, queues \
         and persistence cookies",
        "%o %OG %B %CC %CS %H %ID %ST %T %Ta %Tc %Th %Ti %Tl %Tq %Tr %TR %Td %Ts %Tt %Tu %Tw \
         %U %ac %b %bc %bi %bp %bq %ci %cp %f %fc %fi %fp %ft %hr %hrl %hs %hsl %HM %HP %HPO \
         %HQ %HU %HV %lc %ms %pid %r %rc %rt %s %sc %si %sp %sq %sslc %sslv %t %tr %trg %trl \
         %ts %tsc",
    ),
];

fn keywords() -> Vec<String> {
    let aliases = ALIASES.iter().map(|a| format!("%{}", a.name));
    fetches()
        .map(|f| f.name.to_string())
        .chain(converters().map(|c| c.name.to_string()))
        .chain(aliases)
        .collect()
}

#[test]
fn every_keyword_is_answered_or_listed() {
    let mut reasons: BTreeMap<&str, &str> = BTreeMap::new();
    for (reason, names) in ANSWERED {
        for name in names.split_whitespace() {
            assert!(reasons.insert(name, reason).is_none(), "{name} twice");
        }
    }
    let keywords = keywords();
    for keyword in &keywords {
        let listed = unanswered(keyword).is_some();
        assert!(
            listed != reasons.contains_key(keyword.as_str()),
            "{keyword} must be in UNANSWERED or in ANSWERED, not both"
        );
    }
    let listed = UNANSWERED.iter().flat_map(|(_, names)| names.iter());
    for name in reasons.keys().chain(listed) {
        let name = name.split('(').next().unwrap_or_default();
        assert!(keywords.iter().any(|k| k == name), "no keyword {name}");
    }
}

/// A context that has a request with credentials and answers nothing else.
/// It notes when a method nobody implements is asked.
struct Nothing {
    request: Message,
    asked: Cell<bool>,
}

impl Nothing {
    fn new() -> Nothing {
        let mut request = Message::new(16384);
        request
            .push(Block::Request(RequestLine {
                flags: LineFlags(0),
                name: b"GET".to_vec(),
                method: hap_http::method::Method::Get,
                uri: b"/".to_vec(),
                version: b"HTTP/1.1".to_vec(),
            }))
            .expect("room");
        request
            .add_header(b"authorization", b"Basic dTpw", false)
            .expect("room");
        Nothing {
            request,
            asked: Cell::new(false),
        }
    }

    fn ask<T: Default>(&self) -> T {
        self.asked.set(true);
        T::default()
    }
}

impl Context for Nothing {
    fn message(&self, direction: Direction) -> Option<&Message> {
        (direction == Direction::Request).then_some(&self.request)
    }

    fn check_user(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> bool {
        self.ask()
    }

    fn user_groups(&self, _: &[u8], _: &[u8]) -> Vec<Vec<u8>> {
        self.ask()
    }

    fn process_uuid(&self, master: bool) -> Option<&[u8]> {
        // the master's identifier is missing in C too
        if master { None } else { self.ask() }
    }

    fn condition(&self, _: Condition) -> bool {
        self.ask()
    }

    fn debug_event(&mut self, _: &[u8], _: &[u8]) {
        self.ask()
    }

    fn measure(&self, what: Measure) -> Option<i64> {
        match what {
            Measure::H2Enabled
            | Measure::QuicEnabled
            | Measure::Connections
            | Measure::RequestBytesIn
            | Measure::RequestBytesOut
            | Measure::ResponseBytesIn
            | Measure::ResponseBytesOut => None,
            _ => self.ask(),
        }
    }
}

#[test]
fn what_asks_for_a_missing_method_is_listed() {
    let mut context = Nothing::new();
    let mut run = |name: &str, run: crate::registry::FetchFn| {
        context.asked.set(false);
        let mut sample = Sample::new(opt::DIR_REQ | opt::FINAL);
        sample.set_str(b"x".to_vec());
        run(&[], &mut sample, &mut context);
        // `when` needs arguments to ask anything
        assert!(
            !context.asked.get() || unanswered(name).is_some(),
            "{name} asks for what nobody implements"
        );
    };
    for fetch in fetches() {
        run(fetch.name, fetch.run);
    }
    for conv in converters() {
        run(conv.name, conv.run);
    }
}

fn env() -> ParseEnv<'static> {
    ParseEnv::new(&|_| None, &|_| Err(std::io::ErrorKind::NotFound.into()))
}

/// Arguments the keyword accepts: what its check wants, else one value for each
/// mandatory argument.
fn arguments(name: &str) -> String {
    let checked = match name {
        "aes_gcm_enc" => "(128,,,txn.tag)",
        "aes_gcm_dec" => "(128,,,)",
        "aes_cbc_enc" | "aes_cbc_dec" => "(128,,)",
        "digest" => "(sha1)",
        "hmac" => "(sha1,)",
        "secure_memcmp" | "jwt_decrypt_cert" | "jwt_decrypt_jwk" => "(txn.x)",
        "jwt_verify" | "jwt_verify_cert" | "jwt_verify_secret" => "(txn.a,txn.k)",
        "curve2name" => "(iana)",
        "protobuf" | "ungrpc" => "(1)",
        "fix_tag_value" => "(MsgType)",
        "mqtt_field_value" => "(1,flags)",
        "fc_rtt" | "fc_rttvar" | "bc_rtt" | "bc_rttvar" => "(ms)",
        "jwt_decrypt_secret" => "(txn.x)",
        "internal.htx_blk.type"
        | "internal.htx_blk.size"
        | "internal.htx_blk.start_line"
        | "internal.htx_blk.hdrname"
        | "internal.htx_blk.hdrval"
        | "internal.htx_blk.data" => "(head)",
        _ => "",
    };
    if !checked.is_empty() {
        return checked.to_string();
    }
    let spec = fetches()
        .find(|f| f.name == name)
        .map(|f| f.args)
        .or_else(|| converters().find(|c| c.name == name).map(|c| c.args));
    let Some(spec) = spec.filter(|s| s.min > 0) else {
        return String::new();
    };
    let values: Vec<&str> = spec.types[..spec.min]
        .iter()
        .map(|kind| match kind {
            ArgType::Sint => "1",
            _ => "x",
        })
        .collect();
    format!("({})", values.join(","))
}

/// A fetch whose value the converter takes.
fn subject_of(name: &str) -> &'static str {
    match converters().find(|c| c.name == name).map(|c| c.input) {
        Some(SmpType::Sint | SmpType::Bool) => "int(1)",
        _ => "str(x)",
    }
}

#[test]
fn each_use_is_noted() {
    for &(_, names) in UNANSWERED {
        for &name in names {
            let mut env = env();
            let text = if let Some(condition) = name.strip_prefix("when(") {
                format!("str(x),when({condition}")
            } else if name == "debug" {
                "str(x),debug".to_string()
            } else if converters().any(|c| c.name == name) && fetches().all(|f| f.name != name) {
                format!("{},{name}{}", subject_of(name), arguments(name))
            } else if name.starts_with("http_auth") {
                format!("{name}(list)")
            } else if name.starts_with('%') {
                let format = logformat::compile(name.as_bytes(), &mut env, 0, val::FE_LOG_END);
                format.expect("alias");
                assert_eq!(env.unanswered, [name]);
                continue;
            } else {
                format!("{name}{}", arguments(name))
            };
            Expr::parse(&[text.as_bytes()], &mut 0, &mut env).expect(name);
            assert_eq!(env.unanswered, [name], "{text}");
        }
    }
}

#[test]
fn acls_log_formats_and_other_conditions() {
    let mut env = env();
    let words: [&[u8]; 3] = [b"admins", b"http_auth_group(list)", b"admins"];
    AclSet::parse(&words, &mut env).expect("ACL keyword");
    let words: [&[u8]; 3] = [b"x", b"cpu_calls", b"1"];
    AclSet::parse(&words, &mut env).expect("fetch in an ACL");
    let format = b"%[lat_ns_avg] %[str(a),debug]";
    logformat::compile(format, &mut env, 0, val::FE_LOG_END).expect("format");
    assert_eq!(
        env.unanswered,
        ["http_auth_group", "cpu_calls", "lat_ns_avg", "debug"]
    );

    env.unanswered.clear();
    let text: &[u8] = b"str(x),when(stopping),when(!acl,LOCALHOST)";
    Expr::parse(&[text], &mut 0, &mut env).expect("answered");
    assert!(env.unanswered.is_empty());
}
