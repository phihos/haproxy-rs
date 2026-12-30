#!/usr/bin/env python3
"""Instructions per request by step of a QUIC exchange, the reference beside ours.

    steps.py REF_PREFIX OURS_PREFIX N      the dumps `KEEP=PREFIX qcg.py BIN N` left (PREFIX.low, PREFIX.high)
    FUNCS="step"                           lists the functions of one step, both sides

What memcpy, the allocator and the standard library take counts for the step of the function which called them, as far
up as it takes to reach a function of the proxy. A function is put into a step by its name (STEPS, first match)."""
import collections, os, re, sys

LEAF = re.compile(r"^(__)?(mem(cpy|move|set|cmp)|GI_mem)|^(malloc|free|realloc|calloc|_int_|unlink_chunk|malloc_consolidate"
                  r"|posix_memalign|memalign|_mid_memalign|tcache|sysmalloc)|__rdl|__rustc|^<?alloc::|^<alloc::|^core::|^<core::"
                  r"|^<(u8|\[)|^<std::|^std::|hashbrown|^<bytes::|^bytes::|__memcpy|__memset|__memmove|__memcmp|^0x|^__pool|^pool_")
STEPS = [
    ("stream engine, rules, log, counters", r"^(<core::future::poll_fn::PollFn<|<core::pin::Pin<&mut )?<?hap_proxy::stream::"),
    ("sent", r"sendmsg|sendto|^__send$|^send$|send_all|qc_snd_buf|qc_send_ppkts|send_datagram|::Datagrams>::send|udp_send"),
    ("datagram in", r"recvmsg|^recv$|recvfrom|quic_recv|quic_sock|fd_iocb|dgram_parse|Listener>::|::datagram$|read_own|::deliver"
                    r"|try_receive|Datagrams>|quic_lstnr|::cid::|quic_dgram|retrieve_qc|cid_hash"),
    ("crypto", r"graviola|ghash|aes|AES|gcm|GCM|^EVP_|CRYPTO_|quic_aead|quic_tls|hap_tls::quic|packet::unprotect|chacha|evp_"
               r"|header_protection|quic_apply_header|qc_do_rm_hp|qc_try_rm_hp|quic_packet_encrypt|OPENSSL|ossl_|^OSSL_"),
    ("ACK handled", r"on_ack|ack_received|parse_ack|qc_treat_newly|qc_treat_acked|treat_acked|take_range|count_acked|acknowledge"
                    r"|ack_data|store_ack|ack_in_order|consume_acks|qc_stream_desc_ack|qc_stream_desc_free|qc_release_frm|detect_lost"
                    r"|packet_loss|quic_cc|cubic|newreno|quic_loss|release_tx|drop_done|room_freed|free_buffer|release_buffer"
                    r"|sent::SentPackets|AckRanges|qf_ack|qc_release_pkt|eb64_delete|qc_cc_"),
    ("packet built", r"qc_prep|qc_do_build|qc_may_build|send_up_to|transmit_into|::transmit|quic_build_packet|qc_build_frms"
                     r"|Connection<.*>>::build$|Connection<.*>>::build\b|::sent$|on_packet_(sent|built)|Outgoing|finish_short|start_short"
                     r"|quic_tx::|hap_quic::connection::tx|levels|qc_send$|qc_need_sending|quic_pacing|pacing"),
    ("frames made", r"qcc_io_send|qcc_build|qcs_build|qc_build_frm|qc_stream_frm|fill_ends|fill_lost|::fill$|send_data|send_ends"
                    r"|sent_data|send_control|put_stream|::schedule$|wants_to_send|qc_frm|qc_frame|frame::|Frame>::|qcc_send|qc_send_mux"
                    r"|qcs_(prep|send)|build_stream|quic_enc|qc_enc"),
    ("frames in", r"parse_pkt_frms|qc_parse_frm|Frames|Connection<.*>>::(frame|frames|packet|open|receive|take_packet|after_packets)"
                  r"|rx_pkt|qc_treat_rx|qc_handle|quic_rx_pkt|quic_rx|Pending|qc_rx|rearm_idle|idle_timer|pump_tls|quic_conn_io_cb|qc_packet"),
    ("QPACK and H3 in", r"qpack_dec|qpack_get|qpack_idx|h3::qpack::decode|h3::receive|h3::connection|h3_decode|h3_req|h3_parse"
                        r"|h3_rcv|hpack|huff_dec|::receive_hq|h3_headers"),
    ("response encoded", r"h3_resp|h3_snd|h3::send|qpack_encode|qpack::encode|h3_done|h3_encode|qpack_"
                         r"|H3Response|write_part|write_head|write_block|write_as|buffer_data|qc_snd|qcc_get_stream_txbuf|qcm_strm_snd"
                         r"|segments::|Segments|qc_stream_(desc|buf)"),
    ("stream of the mux", r"ncb|qcc_recv|qcs_|qcc_|qc_attach|qcm_|qc_rcv|streams::Mux|hap_quic::streams|quic::streams|qc_detach"
                          r"|qmux|mux_quic|H3Request|qc_shut|qc_wake|h3_attach|h3_detach|h3_close|h3_lclose"),
    ("task and session of the request", r"stream_new|stream_free|sc_new|sc_free|spawn|recycled|Session.*clone|for_stream"
                                        r"|quic::stream::(run|serve|detach|split)|session_|cs_new|se_|sc_attach|conn_new|cs_free"),
    ("server side (HTTP/1)", r"h1|H1|hap_http::h1|server::|reuse|idle::|conn_backend|connect_server|raw_sock|Transport|Reader|upstream"
                             r"|ssl_sock|conn_(fd|subscribe|free|delete|ctrl|complete|create)|sock_|tcp_"),
    ("stream engine, rules, log, counters", r"hap_proxy::stream|hap_proxy::(http_rules|tcp|log|sample|filters)|process_stream"
                                            r"|http_(wait|process|request|response|end|reply|res|req)|analy|counters|htx_|hap_http::message"
                                            r"|channel_|sc_|stream_|sample_|acl_|log|srv_|assign_|pendconn|back_|flt_|vars|freq|activity|be_|fe_"),
    ("timers, wakes, scheduler", r"tokio|mio|epoll|task_|_task|tasklet|run_tasks|process_runnable|wake|timer|clock|sched|poll|Notify"
                                 r"|fd_|eb32|eb_|ceb|_do_poll|thread|watchdog|quic::conn::|Task>::turn|futures|tick|time"),
]


def parse(path):
    """own instructions of each function, and what each call edge holds."""
    names = {}
    own, edges = collections.Counter(), collections.Counter()
    function = callee = None
    pending = False

    def name(text):
        m = re.match(r"\((\d+)\)\s*(.*)", text)
        if not m:
            return text
        if m[2]:
            names[m[1]] = re.sub(r"'\d+$", "", m[2])
        return names[m[1]]

    for line in open(path):
        if line[0] in "0123456789+-*":
            parts = line.split()
            if len(parts) > 1:
                if pending:
                    edges[function, callee] += int(parts[1])
                    pending = False
                else:
                    own[function] += int(parts[1])
            continue
        key, _, value = line.rstrip("\n").partition("=")
        if key == "fn":
            function = name(value)
        elif key == "cfn":
            callee = name(value)
        elif key == "calls":
            pending = True
    return own, edges


def by_step(prefix, n):
    low, high = parse(prefix + ".low"), parse(prefix + ".high")
    own, edges = collections.Counter(high[0]), collections.Counter(high[1])
    own.subtract(low[0])
    edges.subtract(low[1])
    callers = collections.defaultdict(list)
    for (caller, callee), cost in edges.items():
        if caller != callee and cost > 0:
            callers[callee].append((caller, cost))

    def step_of(function):
        for step, pattern in STEPS:
            if re.search(pattern, function):
                return step
        return "other"

    functions = collections.Counter()
    for function, count in own.items():
        left = [(function, count, frozenset())]
        while left:
            at, share, seen = left.pop()
            up = [(c, w) for c, w in callers.get(at, ()) if c not in seen]
            if LEAF.search(at) and up and share > n / 50 and len(seen) < 8:
                total = sum(w for _, w in up)
                left.extend((c, share * w / total, seen | {at}) for c, w in up)
            else:
                functions[step_of(at), at, function] += share
    return functions


n = int(sys.argv[3])
sides = [by_step(sys.argv[1], n), by_step(sys.argv[2], n)]
sums = [collections.Counter(), collections.Counter()]
for total, side in zip(sums, sides):
    for (step, _, _), count in side.items():
        total[step] += count / n
if os.environ.get("FUNCS"):
    for label, side in zip(("C", "ours"), sides):
        print(label)
        found = collections.Counter()
        for (step, at, function), count in side.items():
            if step == os.environ["FUNCS"]:
                found[at if at == function else f"{function[:60]} < {at}"] += count / n
        for function, count in found.most_common(int(os.environ.get("TOP", "25"))):
            print(f"{count:8.0f}  {function[:200]}")
else:
    print(f"{'step':40} {'C':>7} {'ours':>7} {'diff':>7}")
    for step in sorted(sums[0].keys() | sums[1].keys(), key=lambda s: sums[0][s] - sums[1][s]):
        print(f"{step:40} {sums[0][step]:7.0f} {sums[1][step]:7.0f} {sums[1][step] - sums[0][step]:+7.0f}")
    print(f"{'total':40} {sum(sums[0].values()):7.0f} {sum(sums[1].values()):7.0f} {sum(sums[1].values()) - sum(sums[0].values()):+7.0f}")
