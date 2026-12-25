# track-sc* and the sc-* actions in every rule set, and what the fetches then
# say. Entries after many clients are in stick.py, servers in stick_servers.py.
#   exchange.py cases_stick_rules.py
CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
backend a
    stick-table type string len 8 size 100 store gpc(3),gpc_rate(3,100s),gpt(3),http_req_cnt,http_err_cnt,http_fail_cnt,conn_cnt,conn_cur,sess_cnt,glitch_cnt,bytes_in_cnt
backend l
    stick-table type ip size 100 store gpc0,gpc0_rate(100s),gpc1,gpt0,http_req_cnt,http_err_cnt,http_fail_cnt,conn_cnt,conn_cur,sess_cnt
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""

SHOW = ("    http-after-response set-header x-a \"%[sc0_tracked] %[sc0_key] %[sc_get_gpc(0,0)] %[sc_get_gpc(1,0)] "
        "%[sc_get_gpc(2,0)] %[sc_gpc_rate(1,0)] %[sc_get_gpt(1,0)] %[sc0_http_req_cnt] %[sc0_http_err_cnt] "
        "%[sc0_http_fail_cnt] %[sc0_conn_cnt] %[sc0_conn_cur] %[sc0_sess_cnt] %[sc0_trackers]\"\n"
        "    http-after-response set-header x-l \"%[sc1_tracked] %[sc1_get_gpc0] %[sc1_get_gpc1] %[sc1_get_gpt0] "
        "%[sc1_http_req_cnt] %[sc1_http_err_cnt] %[sc1_http_fail_cnt] %[sc1_conn_cnt] %[sc1_sess_cnt] "
        "%[src,table_gpc0(l)] %[sc_inc_gpc0(1)] %[src_get_gpc0(l)] %[fc_glitches] %[bc_glitches]\"\n")


def get(path=b"/", *headers):
    return b"GET " + path + b" HTTP/1.1\r\nHost: h\r\n" + b"".join(h + b"\r\n" for h in headers) + b"\r\n"


def answer(status=b"200 OK"):
    return b"HTTP/1.1 " + status + b"\r\nContent-Length: 2\r\nx-v: 42\r\n\r\nok"


# `track-sc` is not allowed after the response.
ACTIONS = """    {0} sc-inc-gpc(0,0)
    {0} sc-inc-gpc(1,0) if TRUE
    {0} sc-add-gpc(2,0) 7
    {0} sc-add-gpc(2,0) int(3),add(2)
    {0} sc-set-gpt(1,0) 5
    {0} sc-inc-gpc0(1)
    {0} sc-inc-gpc1(1)
    {0} sc-set-gpt0(1) int(9)
    {0} sc-inc-gpc0(2)
"""

CASES = []


def case(name, config, send=None, status=b"200 OK"):
    CASES.append({"name": name, "config": config + SHOW, "send": send or get() + get(),
                  "serve": [REQ, answer(status), REQ, answer(status), REQ, answer(status)]})


for rules in ["tcp-request connection", "tcp-request session", "tcp-request content", "http-request",
              "http-response"]:
    # The entries are there when the rules run.
    level = "tcp-request connection" if rules.startswith("tcp") else rules
    for status in (b"200 OK", b"404 No", b"503 No"):
        case("%s %s" % (rules, status.decode()),
             "    %s track-sc0 str(k) table a\n    %s track-sc1 src table l\n" % (level, level)
             + ACTIONS.format(rules), status=status)
    case("track in " + rules,
         "    %s track-sc0 str(a-long-key-cut) table a\n    %s track-sc1 src table l\n" % (rules, rules),
         status=b"401 No")
    case("second track is ignored " + rules,
         "    %s track-sc0 str(k) table a\n    %s track-sc0 str(j) table a\n    %s track-sc1 src table l\n"
         % (rules, rules, rules))
case("actions in http-after-response", "    http-request track-sc0 str(k) table a\n"
     "    http-request track-sc1 src table l\n" + ACTIONS.format("http-after-response"))
case("tracked at two levels", "    tcp-request session track-sc0 str(s) table a\n"
     "    http-request track-sc0 str(r) table a\n    http-request track-sc1 src table l\n",
     get() + get() + get())
case("response rules track by the response", "    http-response track-sc0 res.hdr(x-v) table a\n", status=b"500 No")
case("key from the body", "    tcp-request inspect-delay 1s\n    tcp-request content track-sc0 hdr(x-k) table a\n",
     [get(b"/", b"X-K: q")[:20], 0.1, get(b"/", b"X-K: q")[20:]])
case("no key", "    http-request track-sc0 hdr(none) table a\n    http-request sc-inc-gpc(0,0)\n")
case("value which is none", "    http-request track-sc0 src table a\n    http-request sc-set-gpt(1,0) hdr(none)\n"
     "    http-request sc-add-gpc(0,0) hdr(none)\n")
case("what a table does not store", "    http-request track-sc0 src table l\n"
     "    http-request sc-inc-gpc(1,0)\n    http-request sc-add-gpc(0,0) 3\n    http-request sc-set-gpt(2,0) 3\n")
case("auth", "    http-request track-sc0 src table a\n    http-request auth if { path /a }\n",
     get(b"/a") + get())
case("deny after response", "    http-request track-sc0 src table a\n    http-response deny deny_status 403\n",
     get() + get())
case("redirect and return", "    http-request track-sc0 src table a\n"
     "    http-request redirect location /x if { path /a }\n    http-request return status 404 if { path /b }\n",
     get(b"/a") + get(b"/b") + get())
case("strict deny in the backend", "    http-request track-sc0 src table a\n    http-request deny deny_status 429 "
     "if { sc0_http_req_cnt gt 2 }\n", get() + get() + get() + get())
case("backend rules", "    tcp-request session track-sc1 src table l\n    default_backend be\n"
     "backend be\n    server s1 127.0.0.1:{s1}\n    tcp-request content track-sc0 src table a\n")
case("backend http rules", "    default_backend be\nbackend be\n    server s1 127.0.0.1:{s1}\n"
     "    http-request track-sc0 src table a\n    http-request track-sc1 src table l\n")
# The glitch counts of the muxes, where there is one and where not yet.
for rules in ["tcp-request connection", "tcp-request session", "tcp-request content", "http-request"]:
    CASES.append({"name": "glitches in " + rules, "send": get(),
                  "config": "    %s set-var(sess.g) fc_glitches\n    http-after-response set-header x-g "
                  "\"%%[var(sess.g)] %%[fc_glitches] %%[bc_glitches]\"\n" % rules})
