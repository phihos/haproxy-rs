# `set-log-level`, `do-log`, the termination state and retries in rules; run
# with logs.py. See also cases_log.py.
G = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n"
ERR = [REQ, b"HTTP/1.1 500 Bad\r\nContent-Length: 0\r\n\r\n"]
F = '    log-format "%OG %ST %tsc term=%[txn.sess_term_state] r=%[txn.conn_retries] %[capture.req.uri]"\n'
CASES = []


def case(name, rules, send=G, **kw):
    CASES.append(dict(name=name, config=F + "".join("    %s\n" % r for r in rules), send=send, **kw))


for level in ("err", "debug", "emerg", "silent"):
    case("level-" + level, ["http-request set-log-level " + level])
    case("level-" + level + "-500", ["http-response set-log-level " + level], serve=ERR)
    case("level-" + level + "-dolog", ["http-request set-log-level " + level, "http-request do-log"])
case("dolog-req", ["http-request do-log"])
case("dolog-res", ["http-response do-log"])
case("dolog-after", ["http-after-response do-log"])
case("dolog-after-deny", ["http-request deny", "http-after-response do-log", "http-after-response set-log-level err"])
case("dolog-normal", ["option dontlog-normal", "http-request do-log"])
case("dolog-twice", ["http-request do-log", "http-request do-log"])
case("level-separate", ["option log-separate-errors", "http-response set-log-level notice"], serve=ERR)
case("term-after", ["http-after-response set-header x-t %[txn.sess_term_state]", "http-request return status 200 hdr x-u %[txn.sess_term_state]"])
case("nice", ["http-request set-nice 1024", "http-response set-nice -5"])
case("wait-hs", ["http-request wait-for-handshake"])
case("mark-nothing", ["http-request set-fc-mark req.hdr(none)", "http-request set-bc-tos req.hdr(none)"])
case("logasap-var", ["option logasap", "http-request set-var(txn.x) int(1)"])
case("format-rule-bytes", ["option logasap", "http-response set-header x-t %[res.body_len]"])
case("tcp-dolog", ["tcp-request connection do-log", "tcp-request session do-log", "tcp-request content do-log", "tcp-response content do-log"])
CASES.append(dict(name="tcp-mode", config='    mode tcp\n    log-format "%OG %ts"\n    tcp-request content do-log\n    tcp-request content set-log-level err\n    tcp-response content do-log\n    tcp-request content set-nice 4\n', send=G))
CASES.append(dict(name="tcp-silent", config='    mode tcp\n    log-format "%OG %ts"\n    tcp-request content set-log-level silent\n', send=G))
