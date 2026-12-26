# A stream answered before its request has ended, for timeline.py (STAT=1): the log line comes with the answer, the
# rest of the request is the connection's, a failed write to the server is noticed at a later chunk.
HEAD = b"POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 40\r\n\r\n"
PART, REST = b"0123456789", b"x" * 30
NEXT = b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n"
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
CASES = []
CLIENTS = {
    "stop": [HEAD + PART],
    "rest+next": [HEAD + PART, 1.0, REST + NEXT],
    "shut": [HEAD + PART, 1.0, "SHUT"],
    "rest+next+shut": [HEAD + PART, 1.0, REST + NEXT, "SHUT"],
}
KINDS = {
    "deny": dict(rules="http-request deny"),
    "502": dict(serve=["head", "close"]),
    "early": dict(serve=["head", ("send", RESP), "drain"]),
}
for kind, k in KINDS.items():
    for client, send in CLIENTS.items():
        CASES.append(dict(k, name=kind + " " + client, send=send, wait=3, tc="2s", ts="4s"))
CLOSER = RESP.replace(b"OK\r\n", b"OK\r\nConnection: close\r\n")
P = b"0123456789"
ONE = BASE.replace("server s1 127.0.0.1:{s1}", "server s1 127.0.0.1:{s1} maxconn 1")
CASES.append(dict(name="slot freed when the server closed", base=ONE, serve=["head", ("send", CLOSER), ("sleep", 0.2), "close"],
                  send=[HEAD + PART, 0.7, P, 1.0, P, 1.0], second=(0.4, NEXT), wait=3, tc="4s", ts="4s"))

# What a refusal counts, resets and times, and what a client's end does to each.
LATER = [HEAD.replace(b"GET", b"POST"), 1.0, P * 4]
for name, rules in (("reject", "http-request reject"), ("deny", "http-request deny"),
                    ("tarpit", "timeout tarpit 500ms\n    http-request tarpit")):
    CASES.append(dict(name="buffered " + name, send=LATER, wait=2,
                      rules="option http-buffer-request\n    " + rules))
for name, send in (("idle", [NEXT, 0.5, "SHUT"]), ("upload", [HEAD + PART, 0.5, "SHUT"])):
    CASES.append(dict(name="nolinger shut " + name, send=send, wait=1, rules="option nolinger",
                      serve=["head", ("send", RESP), "drain"]))
CASES.append(dict(name="response refused during upload", send=[HEAD + PART, 1.0, PART], wait=1,
                  rules="http-response deny", serve=["head", ("send", RESP), "drain"]))
CASES.append(dict(name="new connection shut at once", send=[NEXT, "SHUT"], wait=1))
