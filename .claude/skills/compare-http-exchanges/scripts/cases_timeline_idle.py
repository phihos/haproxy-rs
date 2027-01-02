# When an idle server connection is closed or taken again, for timeline.py (STAT=1): the purge, `pool-max-conn`,
# `pool-low-conn`, takeover by another thread, with one key and with a key a path.
NEXT = b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n"
A, B = (b"GET /%s HTTP/1.1\r\nHost: a\r\n\r\n" % k for k in (b"a", b"b"))
TURN = ["head", ("sleep", 0.3), ("send", OK)]
SERVE = TURN * 4 + ["drain"]
CASES = []
for threads in (1, 4):
    for name, options in (("purge", "pool-purge-delay 2s"), ("purge key", "pool-purge-delay 2s pool-conn-name path"),
                          ("max 1", "pool-max-conn 1"), ("max 1 key", "pool-max-conn 1 pool-conn-name path"),
                          ("max 0", "pool-max-conn 0"), ("low", "pool-low-conn 5 pool-purge-delay 2s"),
                          ("low key", "pool-low-conn 5 pool-conn-name path pool-purge-delay 2s")):
        base = BASE.replace("nbthread 1", "nbthread %d" % threads).replace(
            "server s1 127.0.0.1:{s1}", "http-reuse always\n    server s1 127.0.0.1:{s1} " + options)
        for traffic, send, second in (("one", [A, 1.0, A, 3.0], None), ("two keys", [A, 1.0, B, 1.0, A, 1.0, B, 1.0], None),
                                      ("pair", [A, 1.0, A, 3.0], (0.1, A)), ("other pair", [A, 1.0, B, 3.0], (0.1, B)),
                                      ("late", [A, 3.0, A, 2.0], (1.0, B))):
            case = dict(name="%s %s %dt" % (name, traffic, threads), base=base, serve=SERVE, send=send, wait=5,
                        tc="10s", ts="10s")
            if second:
                case["second"] = second
            CASES.append(case)
