#!/usr/bin/env python3
"""Thousands of connections at once which end in every way, on four threads,
then no entry may be held: `conn_cur` and the trackers are 0 again. The
connections, streams, proxies and tables are those of stick.py.

    python3 -B stick_load.py BINARY [connections] [seed]
"""
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stick

BINARY = os.path.abspath(sys.argv[1])
TOTAL = int(sys.argv[2]) if len(sys.argv) > 2 else 10000
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
single = stick.config


def config(*ports):
    return single(*ports).replace("nbthread 1", "nbthread 4")


stick.config = config
proxy = stick.Proxy(BINARY, stick.server())


def client(number):
    r = random.Random(SEED * 1000003 + number)
    proto = r.choice(["h1", "h1", "h1", "h2", "tcp"])
    try:
        if proto == "h1":
            stick.run_h1(proxy.ports[0], stick.h1_client(r, None)[1])
        elif proto == "h2":
            stick.run_h2(proxy.ports[1], *stick.h2_client(r, None))
        else:
            stick.run_tcp(proxy.ports[2], r.choice(["good", "bad", "silent", "quit", "reset"]))
    except OSError:
        pass


try:
    start = time.time()
    with ThreadPoolExecutor(48) as pool:
        list(pool.map(client, range(TOTAL)))
    print("%d connections in %.0f s" % (TOTAL, time.time() - start))
    # What waits for a timeout ends.
    time.sleep(3)
    values = stick.named(stick.probe(proxy.ports[3]))
    held = {k: v for k, v in values.items() if k.endswith(("conn_cur", "trackers")) and v not in (b"0", b"-")}
    for table, key in stick.TABLES:
        name = "%s(%s)." % (table, key)
        print(name, " ".join("%s=%s" % (f, values[name + f].decode()) for f in ("conn_cnt", "sess_cnt",
              "http_req_cnt", "http_err_cnt", "http_fail_cnt", "glitch_cnt")))
    print("held:", held or "nothing")
    print("alive:", proxy.proc.poll() is None)
finally:
    proxy.stop()
