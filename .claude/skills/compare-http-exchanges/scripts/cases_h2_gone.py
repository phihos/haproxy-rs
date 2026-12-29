# What becomes of a request which its client gives up, or which a connection error ends, in the same write as its head
# and body: bodies of each size times each kind of end. Shows whether the server is connected to and the bytes logged.
# JOBS=4 python3 -B h2frames.py cases_h2_gone.py
from h2frames import *
GOOD = [("wait", 0.15), settings(ack=True)]
CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B %U %b/%s"
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""
P = headers(1, method="POST", es=False)
G = headers(1)
bodies = {
  "noes": [P],
  "get": [G],
  "data": [P, data(1, b"x" * 100)],
  "datae": [P, data(1, b"x" * 100, es=True)],
  "big": [P, data(1, b"x" * 16000), data(1, b"x" * 4000, es=True)],
  "bignoes": [P, data(1, b"x" * 16000), data(1, b"x" * 4000)],
  "mid": [P, data(1, b"x" * 10000, es=True)],
  "trail": [P, data(1, b"x" * 100), headers(1, field("x-t", "v"))],
}
errors = {
  "proto": headers(2),
  "ackpay": frame(SETTINGS, ACK, 0, b"123456"),
  "rst": rst(1),
  "goaway": goaway(),
  "badstream": data(1, b"") + data(3, b"z"),
  "wu0": wu(0, 0),
  "rst-proto": rst(1) + headers(2),
  "rst-ackpay": rst(1) + frame(SETTINGS, ACK, 0, b"123456"),
  "rst-goaway": rst(1) + goaway(),
  "wustr-proto": wu(1, 0) + headers(2),
  "data-proto": data(1, b"q") + headers(2),
  "rst-data-proto": rst(1) + data(1, b"q") + headers(2),
  "over-proto": wu(1, 0x7fffffff) + headers(2),
}
CASES = [{"name": "%s-%s" % (b, e), "client": GOOD + [b"".join(bodies[b]) + errors[e], ("wait", 0.4)], "serve": [REQ, OK]}
         for b in bodies for e in errors]
