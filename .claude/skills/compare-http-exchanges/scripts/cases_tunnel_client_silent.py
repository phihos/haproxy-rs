# A tunnel whose client says nothing for `timeout client`, which is the shorter
# one: only the client's direction ends, and what the server says afterwards
# still reaches the client.
#   exchange.py cases_tunnel_client_silent.py      (cases_h2b_tunnel_end.py: HTTP/2 servers)
from exchange import *  # noqa
CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    log-format "%ST %tsc %B/%U t=%[txn.timer.total,add(250),div(500)] te=%[term_events]"
    timeout client 1500ms
    timeout server 2500ms
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1}
"""
C = b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n"
OK200 = b"HTTP/1.1 200 OK\r\n\r\n"
CASES = [
 {"name": "late", "serve": [REQ, OK200, 2.3, b"pong", 0.2, CLOSE], "send": [C], "wait": 4},
 {"name": "read", "serve": [REQ, OK200, "read", b"pong", 0.2, CLOSE], "send": [C], "wait": 4},
 {"name": "never", "serve": [REQ, OK200, 6.0], "send": [C], "wait": 5},
 {"name": "late-sends", "serve": [REQ, OK200, 2.3, b"pong", 0.2, CLOSE], "send": [C, 0.5, b"ping"], "wait": 4},
 {"name": "tunnel", "config": "    timeout tunnel 1s", "serve": [REQ, OK200, 2.3, b"pong", CLOSE], "send": [C], "wait": 4},
 {"name": "equal", "config": "    timeout server 1500ms", "serve": [REQ, OK200, 2.3, b"pong", CLOSE], "send": [C], "wait": 4},
 {"name": "after-server", "serve": [REQ, OK200, 2.3, b"pong", 3.0, b"never"], "send": [C], "wait": 6},
 {"name": "sends-after", "serve": [REQ, OK200, 2.3, b"pong", "read", 0.2, CLOSE], "send": [C, 2.0, b"more", 0.5, b"evenmore"], "wait": 3},
]
