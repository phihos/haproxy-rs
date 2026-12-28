# Tunnels which the server ends with END_STREAM while the client stays: what
# the client gets, what the server is told and which timeout ends the rest.
#   h2backend.py cases_h2b_tunnel_end.py
from h2backend import *

CONFIG = """
global
    nbthread 1
    log stdout format raw daemon
defaults
    mode http
    log global
    option dontlognull
    log-format "%ST %tsc %B/%U t=%[txn.timer.total,add(250),div(500)] te=%[term_events]"
    timeout client 1500ms
    timeout server 2500ms
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{s1} proto h2
"""

CONNECT = b"CONNECT a:80 HTTP/1.1\r\nHost: a:80\r\n\r\n"
WS = (b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
      b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")

OPEN = [REQ, r(200)]
ENDS = {
    "es": [d(b"", es=True)],
    "es-data": [d(b"bye", es=True)],
    "es-trailers": [trailers()],
    "es-rst0": [both(d(b"", es=True), rs(0))],
    "es-rst8": [d(b"", es=True), 0.1, rs(8)],
    "es-close": [d(b"", es=True), 0.1, CLOSE],
    "es-goaway": [d(b"", es=True), 0.1, ga(0)],
    "es-after-data": [("read", DATA), d(b"pong", es=False), 0.1, d(b"", es=True)],
}
CLIENTS = {
    "quiet": [("wait", 3.5)],
    "sends": [("wait", 0.4), b"ping", ("wait", 0.3), b"more", ("wait", 3.0)],
    "shuts": [("wait", 0.4), b"ping", ("wait", 0.3), "SHUT", ("wait", 3.0)],
    "trickles": [("wait", 0.3)] + [x for _ in range(8) for x in (b"x", 0.45)] + [("wait", 2.0)],
    "big": [("wait", 0.4), b"u" * 200000, ("wait", 3.5)],
}
TUNNELS = {"connect": (CONNECT, ()), "ws": (WS, ((8, 1),))}
CONFIGS = {
    "": "",
    "tunnel": "    timeout tunnel 1s\n",
    "client-fin": "    timeout client-fin 700ms\n    timeout server-fin 1800ms\n",
    "server-fin": "    timeout server-fin 700ms\n",
    "independent": "    option independent-streams\n",
}

CASES = []
for tunnel, (head, values) in TUNNELS.items():
    for end, serve in ENDS.items():
        for client, script in CLIENTS.items():
            for cname, config in CONFIGS.items():
                # The timeouts matter to the plain ends; the other ends once.
                if cname and (end not in ("es", "es-data") or client == "big"):
                    continue
                if tunnel == "ws" and (cname or end in ("es-goaway", "es-rst8")):
                    continue
                CASES.append({
                    "name": "%s %s %s %s" % (tunnel, end, client, cname),
                    # Stays: what the server is told is all of it.
                    "serve": [OPEN + [0.1] + serve + [2.8]],
                    "clients": [[head] + script],
                    "settings": values,
                    "config": config,
                    "after": 0.3,
                })
