# The address headers for connections which announce another one (PROXY
# protocol).
CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    server s1 127.0.0.1:{s1}
    option forwardfor
    option originalto
    log 127.0.0.1:9 local0
"""
G = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n"
CASES = []
for n, line in [
    ("v4", b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 80\r\n"), ("v4-loop", b"PROXY TCP4 127.0.0.1 127.0.0.1 1 2\r\n"),
    ("v6", b"PROXY TCP6 2001:db8::1 2001:db8::2 1234 80\r\n"), ("mapped", b"PROXY TCP6 ::ffff:192.0.2.1 ::ffff:198.51.100.2 1234 80\r\n"),
    ("unknown", b"PROXY UNKNOWN\r\n"),
    ("v2-v4", b"\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xc0\x00\x02\x07\xc6\x33\x64\x08\x04\xd2\x00\x50"),
    ("v2-local", b"\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00"),
    ("v2-unix", b"\r\n\r\n\x00\r\nQUIT\n\x21\x31\x00\xd8" + b"/a".ljust(108, b"\0") + b"/b".ljust(108, b"\0")),
]:
    for e, opt in [("", ""), ("-except", "    option forwardfor except 192.0.2.0/24\n    option originalto except 2001:db8::/32\n")]:
        CASES.append(dict(name="proxy-" + n + e, config="    bind 127.0.0.1:{fe} accept-proxy\n" + opt, send=[line + G]))
