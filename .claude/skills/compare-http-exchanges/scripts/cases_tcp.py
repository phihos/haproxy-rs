# TCP streams: half-close, resets, timeouts, big transfers, content rules; see
# SKILL.md.
import random
R = random.Random(7)
BIG = bytes(R.getrandbits(8) for _ in range(3_000_000))
HI = ("recv", 5)

CASES = [
 {"name": "echo", "client": [b"hello", ("recv", 5)], "server": [("recv", 5), b"world", CLOSE]},
 {"name": "server-first", "server": [b"banner\n"], "client": [("recv", 7), b"x", SHUT]},
 {"name": "client-shut-then-server-sends", "client": [b"ab", SHUT], "server": [("recv", 2), 0.3, b"late", 0.3, b"more", CLOSE]},
 {"name": "server-shut-then-client-sends", "client": [("recv", 3), 0.3, b"late", 0.3, b"more", CLOSE], "server": [b"abc", SHUT]},
 {"name": "client-shut-first-both", "client": [b"ab", SHUT], "server": [("recv", 2), 0.2, b"cd", SHUT]},
 {"name": "server-shut-first-both", "client": [("recv", 2), 0.3, b"cd", SHUT], "server": [b"ab", SHUT]},
 {"name": "client-shut-nothing", "client": [SHUT], "server": [0.3, b"x", CLOSE]},
 {"name": "client-shut-server-silent", "client": [b"q", SHUT], "server": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "server-shut-client-silent", "server": [SHUT], "client": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "client-shut-server-silent-fin", "config": "    timeout server-fin 500ms", "client": [b"q", SHUT], "server": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "server-shut-client-silent-fin", "config": "    timeout client-fin 500ms", "server": [SHUT], "client": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "client-fin-only-on-client", "config": "    timeout client-fin 500ms", "client": [b"q", SHUT], "server": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "server-fin-only-on-server", "config": "    timeout server-fin 500ms", "server": [SHUT], "client": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "fin-and-tunnel", "config": "    timeout tunnel 3s\n    timeout client-fin 500ms", "server": [SHUT], "client": [("recv", 1), 3.5], "wait": 4.0},
 {"name": "tunnel-idle", "config": "    timeout tunnel 700ms", "client": [b"a"], "server": [("recv", 1), b"b"], "wait": 3.0},
 {"name": "tunnel-half", "config": "    timeout tunnel 700ms", "client": [b"a", SHUT], "server": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "tunnel-half-serverfin", "config": "    timeout tunnel 2s\n    timeout server-fin 500ms", "client": [b"a", SHUT], "server": [("recv", 1), 3.5], "wait": 3.0},
 {"name": "idle-client-server", "client": [b"a"], "server": [("recv", 1), b"b"], "wait": 3.5},
 {"name": "client-timeout-shorter", "config": "    timeout client 700ms\n    timeout server 5s", "client": [b"a"], "wait": 3.0},
 {"name": "server-timeout-shorter", "config": "    timeout client 5s\n    timeout server 700ms", "client": [b"a"], "wait": 3.0},
 {"name": "client-timeout-server-keeps-sending", "config": "    timeout client 700ms\n    timeout server 5s", "server": [1.2, b"x", 0.3, b"y", CLOSE], "wait": 3.0},
 {"name": "server-keeps-client-alive", "config": "    timeout client 700ms\n    timeout server 700ms", "server": [0.4, b"1", 0.4, b"2", 0.4, b"3", 0.4, b"4", CLOSE], "wait": 3.0},
 {"name": "independent-streams", "config": "    option independent-streams\n    timeout client 700ms\n    timeout server 5s", "server": [0.4, b"1", 0.4, b"2", 0.4, b"3", 0.4, b"4", CLOSE], "wait": 3.0},
 {"name": "client-reset", "client": [b"abc", 0.3, RST], "server": [("recv", 3), b"ok"], "wait": 2.5},
 {"name": "client-reset-idle", "client": [0.3, RST], "wait": 2.5},
 {"name": "server-reset", "client": [b"abc"], "server": [("recv", 3), b"ok", 0.2, RST]},
 {"name": "server-reset-unread", "client": [b"abc"], "server": [0.3, RST]},
 {"name": "server-close-unread", "client": [b"abc", 0.5, b"def"], "server": [b"hi", 0.2, CLOSE]},
 {"name": "client-close-server-sends", "client": [b"abc", 0.3, CLOSE], "server": [("recv", 3), 0.6, b"1", 0.3, b"2", 0.3, b"3"]},
 {"name": "refused", "config": "    server dead 127.0.0.1:{dead}\n    balance roundrobin", "client": [b"abc"], "wait": 3.0},
 {"name": "no-server", "config": "frontend f2\n    bind 127.0.0.1:{dead}\n", "client": [b"abc"], "server": [CLOSE]},
 {"name": "big-up", "client": [BIG, SHUT], "server": [("recv", 3_000_000), b"done", CLOSE], "wait": 3.0},
 {"name": "big-down", "server": [BIG, SHUT], "client": [("recv", 3_000_000)], "wait": 3.0},
 {"name": "big-both", "client": [BIG[:600000], SHUT], "server": [BIG[:500000], SHUT], "wait": 3.0},
 {"name": "slow-server-reader", "client": [BIG, SHUT], "server": [("slow", 200000, 0.1)], "wait": 3.0},
 {"name": "slow-client-reader", "server": [BIG, SHUT], "client": [("slow", 200000, 0.1)], "wait": 3.0},
 {"name": "stuck-server", "config": "    timeout server 700ms", "client": [BIG], "server": [3.0], "wait": 3.0},
 {"name": "stuck-client", "config": "    timeout client 700ms", "server": [BIG], "client": [3.0], "wait": 3.0},
 {"name": "stuck-client-half", "config": "    timeout client-fin 500ms", "server": [BIG, SHUT], "client": [SHUT, 3.0], "wait": 3.0},
 {"name": "stuck-server-half", "config": "    timeout server-fin 500ms", "client": [BIG, SHUT], "server": [SHUT, 3.0], "wait": 3.0},
]
