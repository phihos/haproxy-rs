# Retries, half-closes and timeouts before there is a server; see SKILL.md.
CONFIG = """
global
    nbthread 1
defaults
    mode tcp
    timeout client 5s
    timeout server 5s
    timeout connect 3s
    retries 3
listen li
    bind 127.0.0.1:{fe}
    server s1 127.0.0.1:{dead}
"""
CASES = [
 {"name": "refused-idle", "client": [], "wait": 6.0},
 {"name": "refused-shut-nodata", "client": [SHUT], "wait": 6.0},
 {"name": "refused-shut-later", "client": [1.5, SHUT], "wait": 6.0},
 {"name": "refused-data", "client": [b"abc"], "wait": 6.0},
 {"name": "refused-data-shut", "client": [b"abc", SHUT], "wait": 6.0},
 {"name": "refused-reset", "client": [b"abc", 0.5, RST], "wait": 6.0},
 {"name": "refused-client-timeout", "config": "    timeout client 500ms\n", "client": [], "wait": 6.0},
 {"name": "refused-connect-short", "config": "    timeout connect 200ms\n", "client": [b"a"], "wait": 6.0},
 {"name": "refused-0-retries", "config": "    retries 0\n", "client": [b"a"], "wait": 6.0},
 {"name": "hs-timeout", "config": "    bind 127.0.0.1:{dead} accept-proxy\n    timeout client-hs 700ms\n", "client": [], "port": "dead", "wait": 6.0},
 {"name": "hs-timeout-client", "config": "    bind 127.0.0.1:{dead} accept-proxy\n    timeout client 900ms\n", "client": [], "port": "dead", "wait": 6.0},
]
