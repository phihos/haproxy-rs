#!/usr/bin/env python3
"""Random query strings against the Prometheus exporter of two running processes.

usage: promex_compare.py <port of the reference> <port of ours> <seed> <cases>

Compares status, headers and the series with their labels; values are dropped, as counters and
times differ. Both need the same configuration with `http-request use-service
prometheus-exporter` on every path.
"""
import random
import re
import socket
import sys

PARTS = [b"%", b"&", b"=", b"#", b"-", b",", b"*", b"a", b"0", b"+", b"2", b"\x80", b"%00", b"%23", b"%3d",
         b"%26", b"%2c", b"%2d", b"%5f", b"scope", b"scope=", b"metrics=", b"extra-counters", b"no-maint",
         b"desc-labels", b"global", b"server", b"backend", b"frontend", b"listener", b"sticktable",
         b"resolver", b"haproxy_server_status", b"haproxy_process_nbthread", b"haproxy_backend_status"]


def get(port, uri, method, version):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as peer:
        peer.sendall(method + b" " + uri + b" HTTP/" + version + b"\r\nhost: a\r\nconnection: close\r\n\r\n")
        data = b""
        while chunk := peer.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    if b"chunked" in head and method != b"HEAD":
        rest, body = body, b""
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            size = int(size, 16)
            if not size:
                break
            body, rest = body + rest[:size], rest[size + 2:]
    if head.startswith(b"HTTP/1.1 200"):
        body = re.sub(rb"(?m)^([^#\n][^\n]*) \S+$", rb"\1", body)
        body = re.sub(rb'worker_id="[^"]*"', b"", body)
    return head, body


def query(rng):
    if rng.random() < 0.3:
        return b"/metrics?" + b"".join(rng.choice(PARTS) for _ in range(rng.randint(1, 9)))
    pairs = []
    for _ in range(rng.randint(0, 4)):
        pair = rng.choice(PARTS[19:])
        if rng.random() < 0.6:
            pair = rng.choice([b"scope=", b"metrics=", b"metrics=-"]) + rng.choice(PARTS)
        pairs.append(pair)
    return b"/metrics?" + rng.choice([b"&", b"&", b"&&", b"#"]).join(pairs)


def main():
    reference, ours, seed, cases = map(int, sys.argv[1:])
    rng, differ = random.Random(seed), 0
    for _ in range(cases):
        uri = query(rng)
        method = b"HEAD" if rng.random() < 0.1 else b"GET"
        version = b"1.0" if rng.random() < 0.1 else b"1.1"
        a, b = get(reference, uri, method, version), get(ours, uri, method, version)
        if a != b:
            differ += 1
            if differ < 5:
                lines = [x[1].split(b"\n") for x in (a, b)]
                print(method, version, uri, a[0].split(b"\r\n")[0], b[0].split(b"\r\n")[0],
                      [x for x in lines[0] if x not in lines[1]][:3], [x for x in lines[1] if x not in lines[0]][:3])
    print(f"seed {seed}: {differ} of {cases} differ")


if __name__ == "__main__":
    main()
