#!/usr/bin/env python3
"""sizes.py BINARY OP SIDE FRAMING SIZES... : one request through `bodies.lua` for each size of the body.

OP is an operation of `bodies.lua` (`limit:3` passes an argument), SIDE `req` or `res`, FRAMING `cl`, `ch` or `chtr`
(chunked with a trailer). Prints per size the log's line (status, bytes, termination state) and how many lines the
proxy said, which counts the filter's calls. Where a filter passes a body in parts, what becomes of it goes by where
reads end: compare sizes around one buffer (15000 to 17000, in steps of 50) and its multiples, and run the reference
twice (`side.py`). Temporary files go where `TMPDIR` says."""
import sys, tempfile
from concurrent.futures import ThreadPoolExecutor

import random_filters as rf


def one(size):
    body = (b"abcdefgh " * (size // 9 + 1))[:size]

    def message(start, headers):
        if framing.startswith("ch"):
            trailer = b"x-t: 1\r\n" if framing == "chtr" else b""
            chunk = b"%x\r\n%s\r\n" % (len(body), body)
            return start + headers + b"transfer-encoding: chunked\r\n\r\n" + chunk + b"0\r\n" + trailer + b"\r\n"
        return start + headers + b"content-length: %d\r\n\r\n" % len(body) + body

    request = b"GET /a HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n"
    if side == "req":
        request = message(b"PUT /a HTTP/1.1\r\n", b"host: x\r\nconnection: close\r\n")
    response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
    if side == "res":
        response = message(b"HTTP/1.1 200 OK\r\n", b"")
    name, _, argument = op.partition(":")
    case = {"mode": "http", "script": "bodies", "args": "%s %s %s" % (name, argument or "-", side),
            "send": [request], "answer": [response], "bodies": True}
    with tempfile.TemporaryDirectory() as directory:
        out = rf.run(binary, case, directory)[0]
    return "%d %s %d" % (size, " ".join(line for line in out if line.startswith("LOG")), len(out))


if __name__ == "__main__":
    binary, op, side, framing = sys.argv[1:5]
    with ThreadPoolExecutor(2) as pool:
        for line in pool.map(one, [int(size) for size in sys.argv[5:]]):
            print(line, flush=True)
