#!/usr/bin/env python3
"""One keyword each, set where a client, a server or the log shows it, mostly in
`defaults` so that a proxy has to inherit it: the same traffic through both.

    python3 -B settings_read.py <reference haproxy> <our haproxy> [case...]

It prints the cases that differ, and those in which the setting showed nothing
(the answer equals the one without the line), which prove nothing.
"""
import re
import socket
import sys
import threading
import time

from settings_act import Run

SEEN = []


def server():
    """Answers with the request it got as its body; `/slow` waits."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)

    def serve(connection):
        connection.settimeout(3)
        data = b""
        try:
            while True:
                while b"\r\n\r\n" not in data:
                    more = connection.recv(65536)
                    if not more:
                        return
                    data += more
                head, data = data.split(b"\r\n\r\n", 1)
                if b"/slow" in head:
                    time.sleep(1.5)
                body = re.sub(rb"127\.0\.0\.1:\d+", b"ADDR", head)
                if b"/big" in head:
                    body = b"0123456789" * 200
                connection.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: %d\r\nx-server: s\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass
        finally:
            connection.close()

    def accept():
        while True:
            connection, _ = listener.accept()
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return listener.getsockname()[1]


def ask(port, path="/", headers=(), version="1.1"):
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    lines = [f"GET {path} HTTP/{version}", "host: a", *headers, "connection: close"]
    out = b""
    try:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        while data := s.recv(65536):
            out += data
    except OSError as error:
        out += type(error).__name__.encode()
    s.close()
    out = re.sub(rb"127\.0\.0\.1:\d+", b"ADDR", out)
    out = re.sub(rb"(127\.0\.0\.1 127\.0\.0\.1) \d+ \d+", rb"\1 PORTS", out)
    out = re.sub(rb"(?i)date: [^\r]*\r\n", b"", out)
    return out


# name: (global line, defaults line, frontend line, backend line, request)
CASES = {
    "compression algo": ("", "compression algo gzip\n compression type text/plain", "", "", {"headers": ["accept-encoding: gzip"], "path": "/big"}),
    "balance hash": ("", "balance hash req.hdr(x)", "", "server t 127.0.0.1:{dead}", {"headers": ["x: 7"]}),
    "http-send-name-header": ("", "http-send-name-header x-name", "", "", {}),
    "option forwardfor": ("", "option forwardfor header x-fwd if-none", "", "", {}),
    "option originalto": ("", "option originalto", "", "", {}),
    "unique-id-format": ("", "unique-id-format fixed\n unique-id-header x-id", "", "", {}),
    "errorloc503": ("", "errorloc503 http://elsewhere/", "", "http-request deny deny_status 503", {}),
    "http-error": ("", "http-error status 503 content-type text/x lf-string %[path]", "", "http-request deny deny_status 503", {}),
    "timeout server": ("", "timeout server 500ms", "", "", {"path": "/slow"}),
    "monitor-uri": ("", "monitor-uri /alive", "", "", {"path": "/alive"}),
    "cookie": ("", "cookie SRV insert indirect", "", "server-template c 1 127.0.0.1:{dead} disabled", {}),
    "option httpclose": ("", "option httpclose", "", "", {}),
    "option http-server-close": ("", "option http-server-close", "", "", {"version": "1.0", "headers": ["connection: keep-alive"]}),
    "tune.http.maxhdr": ("tune.http.maxhdr 5", "", "", "", {"headers": [f"h{i}: 1" for i in range(8)]}),
    "tune.bufsize": ("tune.bufsize 8192\n tune.maxrewrite 1024", "", "", "", {"headers": ["x: " + "a" * 7600]}),
    "h1-case-adjust": ("h1-case-adjust x-server X-SeRvEr", "option h1-case-adjust-bogus-client", "", "", {}),
    "option http-restrict-req-hdr-names": ("", "option http-restrict-req-hdr-names delete", "", "", {"headers": ["a_b: 1"]}),
    "option forwarded": ("", "option forwarded proto for", "", "", {}),
    "server-state / default-server": ("", "default-server send-proxy", "", "", {}),
    "http-response set-header (named defaults)": ("", "http-response set-header x-added yes", "", "", {}),
    "option accept-unsafe-violations-in-http-request": ("", "option accept-unsafe-violations-in-http-request", "", "", {"headers": ["bad name: 1"]}),
    "retries": ("", "retries 1\n option redispatch\n balance first", "", "server t 127.0.0.1:{dead}", {}),
}


def run(exe, name, without, target):
    glob_line, default, front, back, request = CASES[name]
    if without:
        glob_line = default = front = ""
    config = (
        f"global\n {glob_line}\ndefaults d\n mode http\n timeout client 2s\n timeout connect 1s\n"
        f" {'' if 'timeout server' in default else 'timeout server 2s'}\n {default}\n"
        f"frontend f from d\n bind 127.0.0.1:{{f}}\n {front}\n default_backend b\n"
        f"backend b from d\n {back}\n server s 127.0.0.1:{target}\n"
    )
    process = Run(exe, config)
    try:
        answers = []
        for _ in range(2):
            answers.append(ask(process.ports["f"], **request))
    except OSError as error:
        answers = [type(error).__name__]
    said = process.stop()[0]
    return answers, said


def main():
    import os

    reference, ours, *names = sys.argv[1:]
    target = server()
    differ = mute = 0
    for name in names or CASES:
        seen = [run(os.path.abspath(exe), name, False, target) for exe in (reference, ours)]
        if seen[0] != seen[1]:
            differ += 1
            print(f"== {name}\n  reference: {str(seen[0])[:600]}\n  ours:      {str(seen[1])[:600]}")
        elif seen[0] == run(os.path.abspath(reference), name, True, target):
            mute += 1
            print(f"-- {name}: shows nothing: {str(seen[0])[:300]}")
    print(f"# {len(names or CASES)} cases, {differ} differ, {mute} show nothing")


if __name__ == "__main__":
    main()
