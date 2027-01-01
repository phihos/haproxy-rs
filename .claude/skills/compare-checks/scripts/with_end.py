#!/usr/bin/env python3
"""How a check's connection ends when the server's answer and the end of its side arrive together (one packet,
`TCP_CORK`), and when the end comes alone a moment later: reset or FIN, and the result in `show stat`.
    python3 -B with_end.py <reference haproxy> <ours>
C reads once when a read comes back short, so an end which has arrived with the answer is not read, and the
connection is reset."""
import os, socket, struct, subprocess, sys, tempfile, threading, time

HTTP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
CLOSE = b"HTTP/1.1 200 OK\r\n\r\nok"
CASES = {
    # name: (server line, backend lines, answer, the server waits for a request)
    "agent": ("agent-check agent-port {port} agent-inter 10s", "", b"up\n", False),
    "agent no newline": ("agent-check agent-port {port} agent-inter 10s", "", b"up", False),
    "tcp expect": ("check inter 10s", "  option tcp-check\n  tcp-check expect string ok\n", b"ok\n", False),
    "tcp expect other": ("check inter 10s", "  option tcp-check\n  tcp-check expect string no\n", b"ok\n", False),
    "tcp expect !": ("check inter 10s", "  option tcp-check\n  tcp-check expect ! string no\n", b"ok\n", False),
    "tcp expect rstring": ("check inter 10s", "  option tcp-check\n  tcp-check expect rstring ^o\n", b"ok", False),
    "tcp binary": ("check inter 10s", "  option tcp-check\n  tcp-check expect binary 6f6b\n", b"okok", False),
    "redis": ("check inter 10s", "  option redis-check\n", b"+PONG\r\n", True),
    "smtp": ("check inter 10s", "  option smtpchk\n", b"220 a\r\n", False),
    "http length": ("check inter 10s", "  option httpchk\n", HTTP, True),
    "http close": ("check inter 10s", "  option httpchk\n", CLOSE, True),
    "http body": ("check inter 10s", "  option httpchk\n  http-check expect string ok\n", HTTP, True),
    "http body other": ("check inter 10s", "  option httpchk\n  http-check expect string no\n", HTTP, True),
    "http close body": ("check inter 10s", "  option httpchk\n  http-check expect string ok\n", CLOSE, True),
}


def serve(listener, answer, waits, together, seen):
    conn, _ = listener.accept()
    conn.settimeout(3)
    got = b""
    try:
        if waits:
            got = conn.recv(65536)
        if together:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
        conn.sendall(answer)
        if not together:
            time.sleep(0.1)
        conn.shutdown(socket.SHUT_WR)
        while True:
            data = conn.recv(65536)
            if not data:
                # A FIN; a reset which follows it shows at the next look.
                time.sleep(0.1)
                error = conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                seen.append("reset" if error else "fin")
                break
    except ConnectionResetError:
        seen.append("reset")
    except OSError as error:
        seen.append(type(error).__name__)
    conn.close()


def run(binary, case, together, work):
    line, backend, answer, waits = CASES[case]
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    seen = []
    threading.Thread(target=serve, args=(listener, answer, waits, together, seen), daemon=True).start()
    with open(work + "/c.cfg", "w") as f:
        f.write(f"global\n  nbthread 1\n  stats socket {work}/sock\ndefaults\n  mode http\n  timeout connect 1s\n"
                f"  timeout client 1s\n  timeout server 1s\n  timeout check 500ms\nbackend b\n{backend}"
                f"  server s 127.0.0.1:{port} {line.format(port=port)}\n")
    proxy = subprocess.Popen([binary, "-db", "-f", work + "/c.cfg"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(work + "/sock")
            s.sendall(b"show stat b 4 -1\n")
            out = b""
            while data := s.recv(65536):
                out += data
        rows = out.decode().splitlines()
        row = dict(zip(rows[0][2:].split(","), rows[1].split(",")))
        state = [row[k] for k in ("status", "check_status", "last_chk", "agent_status", "last_agt")]
    finally:
        proxy.kill()
        proxy.wait()
        listener.close()
    return seen, state


def main():
    ref, ours = sys.argv[1:3]
    differ = 0
    with tempfile.TemporaryDirectory() as work:
        for case in CASES:
            for together in (True, False):
                a, b = run(ref, case, together, work), run(ours, case, together, work)
                differ += a != b
                print(f"{'same' if a == b else 'DIFF'} {case}, {'together' if together else 'end later'}: "
                      f"{a[0]} {a[1]}" + ("" if a == b else f"\n     ours {b[0]} {b[1]}"))
    print(f"{differ} differ")


main()
