#!/usr/bin/env python3
"""Every byte count of one request, as the log and `show stat` tell it, in both binaries.

usage: counters.py REFERENCE OURS [--protocols h1,h2,h3] [--filters F,..] [--shapes S,..] [--sizes N,..] [--all]

One proxy per case. A case is a filter, a request and response body of one size each (POST), and how it ends:
whole, the client resets or half-closes half-way, the server stops inside its response or answers before it has
the body, or the client stalls until `timeout client`. Printed are the cases which differ (all with --all):
`req.bytes_in req.bytes_out res.bytes_in res.bytes_out %U %B status state`, then the byte columns of `show stat`
of the frontend, the backend and the server. h2 is h2c; h3 comes through the reference as a gateway. What a case
which is cut short counts goes by timing in parts: run `counters.py REFERENCE REFERENCE` for what differs.
"""
import argparse
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILTERS = {
    "none": "",
    "upper": "filter lua.m upper",
    "three": "filter lua.m limit 3",
    "forward": "filter lua.m forward - both",
    "hold": "filter lua.m upper_hold",
    "append": "filter lua.m append",
    "set": "filter lua.m set",
    "probe": "filter lua.m limit 100 req",
    "comp": "filter compression\n compression direction both\n compression algo-req gzip\n compression algo-res gzip\n"
            " compression type-req text/plain\n compression type-res text/plain",
    "bwlim": "filter bwlim-in i default-limit 100m default-period 1s\n filter bwlim-out o default-limit 100m "
             "default-period 1s\n http-request set-bandwidth-limit i\n http-request set-bandwidth-limit o",
}
SHAPES = ["whole", "chunked", "creset", "chalf", "scut", "searly", "stall"]
SIZES = [0, 1000, 40000]
STAT = ["bin", "bout", "reqbout", "resbin", "resbout", "req_bytes_in", "req_bytes_out", "res_bytes_in",
        "res_bytes_out", "comp_in", "comp_out", "comp_byp"]
PEM = None


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return port


def read_request(conn, shape):
    data = b""
    while b"\r\n\r\n" not in data:
        got = conn.recv(65536)
        if not got:
            return False
        data += got
    head, _, body = data.partition(b"\r\n\r\n")
    if shape == "searly":
        return True
    lower = head.lower()
    if b"transfer-encoding: chunked" in lower:
        while not body.endswith(b"0\r\n\r\n"):
            got = conn.recv(65536)
            if not got:
                return False
            body = (body + got)[-16:]
    else:
        length = 0
        for line in lower.split(b"\r\n"):
            if line.startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        have = len(body)
        while have < length:
            got = conn.recv(65536)
            if not got:
                return False
            have += len(got)
    return True


def server(listener, size, shape):
    def one(conn):
        conn.settimeout(10)
        try:
            if not read_request(conn, shape):
                return
            body = b"r" * size
            head = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
            if shape == "chunked":
                out = head + b"transfer-encoding: chunked\r\n\r\n"
                if body:
                    out += b"%x\r\n%s\r\n" % (len(body), body)
                out += b"0\r\nx-t: 1\r\n\r\n"
            else:
                out = head + b"content-length: %d\r\n\r\n" % len(body) + body
            if shape == "scut":
                conn.sendall(out[:len(out) - len(body) // 2 - 1])
                time.sleep(0.3)
                return
            conn.sendall(out)
            if shape == "searly":
                time.sleep(0.5)
                return
            while conn.recv(65536):
                pass
        except OSError:
            pass
        finally:
            conn.close()

    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=one, args=(conn,), daemon=True).start()


def drain(conn, seconds=8):
    conn.settimeout(seconds)
    try:
        while conn.recv(65536):
            pass
    except OSError:
        pass


def request_head(size, shape):
    framing = b"transfer-encoding: chunked" if shape == "chunked" else b"content-length: %d" % size
    return b"POST / HTTP/1.1\r\nhost: h\r\ncontent-type: text/plain\r\naccept-encoding: gzip\r\n" + framing + b"\r\n\r\n"


def h1_client(port, size, shape):
    try:
        conn = socket.create_connection(("127.0.0.1", port), 5)
    except OSError:
        return
    body = b"q" * size
    try:
        if shape == "chunked":
            body = (b"%x\r\n%s\r\n" % (size, body) if size else b"") + b"0\r\n\r\n"
        if shape in ("creset", "chalf", "stall"):
            conn.sendall(request_head(size, shape) + body[:size // 2])
            time.sleep(0.4)
            if shape == "creset":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                return
            if shape == "chalf":
                conn.shutdown(socket.SHUT_WR)
        else:
            conn.sendall(request_head(size, shape) + body)
        answer(conn)
    except OSError:
        pass
    finally:
        conn.close()


def answer(conn):
    """Reads one response of HTTP/1 and leaves."""
    conn.settimeout(8)
    data = b""
    while b"\r\n\r\n" not in data:
        got = conn.recv(65536)
        if not got:
            return
        data += got
    head, _, body = data.partition(b"\r\n\r\n")
    head = head.lower()
    length = None
    for line in head.split(b"\r\n"):
        if line.startswith(b"content-length:"):
            length = int(line.split(b":")[1])
    have, tail = len(body), body[-16:]
    while True:
        if length is not None and have >= length:
            break
        if b"transfer-encoding: chunked" in head and tail.endswith(b"\r\n\r\n") and b"0\r\n" in tail:
            break
        got = conn.recv(65536)
        if not got:
            break
        have += len(got)
        tail = (tail + got)[-16:]
    time.sleep(0.05)


def frame(kind, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def literal(name, value):
    return b"\x00" + bytes([len(name)]) + name + bytes([len(value)]) + value


def h2_client(port, size, shape):
    try:
        conn = socket.create_connection(("127.0.0.1", port), 5)
    except OSError:
        return
    fields = [(b":method", b"POST"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"h"),
              (b"content-type", b"text/plain"), (b"accept-encoding", b"gzip")]
    if shape != "chunked":
        fields.append((b"content-length", b"%d" % size))
    head = b"".join(literal(n, v) for n, v in fields)
    cut = shape in ("creset", "chalf", "stall")
    left = b"q" * (size // 2 if cut else size)
    end = not cut
    windows = [65535, 65535]
    conn.settimeout(8)
    try:
        conn.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HI", 4, 1 << 24))
                     + frame(8, 0, 0, struct.pack(">I", 1 << 24))
                     + frame(1, 4 | (1 if size == 0 and not cut else 0), 1, head))
        sent_end = size == 0 and not cut
        data = b""
        left_at = time.monotonic() + 0.4 if shape in ("creset", "chalf") else None
        while True:
            while not sent_end:
                take = min(len(left), 16384, *windows)
                if take == 0 and left:
                    break
                part, left = left[:take], left[take:]
                last = end and not left
                if part or last:
                    conn.sendall(frame(0, 1 if last else 0, 1, part))
                    windows = [w - len(part) for w in windows]
                sent_end = last
                if not left:
                    break
            if left_at is not None:
                if time.monotonic() >= left_at:
                    if shape == "creset":
                        conn.sendall(frame(3, 0, 1, struct.pack(">I", 8)))
                        time.sleep(0.1)
                    return
                conn.settimeout(max(left_at - time.monotonic(), 0.01))
            try:
                got = conn.recv(65536)
            except TimeoutError:
                if left_at is not None:
                    continue
                return
            if not got:
                return
            data += got
            while len(data) >= 9:
                length = int.from_bytes(data[:3], "big")
                if len(data) < 9 + length:
                    break
                kind, flags, stream = data[3], data[4], int.from_bytes(data[5:9], "big")
                payload, data = data[9:9 + length], data[9 + length:]
                if kind == 4 and not flags & 1:
                    conn.sendall(frame(4, 1, 0))
                if kind == 8:
                    add = int.from_bytes(payload, "big")
                    windows[1 if stream else 0] += add
                if kind == 7 or (stream == 1 and (kind == 3 or (kind in (0, 1) and flags & 1))):
                    time.sleep(0.05)
                    return
    except OSError:
        pass
    finally:
        conn.close()


def stat(path):
    conn = socket.socket(socket.AF_UNIX)
    conn.connect(path)
    conn.sendall(b"show stat\n")
    out = b""
    while got := conn.recv(65536):
        out += got
    conn.close()
    lines = out.decode().splitlines()
    names = lines[0].lstrip("# ").split(",")
    rows = []
    for line in lines[1:]:
        values = dict(zip(names, line.split(",")))
        if values.get("pxname") == "l":
            rows.append(values["svname"][0] + ":" + " ".join(f"{n}={values[n]}" for n in STAT
                                                             if values.get(n) not in (None, "", "0")))
    return rows


def run(binary, reference, protocol, name, size, shape, directory):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    threading.Thread(target=server, args=(listener, size, shape), daemon=True).start()
    port = free_port()
    quic = free_port(socket.SOCK_DGRAM)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        sock = f"{tmp}/s"
        bind = {"h1": f"bind 127.0.0.1:{port}", "h2": f"bind 127.0.0.1:{port} proto h2",
                "h3": f"bind quic4@127.0.0.1:{quic} ssl crt {PEM} alpn h3"}[protocol]
        lines = FILTERS[name].replace("\n", "\n ")
        config = (
            f"global\n lua-load {HERE}/bodies.lua\n log stdout format raw daemon\n stats socket {sock}\n"
            "defaults\n mode http\n log global\n timeout client 2s\n timeout server 2s\n timeout connect 2s\n"
            ' log-format "L %[req.bytes_in] %[req.bytes_out] %[res.bytes_in] %[res.bytes_out] %U %B %ST %ts"\n'
            f"listen l\n {bind}\n {lines}\n server s 127.0.0.1:{listener.getsockname()[1]}\n"
        )
        Path(tmp, "c").write_text(config)
        processes = [subprocess.Popen([binary, "-db", "-f", f"{tmp}/c"], stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, cwd=tmp)]
        try:
            entry = port
            if protocol == "h3":
                entry = free_port()
                Path(tmp, "g").write_text(
                    "global\n expose-experimental-directives\n"
                    "defaults\n mode http\n timeout client 4s\n timeout server 4s\n timeout connect 2s\n"
                    f"listen g\n bind 127.0.0.1:{entry}\n server s quic4@127.0.0.1:{quic} ssl verify none alpn h3\n")
                processes.append(subprocess.Popen([reference, "-db", "-f", f"{tmp}/g"], stdout=subprocess.DEVNULL,
                                                  stderr=subprocess.DEVNULL, cwd=tmp))
            deadline = time.monotonic() + 5
            while not os.path.exists(sock):
                time.sleep(0.02)
                if processes[0].poll() is not None or time.monotonic() > deadline:
                    return "did not start"
            for _ in range(200):
                # Without connecting: that would be a session of its own.
                if any(line.split()[1].endswith(":%04X" % entry) and line.split()[3] == "0A"
                       for line in Path("/proc/net/tcp").read_text().splitlines()[1:]):
                    break
                time.sleep(0.02)
            if protocol == "h3" and processes[1].poll() is not None:
                return "the gateway did not start"
            {"h1": h1_client, "h2": h2_client, "h3": h1_client}[protocol](entry, size, shape)
            found = []
            os.set_blocking(processes[0].stdout.fileno(), False)
            out = b""
            deadline = time.monotonic() + 3.5
            while time.monotonic() < deadline and b"\nL " not in b"\n" + out:
                out += processes[0].stdout.read() or b""
                time.sleep(0.05)
            found += [l[2:] for l in out.decode(errors="replace").splitlines() if l.startswith("L ")] or ["no log"]
            found += stat(sock)
            return "\n    ".join(found)
        finally:
            for p in processes:
                p.kill()
                p.wait()
            listener.close()


def main():
    global PEM
    parser = argparse.ArgumentParser()
    parser.add_argument("reference")
    parser.add_argument("ours")
    parser.add_argument("--protocols", default="h1,h2,h3")
    parser.add_argument("--filters", default=",".join(FILTERS))
    parser.add_argument("--shapes", default=",".join(SHAPES))
    parser.add_argument("--sizes", default=",".join(map(str, SIZES)))
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    reference = os.path.abspath(args.reference)
    binaries = [reference, os.path.abspath(args.ours)]
    with tempfile.TemporaryDirectory(prefix="counters-") as directory:
        pem = Path(directory, "pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-subj", "/CN=h", "-days", "2", "-keyout", f"{directory}/key", "-out", f"{directory}/crt"],
                       check=True, capture_output=True)
        pem.write_text(Path(directory, "crt").read_text() + Path(directory, "key").read_text())
        PEM = str(pem)
        cases = [(p, f, int(n), s) for p in args.protocols.split(",") for f in args.filters.split(",")
                 for s in args.shapes.split(",") for n in args.sizes.split(",")]
        with ThreadPoolExecutor(2) as pool:
            jobs = [[pool.submit(run, b, reference, *case, directory) for b in binaries] for case in cases]
            differ = 0
            for case, (a, b) in zip(cases, jobs):
                a, b = a.result(), b.result()
                if a != b:
                    differ += 1
                if a != b or args.all:
                    print("%s %s %d %s" % case)
                    print("  C   ", a)
                    if a != b:
                        print("  ours", b)
    print(f"{differ} of {len(cases)} cases differ")


if __name__ == "__main__":
    main()
