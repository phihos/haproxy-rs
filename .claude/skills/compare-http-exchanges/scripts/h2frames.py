#!/usr/bin/env python3
"""Speak raw HTTP/2 to the reference haproxy and ours and diff the frames which
come back, what the server saw and what was logged.

    python3 -B h2frames.py CASES.py [name-substring ...]     SHOW=1 prints the reference's

CASES.py defines CASES, a list of dicts, and may define CONFIG. A case:
  name     shown on a difference
  client   a list of steps: bytes (sent), float (pause), "SHUT", "RESET", "CLOSE",
           "USR1" (soft stop),
           ("wait", seconds) reads until that long silent (also done at the end)
  serve    as in exchange.py: REQ, bytes, float, CLOSE
  config   lines appended to CONFIG
  preface  False: the case sends its own preface and settings
  listen   a whole configuration instead of CONFIG
  unordered  True: only which frames, requests and lines there are counts
  any_field_order  True: a Lua service's headers come in the order of a table
The frames are made with the helpers here (headers(), data(), settings()...);
a case file does `from h2frames import *`.
"""
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import Server, free_port, REF, OURS, REQ, CLOSE, OK  # noqa: E402

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, PRIORITY, RST, SETTINGS, PUSH, PING, GOAWAY, WU, CONT = range(10)
ES, ACK, EH, PADDED, PRIO = 1, 1, 4, 8, 0x20

CONFIG = """
global
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
listen li
    bind 127.0.0.1:{fe} proto h2
    server s1 127.0.0.1:{s1}
"""


def frame(ft, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ft, flags]) + struct.pack(">I", sid) + payload


def settings(*values, ack=False):
    return frame(SETTINGS, ACK if ack else 0, 0, b"".join(struct.pack(">HI", i, v) for i, v in values))


def hstr(b):
    assert len(b) < 127
    return bytes([len(b)]) + b


def field(name, value):
    """A literal field without indexing, without Huffman."""
    name, value = [x.encode() if isinstance(x, str) else x for x in (name, value)]
    out = b"\x00"
    for s in (name, value):
        n = len(s)
        if n < 127:
            out += bytes([n]) + s
        else:
            n -= 127
            out += b"\x7f"
            while n >= 128:
                out += bytes([n % 128 + 128])
                n //= 128
            out += bytes([n]) + s
    return out


def block(method="GET", path="/", extra=(), scheme="http", authority="h"):
    fields = [(":method", method), (":scheme", scheme), (":path", path), (":authority", authority)]
    return b"".join(field(n, v) for n, v in fields if v is not None) + b"".join(field(n, v) for n, v in extra)


def headers(sid, blk=None, es=True, eh=True, **kw):
    blk = block(**kw) if blk is None else blk
    return frame(HEADERS, (ES if es else 0) | (EH if eh else 0), sid, blk)


def data(sid, payload, es=False):
    return frame(DATA, ES if es else 0, sid, payload)


def rst(sid, code=8):
    return frame(RST, 0, sid, struct.pack(">I", code))


def wu(sid, inc):
    return frame(WU, 0, sid, struct.pack(">I", inc))


def ping(payload=b"12345678", ack=False):
    return frame(PING, ACK if ack else 0, 0, payload)


def goaway(last=0, code=0):
    return frame(GOAWAY, 0, 0, struct.pack(">II", last, code))


STATIC = [None, (b":authority", b""), (b":method", b"GET"), (b":method", b"POST"), (b":path", b"/"),
          (b":path", b"/index.html"), (b":scheme", b"http"), (b":scheme", b"https"), (b":status", b"200"),
          (b":status", b"204"), (b":status", b"206"), (b":status", b"304"), (b":status", b"400"),
          (b":status", b"404"), (b":status", b"500")] + [(n.encode(), b"") for n in (
              "accept-charset accept-encoding accept-language accept-ranges accept access-control-allow-origin "
              "age allow authorization cache-control content-disposition content-encoding content-language "
              "content-length content-location content-range content-type cookie date etag expect expires from "
              "host if-match if-modified-since if-none-match if-range if-unmodified-since last-modified link "
              "location max-forwards proxy-authenticate proxy-authorization range referer refresh retry-after "
              "server set-cookie strict-transport-security transfer-encoding user-agent vary via "
              "www-authenticate").split()]


def decode(blk):
    """The fields of a header block without table and Huffman, or the bytes."""
    out, i = [], 0

    def integer(prefix):
        nonlocal i
        mask = (1 << prefix) - 1
        value = blk[i] & mask
        i += 1
        if value == mask:
            shift = 0
            while True:
                b = blk[i]
                i += 1
                value += (b & 127) << shift
                shift += 7
                if b < 128:
                    break
        return value

    def string():
        nonlocal i
        huff = blk[i] & 0x80
        n = integer(7)
        s = blk[i:i + n]
        i += n
        return b"huff:" + s.hex().encode() if huff else s

    try:
        while i < len(blk):
            b = blk[i]
            if b & 0x80:
                out.append(STATIC[integer(7)])
                continue
            if b & 0xE0 == 0x20:
                out.append(("table-size", integer(5)))
                continue
            index = integer(6 if b & 0x40 else 4)
            name = STATIC[index][0] if index else string()
            out.append((name, string()))
    except (IndexError, TypeError):
        return blk.hex()
    text = ["%s=%s" % tuple(x.decode("latin-1") if isinstance(x, bytes) else x for x in f) for f in out]
    return " ".join(re.sub(r"^date=.*", "date=D", t) for t in text)


NAMES = "DATA HEADERS PRIORITY RST_STREAM SETTINGS PUSH_PROMISE PING GOAWAY WINDOW_UPDATE CONTINUATION".split()


def show(ft, flags, sid, payload):
    name = NAMES[ft] if ft < len(NAMES) else "type%d" % ft
    text = "%s sid=%d flags=%#x len=%d" % (name, sid, flags, len(payload))
    if ft == HEADERS or ft == CONT:
        # The times `mode haterm` reports.
        fields = decode(payload)
        plain = re.sub(r"time=\d+ us \(\d+ real\)|x-req=time=\d+ us", "time", fields)
        if plain != fields:
            text = re.sub(r" len=\d+", "", text)
        text += " " + plain
    elif ft == DATA:
        text += " " + (repr(payload) if len(payload) <= 60 else "%r.. sum=%d" % (payload[:20], sum(payload)))
    elif ft == SETTINGS:
        text += " " + " ".join("%d:%d" % struct.unpack(">HI", payload[k:k + 6]) for k in range(0, len(payload), 6))
    else:
        text += " " + payload.hex()
    return text


def frames(buf, join=False):
    """With `join`, a stream's DATA counts as one frame, listed last, and WINDOW_UPDATE not at all: both follow
    from the reads."""
    out, held = [], {}
    while len(buf) >= 9:
        n = int.from_bytes(buf[:3], "big")
        if len(buf) < 9 + n:
            break
        ft, flags, sid, payload = buf[3], buf[4], int.from_bytes(buf[5:9], "big"), buf[9:9 + n]
        buf = buf[9 + n:]
        if join and ft == DATA:
            before = held.get(sid, (0, b""))
            held[sid] = (before[0] | flags, before[1] + payload)
        elif not (join and ft == WU):
            out.append(show(ft, flags, sid, payload))
    out += [show(DATA, held[sid][0], sid, held[sid][1]) for sid in sorted(held)]
    if buf:
        out.append("trailing " + repr(buf[:80]))
    return out


def client(port, case, proc):
    conn = socket.create_connection(("127.0.0.1", port), timeout=5)
    got, events = b"", []
    steps = list(case["client"])
    if case.get("preface", True):
        steps.insert(0, PREFACE + settings())
    closed = False

    def read(quiet):
        nonlocal got, closed
        # The pause is kept after the end: whether the next write still
        # succeeds goes by whether the proxy's reset has arrived.
        if closed:
            time.sleep(quiet)
            return
        end = time.time() + 8
        while not closed and time.time() < end:
            conn.settimeout(quiet)
            try:
                part = conn.recv(65536)
            except socket.timeout:
                return
            except OSError as e:
                events.append("error " + type(e).__name__)
                closed = True
                time.sleep(quiet)
                return
            if not part:
                events.append("eof")
                closed = True
                time.sleep(quiet)
                return
            got += part

    for step in steps:
        try:
            if isinstance(step, bytes):
                conn.sendall(step)
            elif isinstance(step, float):
                time.sleep(step)
            elif step == "SHUT":
                conn.shutdown(socket.SHUT_WR)
            elif step == "CLOSE":
                conn.close()
                closed = True
            elif step == "USR1":
                proc.send_signal(signal.SIGUSR1)
            elif step == "RESET":
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                closed = True
            else:
                read(step[1])
        except OSError as e:
            events.append("send failed " + type(e).__name__)
    read(case.get("quiet", 0.5))
    if not closed:
        conn.close()
    return frames(got, case.get("join_data", False)) + events


def normal(line):
    line = re.sub(r"\(\d+\) : ", "(P) : ", line)
    # Each process chooses its own for an extended CONNECT.
    line = re.sub(r"sec-websocket-key: [^\\]+", "sec-websocket-key: K", line)
    line = re.sub(r"\d+\.\d+\.\d+\.\d+:\d+", "IP", line)
    line = re.sub(r"\[\d\d/\w\w\w/\d{4}:[\d:.]+\]", "[D]", line)
    line = re.sub(r"(-?\d+/){3,}[+-]?\d+", "T", line)
    line = re.sub(r"-?\b\d+/-?\d+/-?\d+/-?\d+/\+?\d+\b", "T", line)
    return line


def run(binary, case, config):
    server = Server(case.get("serve", [REQ, OK]))
    fe = free_port()
    text = (case.get("listen", config) + case.get("config", "") + "\n").replace("{fe}", str(fe)).replace(
        "{s1}", str(server.port)).replace("{dead}", str(free_port()))
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as f, tempfile.TemporaryFile() as log:
        f.write(text)
        f.flush()
        proc = subprocess.Popen([binary, "-db", "-f", f.name], stdout=log, stderr=log)
        try:
            for _ in range(200):
                try:
                    socket.create_connection(("127.0.0.1", fe), timeout=1).close()
                    break
                except OSError:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.02)
            time.sleep(0.05)
            out = client(fe, case, proc) if proc.poll() is None else ["did not start"]
            time.sleep(case.get("after", 0.1))
            status = proc.poll()
        finally:
            proc.terminate()
            proc.wait()
            server.sock.close()
        log.seek(0)
        logged = [normal(x) for x in log.read().decode("latin-1").replace(f.name, "CFG").splitlines()]
    seen = [normal(repr(x)) for x in server.seen]
    if case.get("any_field_order"):
        out = [" ".join(x.split()[:4] + sorted(x.split()[4:])) if x.startswith("HEADERS") else x for x in out]
    if case.get("unordered"):
        out, seen, logged = sorted(out), sorted(seen), sorted(logged)
    if status is not None:
        out.append("exited %d" % status)
    return ["client " + x for x in out] + ["server " + x for x in seen] + ["log " + x for x in logged
                                                 # stdout and stderr interleave as they like
                                                 if not x.startswith(("[NOTICE]", "[WARNING]  (P) : [/", "Proxy "))]


def main():
    name_space = {}
    path = sys.argv[1]
    name_space["__file__"] = os.path.abspath(path)
    exec(compile(open(path).read(), path, "exec"), name_space)
    cases = [c for c in name_space["CASES"]
             if len(sys.argv) < 3 or any(a in c["name"] for a in sys.argv[2:])]
    config = name_space.get("CONFIG", CONFIG)
    binaries = [REF] if os.environ.get("SHOW") else [REF, OURS]
    different = 0
    sample = {"cases": [], "reached": [], "differ": [], "crashed": []}
    # `JOBS=10` runs that many cases at once, for files whose cases mostly wait.
    jobs = int(os.environ.get("JOBS", "1"))
    with ThreadPoolExecutor(2 * jobs) as pool, ThreadPoolExecutor(jobs) as runners:
        def both(case):
            return case, list(pool.map(lambda b: run(b, case, config), binaries))

        for case, results in runners.map(both, cases):
            if not os.environ.get("SHOW"):
                sample["cases"].append(case["name"])
                # The point: the reference answered a stream or ended one.
                if any(x.startswith(("client HEADERS", "client RST", "client GOAWAY")) for x in results[0]):
                    sample["reached"].append(case["name"])
                if any(x.startswith("client exited -") for x in results[0]):
                    sample["crashed"].append(case["name"])
                if results[0] != results[1]:
                    sample["differ"].append(case["name"])
            if os.environ.get("SHOW"):
                print("=== " + case["name"], *results[0], sep="\n")
            elif results[0] != results[1]:
                different += 1
                import difflib
                print("=== " + case["name"])
                print("\n".join(list(difflib.unified_diff(*results, "reference", "ours", lineterm="", n=30))[2:]))
    print("%d cases, %d differ" % (len(cases), different))
    print("SAMPLE " + json.dumps(sample))
    sys.stdout.flush()
    os._exit(1 if different else 0)


if __name__ == "__main__":
    sys.modules.setdefault("h2frames", sys.modules["__main__"])
    main()
