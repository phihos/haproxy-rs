#!/usr/bin/env python3
"""Hostile peers of reverse HTTP: what each way of behaving costs.

    python3 -B rhttp_hostile.py BINARY SECONDS [MODE...]

The `attach-*` modes connect to a frontend with `attach-srv`, many at a time;
the `dial-*` modes are the server a `bind rhttp@` line connects to. For each:
connections made, memory at a third of the time and at its end, processor time,
and whether the proxy still answers. A mode's memory should stop growing.
"""
import asyncio
import os
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from exchange import free_port  # noqa: E402

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", sid) + payload


SETTINGS, ACK = frame(4, 0, 0), frame(4, 1, 0)
HEADERS = frame(1, 5, 1, b"\x82\x86\x84\x41\x03abc")
HUGE = struct.pack(">I", 0xFFFFFF)[1:] + b"\x04\x00\x00\x00\x00\x00" + bytes(60000)
# What is sent on attaching, and for how long the connection is then held.
ATTACH = {
    "attach-wrong": (b"GET / HTTP/1.1\r\n\r\n", 0),
    "attach-nothing": (b"", 30),
    "attach-preface": (PREFACE, 30),
    "attach-early": (PREFACE + HEADERS, 30),
    "attach-close": (b"", 0),
    "attach-gone": (PREFACE + SETTINGS, 0),
    "attach-names": (PREFACE + SETTINGS + ACK, 0.2),
    "attach-held": (PREFACE + SETTINGS + ACK, 30),
    "attach-goaway": (PREFACE + SETTINGS + ACK + frame(7, 0, 0, bytes(8)), 30),
    "attach-junk": (PREFACE + SETTINGS + ACK + os.urandom(2000), 30),
    "attach-huge": (PREFACE + HUGE, 30),
}
# What the dialled server says, and for how long it then holds on; None: nothing
# listens.
DIAL = {
    "dial-refused": None,
    "dial-close": (b"", 0),
    "dial-silent": (b"", 30),
    "dial-settings-close": (SETTINGS, 0),
    "dial-settings": (SETTINGS, 30),
    "dial-goaway": (SETTINGS + frame(7, 0, 0, bytes(8)), 30),
    "dial-early": (HEADERS, 30),
    "dial-part": (SETTINGS[:5], 30),
    "dial-pings": (frame(6, 0, 0, bytes(8)) * 1000, 30),
    "dial-junk": (os.urandom(3000), 30),
    "dial-huge": (HUGE, 30),
    "dial-requests": (SETTINGS + b"".join(frame(1, 5, 2 * n + 1, HEADERS[9:]) for n in range(200)), 30),
}


def config(mode, listen, other):
    text = """global
    expose-experimental-directives
    maxconn 2000
defaults
    mode http
    timeout connect 500ms
    timeout client 2s
    timeout server 2s
"""
    if mode.startswith("attach"):
        return text + f"""frontend pub
    bind 127.0.0.1:{other}
    default_backend r
backend r
    server dev rhttp@ pool-conn-name hdr(x-name)
frontend priv
    bind 127.0.0.1:{listen} proto h2
    tcp-request session attach-srv r/dev name src_port
"""
    return text + f"""frontend fe
    bind rhttp@b/s nbconn 50
    default_backend none
frontend pub
    bind 127.0.0.1:{other}
    default_backend none
backend b
    server s 127.0.0.1:{listen} proto h2
backend none
"""


def rss(pid):
    with open(f"/proc/{pid}/status") as f:
        return next(int(line.split()[1]) for line in f if line.startswith("VmRSS"))


def cpu(pid):
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


async def behave(reader, writer, said, hold, count):
    count[0] += 1
    try:
        writer.write(said)
        await writer.drain()
        end = time.monotonic() + hold
        while time.monotonic() < end:
            data = await asyncio.wait_for(reader.read(65536), end - time.monotonic())
            if not data:
                break
    except (OSError, asyncio.TimeoutError):
        pass
    writer.close()


async def run(binary, mode, seconds):
    listen, other = free_port(), free_port()
    count = [0]
    server = None
    if mode.startswith("dial") and DIAL[mode] is not None:
        server = await asyncio.start_server(
            lambda r, w: behave(r, w, *DIAL[mode], count), "127.0.0.1", listen, backlog=256)
    with tempfile.NamedTemporaryFile("w", suffix=".cfg") as cfg:
        cfg.write(config(mode, listen, other))
        cfg.flush()
        proxy = subprocess.Popen(["timeout", str(seconds + 20), binary, "-db", "-q", "-f", cfg.name],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        await asyncio.sleep(0.3)
        with open(f"/proc/{proxy.pid}/task/{proxy.pid}/children") as f:
            pid = int(f.read().split()[0])
        start = time.monotonic()
        stop = start + seconds

        async def attacker():
            while time.monotonic() < stop:
                try:
                    r, w = await asyncio.open_connection("127.0.0.1", listen)
                except OSError:
                    await asyncio.sleep(0.05)
                    continue
                await behave(r, w, *ATTACH[mode], count)
                await asyncio.sleep(0.005)

        tasks = [asyncio.create_task(attacker()) for _ in range(200)] if mode in ATTACH else []
        await asyncio.sleep(seconds / 3)
        early = rss(pid)
        await asyncio.sleep(stop - time.monotonic())
        late, used = rss(pid), cpu(pid)
        for task in tasks:
            task.cancel()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", other)
            w.write(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
            alive = (await asyncio.wait_for(r.readline(), 5)).decode().strip()[9:12]
            w.close()
        except (OSError, asyncio.TimeoutError) as e:
            alive = type(e).__name__
        proxy.terminate()
        proxy.wait()
    if server:
        server.close()
    print(f"{mode:20} connections {count[0]:6}  VmRSS {early:6} -> {late:6} kB  cpu {used:5.2f}s  then {alive}",
          flush=True)


def main():
    binary, seconds = os.path.abspath(sys.argv[1]), float(sys.argv[2])
    for mode in sys.argv[3:] or [*ATTACH, *DIAL]:
        asyncio.run(run(binary, mode, seconds))


if __name__ == "__main__":
    main()
