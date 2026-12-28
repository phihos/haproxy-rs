#!/usr/bin/env python3
"""Whether a proxy with a script's filter comes to rest once the peers are gone: HTTP/1 (plain, and with TLS as h1s), HTTP/2 and mode tcp on 4
threads, clients and servers which complete, abort, half-close, stall or never read, timeouts of 1 s. After each round
it prints the CPU time used while nothing is left to do, the streams `show sess` still has and VmRSS. Run it on ours.

usage: load.py BINARY "OP [ARG] [DIR]" [--rounds 3] [--clients 100] [--sizes 0,2000,40000,200000]
       [--protocols h1,h1s,h2,tcp] [--client-ends ..] [--server-ends ..] [--keep]     ops: those of bodies.lua
`busy`, `held` or `grew` in the last line says what did not come to rest; --keep prints where the files are left.
"""
import argparse
import asyncio
import logging
import os
import random
import resource
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENDS = ["complete", "abort", "half", "stall", "noread"]

TCP_PAYLOAD = """
function F:tcp_payload(txn, chn)
  local d = chn:is_resp() and "res" or "req"
  local side = chn:is_resp() and 2 or 1
  if self.dir ~= "both" and self.dir ~= d then return end
  local n = chn:input()
  if self.op == "upper" then local b = chn:data(0, n); if b then chn:set(b:upper(), 0, #b) end
  elseif self.op == "append" then chn:append("<END>")
  elseif self.op == "prepend" then if self.calls[side]==0 then chn:prepend("<BEG>") end
  elseif self.op == "insert" then if n > 2 and self.calls[side]==0 then chn:insert("|", 2) end
  elseif self.op == "set" then local b = chn:data(1,3); if b then chn:set("XYZW", 1, 3) end
  elseif self.op == "remove" then chn:remove(0, 2 <= n and 2 or n)
  elseif self.op == "send" then if n>0 and self.calls[side]==0 then chn:send("[sent]") end
  elseif self.op == "forward" then chn:forward(3); return 0
  elseif self.op == "limit" then self.calls[side]=self.calls[side]+1; return math.min(n, tonumber(self.arg))
  elseif self.op == "upper_hold" then if n < 1000 then return 0 end
  elseif self.op == "wait" then
    self.calls[side]=self.calls[side]+1
    if self.calls[side] < 3 then filter.wake_time(100); return 0 end
  elseif self.op == "mark" then if n>0 then chn:prepend("("); chn:append(")") end
  end
  self.calls[side]=self.calls[side]+1
end
core.register_filter("""

CONFIG = """global
    tune.lua.bool-sample-conversion normal
    lua-load {dir}/bodies.lua
    nbthread 4
    maxconn 2000
    stats socket {dir}/sock level admin
defaults
    mode http
    timeout client 1s
    timeout server 1s
    timeout connect 1s
    timeout queue 1s
frontend h1
    bind 127.0.0.1:{h1}
    filter lua.m {args}
    default_backend be
frontend h1s
    bind 127.0.0.1:{h1s} ssl crt {dir}/a.pem alpn http/1.1
    filter lua.m {args}
    default_backend be
frontend h2
    bind 127.0.0.1:{h2} proto h2
    filter lua.m {args}
    default_backend be
backend be
    filter lua.n {args}
    server s 127.0.0.1:{server}
listen tcp
    mode tcp
    bind 127.0.0.1:{tcp}
    filter lua.m {args}
    server s 127.0.0.1:{tserver}
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


TLS = ssl.create_default_context()
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE


def shut_down(writer):
    """Closes the client's side; over TLS without a close_notify, which asyncio cannot send alone."""
    if writer.can_write_eof():
        writer.write_eof()
        return
    sock = writer.get_extra_info("socket")
    if sock is not None and sock.fileno() >= 0:
        with socket.socket(fileno=os.dup(sock.fileno())) as copy:
            copy.shutdown(socket.SHUT_WR)


def abort(writer):
    sock = writer.get_extra_info("socket")
    if sock is not None and sock.fileno() >= 0:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    writer.transport.abort()


async def behave(end, writer, parts, drain):
    """Writes `parts` and ends as `end` says; `drain` reads what the peer sends."""
    if end == "noread":
        for part in parts:
            writer.write(part)
        await asyncio.sleep(2.5)
        return
    reading = asyncio.ensure_future(drain())
    try:
        if end == "complete":
            for part in parts:
                writer.write(part)
                await writer.drain()
            await asyncio.wait_for(reading, 4)
        elif end == "half":
            for part in parts:
                writer.write(part)
            if not writer.can_write_eof():
                await asyncio.sleep(0.05)
            shut_down(writer)
            await asyncio.wait_for(reading, 4)
        else:
            whole = b"".join(parts)
            writer.write(whole[:random.randrange(len(whole) + 1)])
            await asyncio.sleep(random.choice([0, 0.01, 0.1]) if end == "abort" else 2.5)
    finally:
        reading.cancel()


async def read_all(reader):
    while await reader.read(65536):
        pass


def chunks(body):
    out = []
    for at in range(0, len(body), 9000):
        piece = body[at:at + 9000]
        out.append(b"%x\r\n%s\r\n" % (len(piece), piece))
    return out


async def serve_http(reader, writer):
    """The request's path says how the server ends: /END/SIZE/FRAMING."""
    try:
        while True:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            path = head.split(b" ")[1].decode().split("/")
            end, size, framing = path[1], int(path[2]), path[3]
            low = head.lower()
            body = b"x" * size
            if framing == "cl":
                parts = [b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % size, body]
            else:
                parts = [b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n", *chunks(body), b"0\r\nx-t: 1\r\n\r\n"]

            async def request_body():
                if b"transfer-encoding: chunked" in low:
                    while True:
                        line = await reader.readline()
                        length = int(line.split(b";")[0], 16)
                        if length == 0:
                            while await reader.readline() not in (b"\r\n", b""):
                                pass
                            return
                        await reader.readexactly(length + 2)
                elif b"content-length:" in low:
                    await reader.readexactly(int(low.split(b"content-length:")[1].split(b"\r\n")[0]))

            if end == "complete":
                await asyncio.wait_for(request_body(), 5)
                for part in parts:
                    writer.write(part)
                await asyncio.wait_for(writer.drain(), 5)
                continue
            if end == "noread":
                for part in parts:
                    writer.write(part)
                await asyncio.sleep(2.5)
            elif end == "abort":
                whole = b"".join(parts)
                writer.write(whole[:random.randrange(len(whole) + 1)])
                await asyncio.sleep(random.choice([0, 0.01, 0.1]))
                abort(writer)
            elif end == "half":
                for part in parts:
                    writer.write(part)
                writer.write_eof()
                await asyncio.wait_for(read_all(reader), 4)
            else:
                whole = b"".join(parts)
                writer.write(whole[:random.randrange(len(whole) + 1)])
                await asyncio.sleep(2.5)
            break
    except Exception:
        pass
    writer.close()


async def serve_tcp(reader, writer):
    """The first line says how the server ends; what comes is echoed."""
    try:
        end = (await asyncio.wait_for(reader.readline(), 3)).split()[0].decode()
        if end == "complete":
            while data := await asyncio.wait_for(reader.read(65536), 3):
                writer.write(data)
                await writer.drain()
        elif end == "noread":
            writer.write(b"y" * 200000)
            await asyncio.sleep(2.5)
        elif end == "abort":
            writer.write(await asyncio.wait_for(reader.read(65536), 1))
            abort(writer)
        elif end == "half":
            writer.write(b"y" * 40000)
            writer.write_eof()
            await asyncio.wait_for(read_all(reader), 4)
        else:
            writer.write(await asyncio.wait_for(reader.read(100), 1))
            await asyncio.sleep(2.5)
    except Exception:
        pass
    writer.close()


def frame(ft, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ft, flags]) + struct.pack(">I", sid) + payload


def literal(name, value):
    def string(text):
        if len(text) < 127:
            return bytes([len(text)]) + text
        rest, out = len(text) - 127, [127]
        while rest >= 128:
            out.append(rest % 128 + 128)
            rest //= 128
        return bytes(out + [rest]) + text
    return b"\0" + string(name) + string(value)


async def h2_client(reader, writer, end, path, body):
    """One stream; flow control is followed for what is sent and given back for what is received."""
    windows = {0: 65535, 1: 65535}
    opened = asyncio.Event()
    done = asyncio.Event()

    async def receive():
        try:
            while True:
                head = await reader.readexactly(9)
                length, ft, flags = int.from_bytes(head[:3], "big"), head[3], head[4]
                sid = int.from_bytes(head[5:], "big") & 0x7FFFFFFF
                payload = await reader.readexactly(length)
                if ft == 4 and not flags & 1:
                    writer.write(frame(4, 1, 0))
                    for at in range(0, len(payload), 6):
                        key, value = struct.unpack(">HI", payload[at:at + 6])
                        if key == 4:
                            windows[1] += value - 65535
                elif ft == 8:
                    windows[sid] = windows.get(sid, 0) + int.from_bytes(payload, "big")
                elif ft == 0 and length:
                    update = struct.pack(">I", length)
                    writer.write(frame(8, 0, 0, update) + frame(8, 0, 1, update))
                opened.set()
                if ft in (0, 1) and flags & 1 and sid == 1 or ft in (3, 7):
                    done.set()
        except (asyncio.IncompleteReadError, ConnectionError):
            done.set()
            opened.set()

    block = b"".join(literal(n, v) for n, v in [(b":method", b"POST" if body else b"GET"), (b":scheme", b"http"),
                                                (b":path", path), (b":authority", b"x")])
    writer.write(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(1, 4 if body else 5, 1, block))
    receiving = asyncio.ensure_future(receive()) if end != "noread" else None
    limit = random.randrange(len(body) + 1) if end in ("abort", "stall") else len(body)

    async def send():
        at = 0
        while body and at < limit:
            take = min(16384, limit - at, windows[0], windows[1])
            if take <= 0:
                if end == "noread":
                    return
                await asyncio.sleep(0.005)
                continue
            windows[0] -= take
            windows[1] -= take
            last = at + take == len(body)
            writer.write(frame(0, 1 if last else 0, 1, body[at:at + take]))
            await writer.drain()
            at += take

    try:
        await asyncio.wait_for(send(), 3)
        if end == "complete":
            await asyncio.wait_for(done.wait(), 4)
        elif end == "half":
            writer.write_eof()
            await asyncio.wait_for(done.wait(), 4)
        elif end == "abort":
            await asyncio.sleep(random.choice([0, 0.01, 0.1]))
            if random.random() < 0.5:
                writer.write(frame(3, 0, 1, struct.pack(">I", 8)))
                await asyncio.sleep(0.05)
        else:
            await asyncio.sleep(2.5)
    finally:
        if receiving:
            receiving.cancel()


async def client(ports, opts, seen):
    protocol = random.choice(opts.protocols)
    end = random.choice(opts.client_ends)
    server_end = random.choice(opts.server_ends)
    size = random.choice(opts.sizes)
    framing = random.choice(["cl", "chunked"])
    path = b"/%s/%d/%s" % (server_end.encode(), random.choice(opts.sizes), framing.encode())
    body = b"a" * size
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", ports[protocol], ssl=TLS if protocol == "h1s" else None), 3)
    except Exception:
        seen["refused"] = seen.get("refused", 0) + 1
        return
    try:
        if protocol == "h2":
            await asyncio.wait_for(h2_client(reader, writer, end, path, body), 8)
        elif protocol in ("h1", "h1s"):
            method = b"POST" if size or framing == "chunked" else b"GET"
            head = b"%s %s HTTP/1.1\r\nhost: x\r\nconnection: close\r\n" % (method, path)
            if framing == "chunked":
                parts = [head + b"transfer-encoding: chunked\r\n\r\n", *chunks(body), b"0\r\nx-t: 1\r\n\r\n"]
            else:
                parts = [head + b"content-length: %d\r\n\r\n" % size, body]
            await asyncio.wait_for(behave(end, writer, parts, lambda: read_all(reader)), 8)
        else:
            await asyncio.wait_for(behave(end, writer, [server_end.encode() + b"\n", body], lambda: read_all(reader)), 8)
    except Exception:
        pass
    seen[protocol] = seen.get(protocol, 0) + 1
    # With a reset: a close waits behind what is still to be written, which the proxy may never read.
    abort(writer)


def cpu(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def rss(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS"):
            return int(line.split()[1])
    return 0


async def command(path, text):
    reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(path), 5)
    writer.write(text.encode() + b"\n")
    got = await asyncio.wait_for(reader.read(-1), 5)
    writer.close()
    return got.decode(errors="replace")


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("args")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--clients", type=int, default=100)
    parser.add_argument("--sizes", default="0,2000,40000,200000")
    parser.add_argument("--protocols", default="h1,h1s,h2,tcp")
    parser.add_argument("--client-ends", default=",".join(ENDS))
    parser.add_argument("--server-ends", default=",".join(ENDS))
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--keep", action="store_true")
    opts = parser.parse_args()
    random.seed(opts.seed)
    # Writes to a connection which the proxy has closed are part of the load.
    logging.getLogger("asyncio").setLevel(logging.CRITICAL)
    opts.sizes = [int(s) for s in opts.sizes.split(",")]
    opts.protocols, opts.client_ends, opts.server_ends = (
        s.split(",") for s in (opts.protocols, opts.client_ends, opts.server_ends))
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    directory = tempfile.mkdtemp(prefix="flt-load-")
    lua = (HERE / "bodies.lua").read_text().replace("core.register_filter(", TCP_PAYLOAD, 1)
    Path(directory, "bodies.lua").write_text(lua)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-subj", "/CN=x", "-days", "2", "-keyout", f"{directory}/a.key", "-out", f"{directory}/a.crt"],
                   check=True, capture_output=True)
    Path(directory, "a.pem").write_bytes(Path(directory, "a.crt").read_bytes() + Path(directory, "a.key").read_bytes())
    s1 = await asyncio.start_server(serve_http, "127.0.0.1", 0, backlog=512)
    s2 = await asyncio.start_server(serve_tcp, "127.0.0.1", 0, backlog=512)
    ports = {p: free_port() for p in ("h1", "h1s", "h2", "tcp")}
    config = Path(directory, "h.cfg")
    config.write_text(CONFIG.format(dir=directory, args=opts.args, server=s1.sockets[0].getsockname()[1],
                                    tserver=s2.sockets[0].getsockname()[1], **ports))
    with open(Path(directory, "log"), "ab") as out:
        proxy = subprocess.Popen([os.path.abspath(opts.binary), "-db", "-f", config], stdout=out, stderr=out)
    await asyncio.sleep(0.5)
    verdict, sizes = [], []
    try:
        for number in range(opts.rounds):
            seen = {}
            began, spent = time.monotonic(), cpu(proxy.pid)
            await asyncio.gather(*(client(ports, opts, seen) for _ in range(opts.clients)))
            took, spent = time.monotonic() - began, cpu(proxy.pid) - spent
            # The last timeouts: a stream may wait for one side and then for the other.
            await asyncio.sleep(4)
            before = cpu(proxy.pid)
            await asyncio.sleep(2)
            idle = cpu(proxy.pid) - before
            sessions = [line for line in (await command(f"{directory}/sock", "show sess")).splitlines()
                        if line.startswith("0x") and "fe=GLOBAL" not in line]
            sizes.append(rss(proxy.pid))
            print(f"round {number}: {took:.1f}s cpu={spent:.2f}s idle_cpu={idle:.2f}s streams={len(sessions)} "
                  f"rss={sizes[-1]}kB fds={len(os.listdir(f'/proc/{proxy.pid}/fd'))} {seen}", flush=True)
            for line in sessions[:3]:
                print("  ", line)
            if idle > 0.2:
                verdict.append("busy")
            if sessions:
                verdict.append("held")
        if len(sizes) > 2 and sizes[-1] > sizes[-3] + 20000:
            verdict.append("grew")
    finally:
        if proxy.poll() is not None:
            verdict.append(f"died({proxy.returncode})")
        proxy.kill()
        proxy.wait()
        if opts.keep:
            print("files:", directory)
        else:
            shutil.rmtree(directory)
    print(f"{opts.args!r}: {' '.join(sorted(set(verdict))) or 'at rest'}")


asyncio.run(main())
