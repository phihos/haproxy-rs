#!/usr/bin/env python3
"""Runs one proxy with the callbacks traced by probe.lua or changing bodies with bodies.lua, sends the cases through
it and prints what the client, the server and the logs say. Run once per binary and diff the two outputs.

usage: drive.py BINARY probe|bodies [FILTER-ARGS] [case...]     cases: get post chunked h10 pipelined tcp
"""

import asyncio
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FE, TCP, SERVER, ECHO = 18471, 18473, 18472, 18474

CONFIG = """global
    tune.lua.bool-sample-conversion normal
    lua-load {script}
    nbthread 1
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
frontend fe
    bind 127.0.0.1:{fe}
    filter lua.{first} {args}
    default_backend be
    log stderr format raw local0
    log-format "LOG %ST %B %U %ts"
backend be
    filter lua.{second} {args}
    server s 127.0.0.1:{server}
listen tcp
    mode tcp
    bind 127.0.0.1:{tcp}
    filter lua.{first} {args}
    server s 127.0.0.1:{echo}
"""

CASES = {
    "get": [b"GET /a HTTP/1.1\r\nhost: x\r\n\r\n"],
    "post": [b"POST /b HTTP/1.1\r\nhost: x\r\ncontent-length: 8\r\n\r\nabcd", b"efgh"],
    "chunked": [b"GET /chunked HTTP/1.1\r\nhost: x\r\n\r\n"],
    "h10": [b"GET /a HTTP/1.0\r\n\r\n"],
    "pipelined": [b"GET /a HTTP/1.1\r\nhost: x\r\n\r\nGET /chunked HTTP/1.1\r\nhost: x\r\n\r\n"],
    "tcp": [b"abcdefgh", b"ijkl"],
}


async def serve(reader, writer, seen):
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            low = head.lower()
            body = b""
            if b"transfer-encoding: chunked" in low:
                body = await reader.readuntil(b"0\r\n\r\n")
            elif b"content-length:" in low:
                body = await reader.readexactly(int(low.split(b"content-length:")[1].split(b"\r\n")[0]))
            seen.append(repr(head + body))
            if b"/chunked" in head:
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                await asyncio.sleep(0.15)
                writer.write(b"6\r\n world\r\n0\r\nx-tr: 1\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello")
                await asyncio.sleep(0.15)
                writer.write(b" world")
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()


async def echo(reader, writer, seen):
    while data := await reader.read(65536):
        seen.append(repr(data))
        writer.write(b"reply:" + data)
    writer.close()


async def send(port, parts, half_close):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    for part in parts:
        writer.write(part)
        await asyncio.sleep(0.15)
    if half_close:
        writer.write_eof()
    got = b""
    try:
        while data := await asyncio.wait_for(reader.read(65536), 1.0):
            got += data
    except asyncio.TimeoutError:
        got += b"<open>"
    except ConnectionError:
        got += b"<reset>"
    writer.close()
    return got


async def main():
    binary, kind = os.path.abspath(sys.argv[1]), sys.argv[2]
    rest = sys.argv[3:]
    args = rest.pop(0) if rest and rest[0] not in CASES else ""
    first, second = ("A", "B") if kind == "probe" else ("m", "m")
    seen = []
    await asyncio.start_server(lambda r, w: serve(r, w, seen), "127.0.0.1", SERVER)
    await asyncio.start_server(lambda r, w: echo(r, w, seen), "127.0.0.1", ECHO)
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory, "h.cfg")
        config.write_text(CONFIG.format(script=HERE / f"{kind}.lua", fe=FE, tcp=TCP, server=SERVER, echo=ECHO,
                                        first=first, second=second, args=args))
        log = Path(directory, "log")
        # Appending: a log truncated under a running process fills up with NUL bytes.
        with log.open("ab") as out:
            proxy = subprocess.Popen([binary, "-db", "-f", config], stdout=out, stderr=out)
        await asyncio.sleep(0.5)
        at = 0
        for name in rest or CASES:
            port = TCP if name == "tcp" else FE
            print("=== ", name)
            print("client", await send(port, CASES[name], name == "tcp"))
            await asyncio.sleep(0.2)
            for line in seen:
                print("server", line)
            seen.clear()
            text = log.read_bytes()
            for line in text[at:].decode(errors="replace").splitlines():
                if "NOTICE" not in line and "WARNING" not in line:
                    print("log", line.split(") : ", 1)[-1])
            at = len(text)
        proxy.kill()
        proxy.wait()


if __name__ == "__main__":
    asyncio.run(main())
