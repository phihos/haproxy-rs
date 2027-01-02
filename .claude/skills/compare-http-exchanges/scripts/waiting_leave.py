#!/usr/bin/env python3
"""waiting_leave.py BINARY [N] [SEED]: N requests (default 20000) which are given up at some stage of
their wait, by the client or the server, by close, reset or half close; then descriptors and VmRSS of the
proxy beside what they were after the first 2000. One thread, 64 at once. Stages: a part of the head, the
whole request, a part of its body, a part of the response's head; `timeout server` (1 s) for a server
which stays silent. Says `kinds` counted and whether one request is answered at the end."""
import asyncio, os, random, resource, socket, struct, subprocess, sys, tempfile, shutil, collections

resource.setrlimit(resource.RLIMIT_NOFILE, (resource.getrlimit(resource.RLIMIT_NOFILE)[1],) * 2)
binary = sys.argv[1]
total = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
STAGES = ["head-part", "whole", "body-part", "response-part"]
WAYS = ["client-close", "client-reset", "client-half", "server-close", "server-reset", "server-silent"]
seen = collections.Counter()


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def reset(writer):
    writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    writer.close()


async def serve(reader, writer):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
        words = head.split(b" ")[1].split(b"/")
        stage, way = words[1].decode(), words[2].decode() if len(words) > 2 else ""
        if way == "ok":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        if way.startswith("server-"):
            if stage == "response-part":
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Le")
                await writer.drain()
            await asyncio.sleep(0.01)
            if way == "server-close":
                writer.close()
                return
            if way == "server-reset":
                reset(writer)
                return
        elif stage == "response-part":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Le")
        # Until the proxy gives the connection up.
        while await reader.read(65536):
            pass
    except (OSError, asyncio.IncompleteReadError):
        pass
    writer.close()


async def one(port, stage, way):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    path = "/%s/%s/x" % (stage, way)
    if stage == "head-part":
        request = ("GET %s HTTP/1.1\r\nHo" % path).encode()
    elif stage == "body-part":
        request = ("POST %s HTTP/1.1\r\nHost: a\r\nContent-Length: 4000\r\n\r\n" % path).encode() + b"x" * 100
    else:
        request = ("GET %s HTTP/1.1\r\nHost: a\r\n\r\n" % path).encode()
    try:
        writer.write(request)
        await writer.drain()
        if way.startswith("client-"):
            await asyncio.sleep(rng.random() * 0.03)
            if way == "client-close":
                writer.close()
                return
            if way == "client-reset":
                reset(writer)
                return
            writer.write_eof()
        elif way == "server-silent" and rng.random() < 0.9:
            await asyncio.sleep(0.02)
            writer.close()
            return
        await asyncio.wait_for(reader.read(), 20)
    except (OSError, asyncio.TimeoutError):
        pass
    writer.close()


async def main():
    work = tempfile.mkdtemp(prefix="leave-")
    server = await asyncio.start_server(serve, "127.0.0.1", 0, backlog=4096)
    origin = server.sockets[0].getsockname()[1]
    port = free()
    with open(work + "/c", "w") as f:
        f.write("global\n nbthread 1\n maxconn 2000\ndefaults\n mode http\n timeout client 5s\n timeout server 1s\n"
                " timeout connect 5s\n timeout http-request 2s\nfrontend f\n bind 127.0.0.1:%d\n default_backend b\n"
                "backend b\n server s 127.0.0.1:%d\n" % (port, origin))
    proxy = subprocess.Popen([binary, "-db", "-q", "-f", work + "/c"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)

    def state():
        rss = [int(l.split()[1]) for l in open("/proc/%d/status" % proxy.pid) if l.startswith("VmRSS")][0]
        return len(os.listdir("/proc/%d/fd" % proxy.pid)), rss

    try:
        await asyncio.sleep(0.5)
        gate = asyncio.Semaphore(64)

        async def run():
            async with gate:
                stage, way = rng.choice(STAGES), rng.choice(WAYS)
                seen[stage, way] += 1
                await asyncio.wait_for(one(port, stage, way), 30)

        await asyncio.gather(*[run() for _ in range(2000)])
        await asyncio.sleep(4)
        first = state()
        for _ in range((total - 2000) // 2000):
            await asyncio.gather(*[run() for _ in range(2000)])
        await asyncio.sleep(4)
        last = state()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /whole/ok/x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        answer = await asyncio.wait_for(reader.read(), 10)
        print("requests %d kinds %d: fds %d -> %d, VmRSS %d -> %d kB, answers at the end: %s, alive: %s"
              % (sum(seen.values()), len(seen), first[0], last[0], first[1], last[1],
                 answer.split(b"\r\n")[0].decode(), proxy.poll() is None))
    finally:
        proxy.kill()
        proxy.wait()
        server.close()
        shutil.rmtree(work, ignore_errors=True)


asyncio.run(main())
