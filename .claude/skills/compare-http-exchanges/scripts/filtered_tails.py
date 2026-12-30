#!/usr/bin/env python3
"""Whether a large body which a data filter looks at arrives whole, request after request on one connection.

    filtered_tails.py BINARY [REQUESTS]     SIZE=5000000 THREADS=4

The cache given up on each response at its last bytes (`max-object-size` passes the announced length and not what the
blocks take), `filter trace` and `filter compression` with a client which does
not ask for it. The server keeps its connection, so a proxy which waits for a read although the last bytes are already
in its buffer is seen: a response a few hundred bytes short after five seconds. One miss in three did that once
(item cache-cost); a single connection is enough. Prints a line per filter; exit status 1 if anything came short.
"""
import asyncio, os, socket, subprocess, sys, tempfile, time

SIZE = int(os.environ.get("SIZE", 5_000_000))
THREADS = int(os.environ.get("THREADS", 4))
FILTERS = {
    "cache": " http-request cache-use c\n http-response cache-store c\n",
    "trace": " filter trace quiet\n",
    "compression": " filter compression\n compression algo gzip\n",
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# Made once: a server which makes it between the head and the body lets the proxy read the head alone.
BODY = b"x" * SIZE


async def serve(reader, writer):
    try:
        while True:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nCache-Control: max-age=600\r\n\r\n" % SIZE)
            writer.write(BODY)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()


async def requests(port, name, count):
    short = 0
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    for n in range(count):
        writer.write(b"GET /%s/%d HTTP/1.1\r\nHost: h\r\n\r\n" % (name.encode(), n))
        got = 0
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            while got < SIZE:
                data = await asyncio.wait_for(reader.read(min(65536, SIZE - got)), 5)
                if not data:
                    break
                got += len(data)
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        if got != SIZE:
            short += 1
            print(f"  {name} request {n}: {got} of {SIZE}")
            writer.close()
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.close()
    return short


async def origin(port):
    async with await asyncio.start_server(serve, "127.0.0.1", port) as server:
        await server.serve_forever()


async def main(binary, count, up):
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name, rules in FILTERS.items():
            port = free_port()
            with open(f"{tmp}/cfg", "w") as f:
                f.write(f"global\n nbthread {THREADS}\ndefaults\n mode http\n timeout connect 5s\n timeout client 60s\n"
                        f" timeout server 60s\nlisten l\n bind 127.0.0.1:{port}\n{rules} server s 127.0.0.1:{up}\n"
                        f"cache c\n total-max-size 64\n max-object-size {SIZE + 1000}\n")
            proxy = subprocess.Popen([binary, "-db", "-f", f"{tmp}/cfg"], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
            try:
                for _ in range(300):
                    try:
                        socket.create_connection(("127.0.0.1", port), 1).close()
                        break
                    except OSError:
                        time.sleep(0.02)
                short = await requests(port, name, count)
                print(f"{name}: {count - short} of {count} whole")
                failed += short
            finally:
                proxy.kill()
                proxy.wait()
    return failed


if sys.argv[1] == "origin":
    asyncio.run(origin(int(sys.argv[2])))
else:
    # A process of its own: a server which shares the client's loop hands the body over too slowly to fill buffers.
    at = free_port()
    server = subprocess.Popen([sys.executable, "-B", __file__, "origin", str(at)])
    try:
        time.sleep(0.5)
        short = asyncio.run(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 20, at))
    finally:
        server.kill()
        server.wait()
    sys.exit(1 if short else 0)
