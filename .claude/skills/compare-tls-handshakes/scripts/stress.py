#!/usr/bin/env python3
"""Load on the TLS port of one binary: many clients at once with bodies of all sizes over
keep-alive connections (HTTP and TCP mode), handshakes split at every byte, stalled, aborted
and garbage ones, slow readers, half-closes; then that nothing is left open and nothing spins.

    stress.py [binary] [clients] [seed]

`EARLY=1` gives the lines `allow-0rtt`, adds one which answers with a HelloRetryRequest and replays recorded first
flights with early data (needs `openssl`), whole, cut, split, half-closed, reset and left to wait. `ROUNDS=n` runs the
clients n times and says what the process holds after each.
"""
import asyncio, hashlib, os, random, resource, signal, socket, ssl, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../../.."))
BINARY = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "target/debug/haproxy")
CLIENTS = int(sys.argv[2]) if len(sys.argv) > 2 else 500
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
EARLY = bool(os.environ.get("EARLY"))
ROUNDS = int(os.environ.get("ROUNDS", "1"))
limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))
failures = []


def fail(what):
    if len(failures) < 20:
        print("FAIL", what, flush=True)
    failures.append(what)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def context(minimum=None, maximum=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    if maximum:
        c.maximum_version = maximum
    return c


async def http_backend(reader, writer):
    """Answers each request with its body."""
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            body = await reader.readexactly(length)
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % length + body)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()


async def echo_backend(reader, writer):
    """Echoes until the end, then says so."""
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.write(b"<end>")
        await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


class Tls:
    """A client over memory BIOs, to choose how its bytes are cut."""

    def __init__(self, reader, writer, ctx):
        self.reader, self.writer = reader, writer
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_hostname="x")
        self.cut = None

    async def flush(self):
        data = self.outgoing.read()
        if not data:
            return
        if self.cut is None:
            self.writer.write(data)
        else:
            while data:
                n = self.cut()
                self.writer.write(data[:n])
                data = data[n:]
                await self.writer.drain()
                await asyncio.sleep(0.0005)
        await self.writer.drain()

    async def drive(self, call):
        while True:
            try:
                result = call()
                await self.flush()
                return result
            except ssl.SSLWantReadError:
                await self.flush()
                data = await self.reader.read(65536)
                if not data:
                    self.incoming.write_eof()
                else:
                    self.incoming.write(data)

    async def send(self, data):
        while data:
            n = await self.drive(lambda: self.tls.write(data[:16384]))
            data = data[n:]

    async def receive(self):
        try:
            return await self.drive(lambda: self.tls.read(65536))
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            return b""


async def connect(port, ctx, cut=None):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    client = Tls(reader, writer, ctx)
    client.cut = cut
    await client.drive(client.tls.do_handshake)
    return client


async def exchange(client, body, pieces):
    await client.send(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n\r\n" % len(body))
    at = 0
    while at < len(body):
        n = pieces()
        await client.send(body[at:at + n])
        at += n
    got = b""
    while True:
        data = await client.receive()
        if not data:
            raise ConnectionError("closed after %d bytes" % len(got))
        got += data
        end = got.find(b"\r\n\r\n")
        if end >= 0 and len(got) - end - 4 >= len(body):
            break
    if not got.startswith(b"HTTP/1.1 200") or got[end + 4:] != body:
        raise ValueError("wrong body (%d of %d bytes): %r" % (len(got) - end - 4, len(body), got[:60]))


async def http_client(port, rng, slow):
    ctx = context(maximum=rng.choice([None, ssl.TLSVersion.TLSv1_2]))
    client = await connect(port, ctx)
    for _ in range(rng.randint(1, 4)):
        size = rng.choice([0, 1, 100, 16383, 16384, 16385, 40000, 200000 if slow else 70000])
        body = os.urandom(size)
        await exchange(client, body, lambda: rng.choice([1000, 5000, 16384, 100000]))
    client.writer.close()


async def tcp_client(port, rng, slow):
    client = await connect(port, context())
    sent = os.urandom(rng.choice([1, 100, 30000, 1000000 if slow else 100000]))
    how = rng.choice(["notify", "fin", "keep"])

    async def write():
        await client.send(sent)
        if how == "notify":
            try:
                client.tls.unwrap()
            except ssl.SSLError:
                pass
            await client.flush()
        elif how == "fin":
            client.writer.write_eof()

    async def read():
        got = b""
        if slow:
            await asyncio.sleep(0.5)
        while len(got) < len(sent) + (0 if how == "keep" else 5):
            data = await client.receive()
            if not data:
                break
            got += data
        want = sent if how == "keep" else sent + b"<end>"
        if got != want:
            raise ValueError("tcp %s: %d of %d bytes" % (how, len(got), len(want)))

    if how == "fin":
        # Nothing more can be sent by the client once it has closed.
        await write()
        await read()
    elif how == "notify":
        await client.send(sent)
        try:
            client.tls.unwrap()
        except ssl.SSLError:
            pass
        await client.flush()
        got = b""
        while True:
            data = await client.receive()
            if not data:
                break
            got += data
        if got != sent + b"<end>":
            raise ValueError("tcp notify: %d of %d bytes" % (len(got), len(sent) + 5))
    else:
        await asyncio.gather(write(), read())
    client.writer.close()


async def split_client(port, rng):
    """A handshake and a request cut into pieces of a few bytes."""
    client = await connect(port, context(maximum=rng.choice([None, ssl.TLSVersion.TLSv1_2])),
                           cut=lambda: rng.randint(1, rng.choice([1, 3, 20])))
    await exchange(client, b"split" * 20, lambda: 7)
    client.writer.close()


async def bad_client(port, rng):
    """Stalls, aborts and garbage during the handshake."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    client = Tls(reader, writer, context())
    try:
        client.tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = client.outgoing.read()
    kind = rng.choice(["stall", "stall-part", "abort", "reset", "garbage", "plain", "flip", "after", "nothing"])
    if kind == "stall-part":
        writer.write(hello[:rng.randrange(1, len(hello))])
    elif kind == "abort":
        writer.write(hello[:rng.randrange(1, len(hello))])
        writer.close()
        return
    elif kind == "reset":
        writer.write(hello)
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        writer.close()
        return
    elif kind == "garbage":
        writer.write(os.urandom(rng.choice([1, 5, 100, 20000])))
    elif kind == "plain":
        writer.write(b"GET / HTTP/1.1\r\n\r\n")
    elif kind == "flip":
        data = bytearray(hello)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        writer.write(data)
    elif kind == "after":
        writer.write(hello)
        await reader.read(100)
        writer.write(os.urandom(200))
    # All of these have to end by themselves, with the handshake timeout at the latest.
    try:
        while await asyncio.wait_for(reader.read(65536), 20):
            pass
    except ConnectionError:
        pass
    except asyncio.TimeoutError:
        if kind != "flip":
            fail("bad client %s was not closed" % kind)
    writer.close()


def flight(port, directory, name, request):
    """What a client sends before it hears from the server when it resumes with early data: the bytes."""
    session = "%s/%s.sess" % (directory, name)
    client = ["openssl", "s_client", "-ign_eof", "-connect"]
    subprocess.run(client + ["127.0.0.1:%d" % port, "-sess_out", session], input=b"GET / HTTP/1.1\r\nhost: a\r\n"
                   b"connection: close\r\n\r\n", capture_output=True, timeout=10)
    listener = socket.create_server(("127.0.0.1", 0))
    early = "%s/%s.early" % (directory, name)
    open(early, "wb").write(request)
    running = subprocess.Popen(client + ["127.0.0.1:%d" % listener.getsockname()[1], "-sess_in", session,
                                         "-early_data", early], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    peer, _ = listener.accept()
    peer.settimeout(0.5)
    got = b""
    try:
        while data := peer.recv(65536):
            got += data
    except socket.timeout:
        pass
    running.kill()
    running.wait()
    peer.close()
    listener.close()
    return got


async def replay_client(port, flight, rng):
    """A first flight again, which is never finished."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    kind = rng.choice(["wait", "split", "cut", "shut", "reset", "close", "twice"])
    try:
        if kind == "split":
            at = 0
            while at < len(flight):
                n = rng.randint(1, rng.choice([1, 5, 60]))
                writer.write(flight[at:at + n])
                at += n
                await writer.drain()
                await asyncio.sleep(0.0005)
        elif kind == "cut":
            writer.write(flight[:rng.randrange(1, len(flight))])
        else:
            writer.write(flight * (2 if kind == "twice" else 1))
        if kind == "shut":
            writer.write_eof()
        elif kind == "reset":
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            writer.close()
            return
        elif kind == "close":
            await reader.read(rng.choice([1, 100, 65536]))
            writer.close()
            return
        try:
            while await asyncio.wait_for(reader.read(65536), 25):
                pass
        except asyncio.TimeoutError:
            fail("replay %s was not closed" % kind)
    except ConnectionError:
        pass
    writer.close()


def descriptors(pid):
    return len(os.listdir("/proc/%d/fd" % pid))


def cpu_ticks(pid):
    fields = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def memory(pid):
    for line in open("/proc/%d/status" % pid):
        if line.startswith("VmRSS"):
            return int(line.split()[1])


async def load(proxy, ports, flights, idle_fds, seed):
    rng = random.Random(seed)
    started = time.time()

    async def run(what, call):
        try:
            await asyncio.wait_for(call, 60)
        except Exception as e:  # noqa: BLE001
            fail("%s: %s: %s" % (what, type(e).__name__, e))

    tasks = []
    for i in range(CLIENTS):
        r = random.Random(rng.random())
        kind = r.choices(["http", "tcp", "split", "bad", "replay"], [4, 2, 1, 3, 4 if flights else 0])[0]
        slow = r.random() < 0.05
        if kind == "http":
            tasks.append(run("http %d" % i, http_client(ports["http"], r, slow)))
        elif kind == "tcp":
            tasks.append(run("tcp %d" % i, tcp_client(ports["tcp"], r, slow)))
        elif kind == "split":
            tasks.append(run("split %d" % i, split_client(ports["http"], r)))
        elif kind == "replay":
            port, sent = r.choice(flights)
            tasks.append(run("replay %d" % i, replay_client(port, sent, r)))
        else:
            tasks.append(run("bad %d" % i, bad_client(ports[r.choice(["http", "tcp"])], r)))
    await asyncio.gather(*tasks)
    print("%d clients in %.1fs, %d failures" % (CLIENTS, time.time() - started, len(failures)))
    print("rss", memory(proxy.pid), "kB")
    await asyncio.sleep(10)
    before = cpu_ticks(proxy.pid)
    await asyncio.sleep(3)
    spent = cpu_ticks(proxy.pid) - before
    left = descriptors(proxy.pid) - idle_fds
    print("idle cpu ticks in 3s:", spent, " descriptors left open:", left, " alive:", proxy.poll() is None)
    if spent > 10 or left > 0 or proxy.poll() is not None:
        fail("leftovers")


async def main():
    directory = tempfile.mkdtemp(prefix="tls-stress.")
    subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 30 -subj /CN=x "
                   "2>/dev/null && cat c.pem k.pem > s.pem", shell=True, check=True, cwd=directory)
    http = await asyncio.start_server(http_backend, "127.0.0.1", 0, backlog=2000)
    echo = await asyncio.start_server(echo_backend, "127.0.0.1", 0, backlog=2000)
    ports = {name: free_port() for name in ["http", "tcp", "hrr"]}
    config = """global
    nbthread 4
    maxconn 4000
defaults
    timeout client 8s
    timeout client-hs 10s
    timeout server 8s
    timeout connect 5s
frontend http
    mode http
    bind 127.0.0.1:%d ssl crt %s/s.pem
    default_backend http_be
backend http_be
    mode http
    http-reuse never
    server s 127.0.0.1:%d pool-max-conn 0
frontend tcp
    mode tcp
    bind 127.0.0.1:%d ssl crt %s/s.pem
    default_backend tcp_be
backend tcp_be
    mode tcp
    server s 127.0.0.1:%d
""" % (ports["http"], directory, http.sockets[0].getsockname()[1], ports["tcp"], directory,
       echo.sockets[0].getsockname()[1])
    if EARLY:
        config = config.replace("ssl crt %s/s.pem" % directory, "ssl crt %s/s.pem allow-0rtt" % directory)
        config += ("frontend hrr\n    mode http\n    bind 127.0.0.1:%d ssl crt %s/s.pem allow-0rtt curves P-256\n"
                   "    default_backend http_be\n") % (ports["hrr"], directory)
    open(directory + "/h.cfg", "w").write(config)
    proxy = subprocess.Popen([BINARY, "-f", directory + "/h.cfg"])
    await asyncio.sleep(0.7)
    idle_fds = descriptors(proxy.pid)
    flights = []
    if EARLY:
        requests = {
            "get": b"GET / HTTP/1.1\r\nhost: a\r\n\r\n",
            "post": b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 4000\r\n\r\n" + b"x" * 4000,
            "short": b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 9000\r\n\r\n" + b"x" * 100,
            "head": b"GET / HTTP/1.1\r\nho",
        }
        for where, port in ports.items():
            for name, request in requests.items():
                got = await asyncio.to_thread(flight, port, directory, where + name, request)
                flights.append((port, got))
        print("flights of", sorted({len(f) for _, f in flights}), "bytes")
    for turn in range(ROUNDS):
        await load(proxy, ports, flights, idle_fds, SEED + turn)
    proxy.send_signal(signal.SIGTERM)
    proxy.wait(10)
    sys.exit(1 if failures else 0)


asyncio.run(main())
