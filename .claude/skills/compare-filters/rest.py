#!/usr/bin/env python3
"""usage: rest.py BINARY case...     (case: bwlim, comp, spoe)

Clients which leave at every point (in the head, in the body, over the response, without reading, half closed) pass a
proxy with a built-in filter for three rounds. After each, at rest: the streams `show sess` still has, descriptors and
VmRSS. Run it on the reference and on ours, one case per process (each takes under a minute), side by side.
load.py does the same for a script's filter."""
import asyncio, os, random, resource, shutil, socket, struct, subprocess, sys, tempfile, time
resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
os.environ["MALLOC_ARENA_MAX"] = "2"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "compare-spoe"))
import threading
threading.stack_size(128 * 1024)
import agent as A

SPOE = """[e]
spoe-agent ag
    messages m
    use-backend agents
    option var-prefix spoe
    option set-on-error err
    timeout processing 500ms
spoe-message m
    args beh=req.hdr(x-beh)
    event on-frontend-http-request
"""
FILTERS = {
    "bwlim": "filter bwlim-out lo default-limit 400k default-period 200ms\n filter bwlim-in up default-limit 400k default-period 200ms\n http-request set-bandwidth-limit up\n http-response set-bandwidth-limit lo",
    "comp": "filter compression\n compression algo gzip\n compression type text/plain\n compression direction both",
    "spoe": "filter spoe engine e config {root}/spoe.conf",
}


async def origin(reader, writer):
    try:
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).lower()
            if b"content-length:" in head:
                n = int(head.split(b"content-length:")[1].split(b"\r\n")[0])
                await reader.readexactly(n)
            elif b"chunked" in head:
                while True:
                    n = int((await reader.readline()).split(b";")[0], 16)
                    if not n:
                        await reader.readline()
                        break
                    await reader.readexactly(n + 2)
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 200000\r\n\r\n" + b"0123456789abcdef" * 12500)
            await writer.drain()
    except Exception:
        writer.close()


def reset(w):
    s = w.get_extra_info("socket")
    if s is not None and s.fileno() >= 0:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    w.transport.abort()


async def client(port, until, seen):
    body = b"a" * 100000
    head = b"POST / HTTP/1.1\r\nhost: a\r\nx-beh: b\r\naccept-encoding: gzip\r\ncontent-type: text/plain\r\ncontent-length: %d\r\n\r\n" % len(body)
    whole = head + body
    while time.time() < until:
        end = random.choice(["head", "sent", "resp", "noread", "half", "halfbody", "complete", "stall"])
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 3)
            if end == "head":
                w.write(whole[:random.randrange(len(head))])
                await asyncio.sleep(random.choice([0, 0.05]))
            elif end in ("sent", "halfbody", "stall"):
                w.write(whole[:random.randrange(len(head), len(whole) + 1)])
                await asyncio.sleep(random.choice([0, 0.02, 0.2]))
                if end == "halfbody":
                    w.write_eof()
                    await asyncio.wait_for(r.read(-1), 4)
                elif end == "stall":
                    await asyncio.sleep(2.5)
            else:
                w.write(whole)
                if end == "resp":
                    await asyncio.wait_for(r.read(random.randrange(1, 40000)), 4)
                elif end == "noread":
                    await asyncio.sleep(2.5)
                elif end == "half":
                    w.write_eof()
                    await asyncio.wait_for(r.read(-1), 4)
                else:
                    await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 4)
                    await asyncio.wait_for(r.read(20000), 4)
            reset(w)
        except Exception:
            try:
                reset(w)
            except Exception:
                pass
        seen[end] = seen.get(end, 0) + 1


def rss(pid):
    return int(next(l for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS")).split()[1])


async def command(path, text):
    r, w = await asyncio.open_unix_connection(path)
    w.write(text.encode() + b"\n")
    got = await asyncio.wait_for(r.read(-1), 5)
    w.close()
    return got.decode(errors="replace")


async def run(binary, case):
    srv = await asyncio.start_server(origin, "127.0.0.1", 0, backlog=1024)
    agent = A.Agent({"acks": ["ok"]})
    agent.note = lambda text: None
    agent.sock.listen(1024)
    root = tempfile.mkdtemp(prefix="rest-fb-")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    open(root + "/spoe.conf", "w").write(SPOE)
    open(root + "/h.cfg", "w").write("""global
    stats socket %s/cli level admin
    maxconn 1000
    nbthread 4
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend fe
    bind 127.0.0.1:%d
    %s
    default_backend be
backend be
    server s 127.0.0.1:%d
backend agents
    mode spop
    timeout connect 500ms
    timeout server 1s
    server a 127.0.0.1:%d
""" % (root, port, FILTERS[case].replace("{root}", root), srv.sockets[0].getsockname()[1], agent.port))
    proc = subprocess.Popen([binary, "-db", "-f", root + "/h.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        await asyncio.sleep(0.5)
        fds0 = len(os.listdir(f"/proc/{proc.pid}/fd"))
        line = f"{case:6}"
        random.seed(5)
        for round_ in range(3):
            seen = {}
            until = time.time() + 6
            await asyncio.gather(*[client(port, until, seen) for _ in range(60)])
            await asyncio.sleep(5)
            sess = [l for l in (await command(root + "/cli", "show sess")).splitlines() if l.startswith("0x") and "fe=GLOBAL" not in l]
            line += f" | r{round_} clients {sum(seen.values())} sess {len(sess)} fds {len(os.listdir(f'/proc/{proc.pid}/fd'))} rss {rss(proc.pid)}"
            for l in sess[:2]:
                print("  ", l)
        print(line, "| fds at start", fds0, "| alive", proc.poll() is None, flush=True)
    finally:
        proc.kill()
        proc.wait()
        agent.stop()
        srv.close()
        shutil.rmtree(root)


for case in sys.argv[2:]:
    asyncio.run(run(os.path.abspath(sys.argv[1]), case))
