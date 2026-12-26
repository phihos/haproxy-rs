#!/usr/bin/env python3
"""A server connection made from an address that `usesrc` took over is one
client's: no request of another address may go over it. Many clients at once on
four threads, from random loopback addresses, with every form of `usesrc`,
against servers (HTTP/1 and HTTP/2) which answer with the peer address of the
connection. Needs root (transparent binding).

    python3 -B srcreuse.py BINARY UPSTREAM_BINARY [clients] [requests]

UPSTREAM_BINARY is a haproxy which plays the servers (the reference). Prints
for each case the requests answered, how many came over a reused connection,
and the wrong ones; none may be wrong. Exit 1 if any is."""
import os, random, resource, socket, subprocess, sys, tempfile, threading, time

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


CASES = ("client", "clientip", "hdr", "setsrc", "address")
USESRC = {"client": "client", "clientip": "clientip", "hdr": "hdr_ip(x-src)",
          "setsrc": "clientip", "address": "127.0.0.33"}


def config(ports, up):
    text = ("global\n nbthread 4\ndefaults\n mode http\n timeout client 10s\n timeout server 10s\n"
            " timeout connect 5s\n http-reuse always\n")
    for suffix, proto, upstream in (("", "", up["h1"]), ("h2", " proto h2", up["h2"])):
        for case in CASES:
            text += f"listen {case}{suffix}\n bind 127.0.0.1:{ports[case + suffix]}\n"
            text += " http-response set-header reused %[bc_reused]\n"
            if case == "setsrc":
                text += " http-request set-src hdr(x-src)\n"
            text += f" source 0.0.0.0 usesrc {USESRC[case]}\n server a 127.0.0.1:{upstream}{proto}\n"
    return text


def exchange(sock, extra):
    sock.sendall(("GET / HTTP/1.1\r\nhost: x\r\n" + extra + "\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        more = sock.recv(65536)
        if not more:
            raise EOFError(data)
        data += more
    head, body = data.split(b"\r\n\r\n", 1)
    fields = dict(l.split(b": ", 1) for l in head.lower().split(b"\r\n")[1:])
    length = int(fields.get(b"content-length", 0))
    while len(body) < length:
        body += sock.recv(65536)
    return head.split()[1], fields.get(b"reused"), fields.get(b"who", b"").decode()


def run(case, port, clients, requests):
    base = case.removesuffix("h2")
    # Few addresses, so that connections can be shared at all.
    pool = [f"127.0.{random.randrange(1, 200)}.{random.randrange(1, 200)}" for _ in range(6)]
    wrong, failed, count = [], [], {"total": 0, "reused": 0}
    lock = threading.Lock()

    def client():
        done = 0
        while done < requests:
            mine = random.choice(pool)
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((mine, 0))
                sock.settimeout(10)
                sock.connect(("127.0.0.1", port))
                own = sock.getsockname()
                for _ in range(random.randrange(1, 8)):
                    claimed = random.choice(pool)
                    extra = f"x-src: {claimed}\r\n" if base in ("hdr", "setsrc") else ""
                    try:
                        status, again, who = exchange(sock, extra)
                    except (OSError, EOFError) as e:
                        failed.append(repr(e))
                        return
                    done += 1
                    with lock:
                        count["total"] += 1
                        count["reused"] += again == b"1"
                    if status != b"200":
                        failed.append(status)
                        continue
                    ip, _, sport = who.rpartition(":")
                    want = {"client": mine, "clientip": mine, "hdr": claimed, "setsrc": claimed,
                            "address": "127.0.0.33"}[base]
                    if ip != want or (base == "client" and int(sport) != own[1]):
                        wrong.append((mine, own[1], claimed, who))

    threads = [threading.Thread(target=client) for _ in range(clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return count["total"], count["reused"], wrong, failed


def main():
    binary, upstream = sys.argv[1:3]
    clients = int(sys.argv[3]) if len(sys.argv) > 3 else 12
    requests = int(sys.argv[4]) if len(sys.argv) > 4 else 200
    up = {"h1": free_port(), "h2": free_port()}
    ports = {c + s: free_port() for c in CASES for s in ("", "h2")}
    with tempfile.TemporaryDirectory() as directory:
        servers = os.path.join(directory, "up.cfg")
        with open(servers, "w") as f:
            f.write("defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n")
            for name, proto in (("h1", ""), ("h2", " proto h2")):
                f.write(f"listen {name}\n bind 127.0.0.1:{up[name]}{proto}\n"
                        " http-request return status 200 hdr who %[src]:%[src_port]\n")
        path = os.path.join(directory, "t.cfg")
        with open(path, "w") as f:
            f.write(config(ports, up))
        started = [subprocess.Popen([upstream, "-db", "-q", "-f", servers]),
                   subprocess.Popen([binary, "-db", "-q", "-f", path])]
        try:
            time.sleep(0.7)
            result = {case: run(case, port, clients, requests) for case, port in ports.items()}
        finally:
            for p in started:
                p.kill()
                p.wait()
    bad = False
    for case, (total, reused, wrong, failed) in result.items():
        bad |= bool(wrong)
        print(f"{case:11} {total} requests, {reused} reused, {len(wrong)} wrong {wrong[:3]}"
              f" {len(failed)} failed {failed[:3]}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
