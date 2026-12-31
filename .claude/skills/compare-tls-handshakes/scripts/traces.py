#!/usr/bin/env python3
"""The lines of `trace ssl` of the reference haproxy and ours for one connection: its handshake, what it reads and
writes, and how it ends, on a bind line and to a TLS server.

    traces.py <reference> <ours> <first seed> <end seed>
    traces.py <reference> <ours> show <seed>
    traces.py <reference> <ours> names [<openssl 3.5>]

`names` offers server names as `s_client` sends them (a trailing dot, addresses, upper case, none) to a line with and
without `strict-sni`, and over QUIC too with a 3.5 command from `openssl35.sh`.

How often a connection is found with nothing to read follows the pattern of reads, which differs: the reads which
found nothing, the turns of `ssl_sock_io_cb()` and the repeats of a handshake's wait are left out on both sides, and
the lines of the two sides of a proxy are compared each for itself. `STRICT=1` leaves nothing out."""
import concurrent.futures, ctypes, os, random, re, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile
import threading, time

# A large body is not among them: in how many pieces it is read and written differs.
KINDS = "get keep close timeout notify rst bad".split()
LEVELS = "error proto state developer".split()
VERBS = "clean minimal simple advanced complete".split()


def tied():
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)


def port():
    while True:
        p = random.SystemRandom().randrange(10000, 30000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                pass


def run(binary, work, case):
    back, kind, level, verb, bind = case
    front, server = port(), port()
    d = tempfile.mkdtemp(dir=work)
    srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.load_cert_chain(work + "/s.pem")
    listener = socket.socket()
    listener.bind(("127.0.0.1", server))
    listener.listen()

    def one(c):
        try:
            t = srv.wrap_socket(c, server_side=True)
            t.settimeout(3)
            while t.recv(65536):
                t.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            t.unwrap()
        except Exception:
            pass
        c.close()

    def serve():
        try:
            while True:
                threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    target = f"server a 127.0.0.1:{server} ssl verify none" if back else "http-request return status 200"
    with open(d + "/c.cfg", "w") as f:
        f.write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 1s\n timeout server 1s\n"
                f" timeout connect 1s\ntraces\n trace ssl sink stderr\n trace ssl level {level}\n"
                f" trace ssl verbosity {verb}\n trace ssl start now\nfrontend f\n"
                f" bind 127.0.0.1:{front} ssl crt {work}/s.pem {bind}\n default_backend b\nbackend b\n {target}\n")
    proxy = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stderr=open(d + "/err", "ab"),
                             stdout=subprocess.DEVNULL, preexec_fn=tied)
    try:
        time.sleep(0.3)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", front)), server_hostname="a.test")
        s.settimeout(2)

        def get(more=b""):
            s.sendall(b"GET / HTTP/1.1\r\nHost: a\r\n" + more + b"\r\n")
            s.recv(4096)

        if kind == "get":
            get()
        elif kind == "keep":
            get()
            time.sleep(0.2)
            get()
        elif kind == "close":
            get(b"Connection: close\r\n")
            time.sleep(0.1)
            s.recv(10)
        elif kind == "timeout":
            get()
            time.sleep(1.4)
        elif kind == "notify":
            get()
            s.unwrap()
        elif kind == "rst":
            get()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif kind == "bad":
            os.write(s.fileno(), b"\x17\x03\x03\x00\x05hello")
            time.sleep(0.2)
        time.sleep(0.2)
        s.close()
        time.sleep(0.3)
    except Exception as e:
        print("client:", repr(e), file=sys.stderr)
    finally:
        proxy.kill()
        proxy.wait()
        listener.close()
    with open(d + "/err", errors="replace") as f:
        out = f.read()
    shutil.rmtree(d)
    return out


def normal(out):
    lines = []
    for line in out.splitlines():
        if "|ssl|" not in line:
            continue
        line = line.split("|ssl|", 1)[1]
        line = re.sub(r"conn=0x[0-9a-f]+", "conn=C", line)
        line = re.sub(r"^(\d)\|[a-z_]*\.c", r"\1", line)
        line = re.sub(r" value=.*| crt=\".*", "", line)
        lines.append(line)
    if os.environ.get("STRICT"):
        return lines
    # Turns of the I/O callback, and reads which found nothing.
    lines = [x for x in lines if ":7536]" not in x and ":7698]" not in x]
    kept, i = [], 0
    while i < len(lines):
        block = lines[i:i + 3]
        if len(block) == 3 and ":7716]" in block[0] and ":7871]" in block[1] and ":7897]" in block[2]:
            i += 3
            continue
        kept.append(lines[i])
        i += 1
    # One wait of a handshake for the peer stands for all.
    out, i = [], 0
    while i < len(kept):
        if ":6888]" in kept[i] or ":6740]" in kept[i]:
            i += 1
            if i < len(kept) and ":6678]" in kept[i]:
                i += 1
            continue
        out.append(kept[i])
        i += 1
    sides = ([x for x in out if "[B(" not in x], [x for x in out if "[B(" in x])
    return sides[0] + sides[1]


def case_of(seed):
    r = random.Random(seed)
    return (r.random() < 0.4, r.choice(KINDS), r.choice(LEVELS[:3] + ["developer"] * 3), r.choice(VERBS),
            r.choice(["", "", "", "allow-0rtt"]))


NAMES = [None, "a.test", "a.test.", "A.TeSt", "A.Test.", "b.test", "b.test.", "x.w.test", "X.W.test.", "127.0.0.1",
         "::1", "1.2.3.4", "a", "a..", ".a.test", "a.test..", "a_b.test", "x" * 250]


def hello(binary, work, name, strict, quic):
    """The trace of one handshake with `name`, or with none."""
    front = port()
    d = tempfile.mkdtemp(dir=work)
    line = f"bind quic4@127.0.0.1:{front} alpn h3" if quic else f"bind 127.0.0.1:{front}"
    with open(d + "/c.cfg", "w") as f:
        f.write(f"global\n nbthread 1\ndefaults\n mode http\n timeout client 300ms\n"
                f"traces\n trace ssl sink stderr\n trace ssl level developer\n trace ssl verbosity advanced\n"
                f" trace ssl start now\nfrontend f\n {line} ssl crt {work}/s.pem crt {work}/w.pem {strict}\n"
                f" http-request return status 200\n")
    proxy = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stderr=open(d + "/err", "ab"),
                             stdout=subprocess.DEVNULL, preexec_fn=tied)
    try:
        time.sleep(0.3)
        client = [quic or "openssl", "s_client", "-connect", f"127.0.0.1:{front}"]
        client += ["-noservername"] if name is None else ["-servername", name]
        client += ["-quic", "-alpn", "h3"] if quic else []
        try:
            subprocess.run(client, input=b"", capture_output=True, timeout=5)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.5)
    finally:
        proxy.kill()
        proxy.wait()
    with open(d + "/err", errors="replace") as f:
        out = f.read()
    shutil.rmtree(d)
    return out


def names(ref, ours, work, quic):
    with open(work + "/w.cnf", "w") as f:
        f.write("[req]\ndistinguished_name=d\nprompt=no\n[d]\nCN=w.test\n[v]\nsubjectAltName=DNS:*.w.test\n")
    subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -days 3 -config w.cnf -extensions v -keyout wk -out wc "
                   "&& cat wc wk > w.pem", shell=True, cwd=work, check=True, capture_output=True)
    cases = [(n, strict, q) for q in ([None, os.path.abspath(quic)] if quic else [None])
             for strict in ("", "strict-sni") for n in NAMES]

    def said(binary, case):
        out = hello(binary, work, *case)
        # What the handshake says up to its choice of certificate is what names the server.
        return [x for x in normal(out) if "ssl_clienthello" in x or "ssl_sock_switchctx" in x
                or re.search(r"server_?name|SNI|picked|context|strict", x, re.I)]

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda c: (c, said(ref, c), said(ours, c)), cases))
    differ = [(c, a, b) for c, a, b in results if a != b]
    import difflib
    for c, a, b in differ:
        print("differs:", c)
        print("\n".join(difflib.unified_diff(a, b, "reference", "ours", lineterm="", n=1)))
    print(f"{len(differ)} of {len(cases)} differ; {sum(len(a) for _, a, _ in results)} lines of the reference")


def main():
    ref, ours, first = sys.argv[1], sys.argv[2], sys.argv[3]
    ref, ours = os.path.abspath(ref), os.path.abspath(ours)
    work = tempfile.mkdtemp(prefix="ssltraces-")
    try:
        subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=a.test -keyout k -out c "
                       "&& cat c k > s.pem", shell=True, cwd=work, check=True, capture_output=True)
        if first == "names":
            names(ref, ours, work, sys.argv[4] if len(sys.argv) > 4 else None)
            return
        show = first == "show"
        seeds = [int(sys.argv[4])] if show else range(int(first), int(sys.argv[4]))

        def one(seed):
            case = case_of(seed)
            return seed, case, normal(run(ref, work, case)), normal(run(ours, work, case))

        differ = []
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            for seed, case, a, b in pool.map(one, seeds):
                if show:
                    print(case)
                    import difflib
                    print("\n".join(difflib.unified_diff(a, b, "reference", "ours", lineterm="", n=3)))
                if a != b:
                    differ.append((seed, case))
        for d in differ:
            print("differs:", *d)
        print(f"{len(differ)} of {len(seeds)} differ")
    finally:
        shutil.rmtree(work, True)


main()
