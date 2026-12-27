#!/usr/bin/env python3
# `mode haterm` over HTTP/3: random requests (haterm_random.py's) through the reference as client to the reference's
# listener and to ours; the answers, the client's log lines and the listener's counters are compared.
#   haterm.py [SEED [CASES]]      BOTH=ref compares the reference with itself; BASE= apart for runs side by side
from common import *
import json, random, socket
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(HERE, "../../compare-http-exchanges/scripts"))
import haterm_random  # noqa: E402

FIXED = ["/?s=10", "/?s=0", "/", "/?", "/?r=404&s=2", "/?r=101&s=2", "/?r=100&s=2", "/?r=199&s=2", "/?r=204&s=2",
         "/?r=304&s=2", "/?r=0&s=2", "/?r=99&s=2", "/?r=-1&s=2", "/?r=99999&s=2", "/?r=65636&s=2", "/?k=1&s=5",
         "/?b=0&s=5", "/?b=3&s=5", "/?b=9&s=5", "/?C=1&s=1", "/?K=0&s=1", "/?s=10&a=4", "/?s=10&a=0",
         "/?s=10&a=4&G=1", "/?s=40000", "/?s=40000&k=1&v=0", "/?s=3000&p=1000&v=0", "/?s=3&P=200", "/?s=3&t=200",
         "/?s=-1&a=20", "/?s=1m&v=0", "/?s=100k&a=70000&v=0", "/?s=5&t=1500", "/?s=16k&b=100&v=0"]


def case(seed, n):
    """One request: what the gateway takes in one HTTP/1 request."""
    r = random.Random(seed * 100000 + n)
    head, body = haterm_random.request(r, True)
    head = head.replace(b"HTTP/1.0\r\n", b"HTTP/1.1\r\n").replace(b"\r\n", b"\r\nhost: a.example\r\n", 1)
    # A share of the answers is drawn anew with every request.
    head = re.sub(rb"F=(500|[12])(?![0-9])", b"F=1000", head)
    return head, body


def dechunk(data):
    """The pieces a chunked body comes in follow from the reads, at the client."""
    top, _, rest = data.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" not in top.lower():
        return data
    body = b""
    while True:
        size, sep, after = rest.partition(b"\r\n")
        try:
            size = int(size, 16)
        except ValueError:
            return top + b" body " + body + b" cut " + rest[:20]
        if size == 0:
            return top + b" body " + body + b" end " + after
        body, rest = body + after[:size], after[size + 2:]


def draw(seed, count):
    fixed = [(("GET %s HTTP/1.1\r\nhost: a.example\r\nconnection: close\r\n\r\n" % u).encode(), b"") for u in FIXED]
    fixed += [(("%s /?s=9 HTTP/1.1\r\nhost: a.example\r\nconnection: close\r\n\r\n" % m).encode(), b"")
              for m in ["HEAD", "OPTIONS", "DELETE"]]
    return ([] if os.environ.get("NOFIXED") else fixed) + [case(seed, n) for n in range(count)]


def run(port, one):
    head, body = one
    out = haterm_random.run(port, ([(head, body)], False))
    data, end = out
    if not isinstance(data, bytes):
        return (data + " " + end).encode()
    return norm(dechunk(data)) + b" " + end.encode()


def server_of(port):
    return f"""global
  limited-quic
  node n1
  nbthread 2
  stats socket {W}/s{port}.sock level admin
defaults
  mode haterm
  timeout client 3s
frontend f
  bind quic4@127.0.0.1:{port} ssl crt {W}/s.pem alpn h3
"""


def stats(port):
    s = socket.socket(socket.AF_UNIX)
    s.connect(f"{W}/s{port}.sock")
    s.sendall(b"show stat\n")
    out = b""
    while True:
        b = s.recv(65536)
        if not b:
            break
        out += b
    rows = out.decode().splitlines()
    names = rows[0].lstrip("# ").split(",")
    keep = ["stot", "bin", "hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other",
            "req_tot", "conn_tot", "dreq", "ereq", "h3req"]
    return [{k: v for k, v in zip(names, row.split(",")) if k in keep} for row in rows[1:] if row.startswith("f,FRONT")]


def side(binary, name, cases, port, http):
    server = start(binary, server_of(port), f"{name}-srv")
    client = start(REF, client_cfg(http, port, reuse="  http-reuse never"), f"{name}-cli")
    try:
        wait_port(http)
        time.sleep(0.3)
        with ThreadPoolExecutor(8) as pool:
            out = list(pool.map(lambda c: run(http, c), cases))
        time.sleep(1.5)
        counted = stats(port)
        alive = server.poll() is None
    finally:
        for p in (server, client):
            p.kill()
            p.wait()
    logs = {}
    for line in open(f"{W}/{name}-cli.log"):
        m = re.search(r" g b/s [-0-9/+]+ (-?\d+) \+?\d+ - - (\S{4}) .*\"(.*)\"$", line.rstrip("\n"))
        if m:
            logs.setdefault(m.group(3), []).append("%s %s" % m.group(1, 2))
    return out, {k: sorted(v) for k, v in logs.items()}, counted, alive


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    other = REF if os.environ.get("BOTH") == "ref" else OURS
    cases = draw(seed, count)
    with ThreadPoolExecutor(2) as pool:
        a = pool.submit(side, REF, "a", cases, BASE + 1, BASE + 2)
        b = pool.submit(side, other, "b", cases, BASE + 3, BASE + 4)
        a, b = a.result(), b.result()
    different = [n for n in range(len(cases)) if a[0][n] != b[0][n]]
    for n in different[:int(os.environ.get("MOST", 8))]:
        print("case", n, cases[n][0][:200], len(cases[n][1]))
        print("    ", a[0][n][:120], len(a[0][n]), a[0][n][-160:])
        print("    ", b[0][n][:120], len(b[0][n]), b[0][n][-160:])
    logs = sorted(k for k in set(a[1]) | set(b[1]) if a[1].get(k) != b[1].get(k))
    for k in logs[:int(os.environ.get("MOST", 8))]:
        print("log", k[:100], a[1].get(k), b[1].get(k))
    print("counters", a[2], "" if a[2] == b[2] else "DIFFER %s" % b[2])
    print("seed %d: %d cases, %d answers differ, %d log lines; alive %s" % (seed, len(cases), len(different), len(logs),
                                                                        [a[3], b[3]]))
    ids = [str(n) for n in range(len(cases))]
    print("SAMPLE " + json.dumps({"cases": ids, "reached": [n for n in ids if a[0][int(n)].startswith(b"HTTP/1.")],
                                  "differ": [str(n) for n in different], "crashed": [] if a[3] else ids}))


if __name__ == "__main__":
    main()
