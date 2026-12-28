#!/usr/bin/env python3
"""Lines built where a stream has no transaction or no stream at all: random log formats of fetches, `log-steps`,
listeners and clients; answers, log lines and counters of both programs.

    log_steps_accept.py <reference haproxy> <ours> <first seed> [seeds, 40]

A fetch of HTTP in the line of `log-steps accept` makes the transaction and the stream is not made; before it no
fetch sees a request; a connection which never gets a stream answers no fetch of a stream. Ports are random: with
fixed ones a proxy of somebody else's takes a share of the connections and the counters stay 0.
"""
import concurrent.futures, csv, ctypes, io, os, random, re, shutil, signal, socket, subprocess, sys, tempfile, time

# Fetches of a response, of the stream, of the connection and of the session; a log format takes no other.
FETCHES = """method capture.req.method capture.req.uri status server_status txn.status http_first_req
txn.id32 be_id be_name fe_name srv_name txn.timer.total,add(250),div(500) txn.timer.user bc.timer.connect
req.timer.queue res.timer.data,add(7) bc_be_queue bc_srv_queue txn.conn_retries fc.timer.total,mul(0) fc_http_major
fc_nb_streams fc_rcvd_proxy fc_settings_streams_limit dst dst_is_local src_is_local dst_conn fe_conn fe_req_rate
fe_client_timeout be_server_timeout act_conn,mul(0) fs.id bs.id fs.aborted txn.sess_term_state term_events
fc_err fc_err_str bytes_in str(a)""".split()
# Those a unique-id format takes, which `%ID` of the line evaluates.
UID = """method path url query req.hdr(host) hdr_cnt(x) cookie(a) base req.body_len url_param(q) status
capture.req.uri path_beg""".split()
# Those whose value at the close of a request says more about the clock or about what is not ours to copy.
ALIASES = "%ST %tsc %B %U %ci %fi %b %s %ft %rc %sq %bq %HM %HU %HV %hr %hs %CC %CS".split()
STEPS = ["accept", "close", "accept,close", "accept,request,close", "accept,response,close", "request,close", "all"]
CLIENTS = {
    "good": [b"GET /a?q=1 HTTP/1.1\r\nHost: a\r\ncookie: a=1\r\n\r\n", b"GET /b HTTP/1.1\r\nHost: a\r\nconnection: close\r\n\r\n"],
    "garbage": [b"garbage\r\n\r\n"],
    "silent": [],
    "partial": [b"GET / HT"],
}
H2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\x04\0\0\0\0\0" + b"\0\0\x06\x01\x05\0\0\0\x01\x82\x86\x84\x41\x01a"


def tied():
    """The proxy ends with the script, also where that is killed: a `timeout` leaves no `finally`."""
    ctypes.CDLL(None).prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG


def free_port():
    while True:
        p = random.SystemRandom().randrange(10000, 30000)
        with socket.socket() as s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            try:
                s.bind(("127.0.0.1", p))
                u.bind(("127.0.0.1", p))
                return p
            except OSError:
                pass


def case(seed):
    r = random.Random(seed)
    mode = r.choice(["http", "http", "http", "tcp"])
    front = r.choice(["h1", "h1", "h2", "proxy"]) if mode == "http" else r.choice(["h1", "proxy"])
    client = r.choice(["good", "good", "garbage", "silent", "partial"]) if front != "h2" else r.choice(["good", "silent", "garbage"])
    steps = r.choice(STEPS)
    names = r.sample(FETCHES, r.choice([1, 1, 2, 4]))
    fields = " ".join(f"{i}=%[{n}]" for i, n in enumerate(names))
    fields += " " + " ".join(r.sample(ALIASES, r.randrange(4)))
    options = [o for o in ("option dontlognull", "option dontlog-normal") if r.random() < 0.1]
    if r.random() < 0.3:
        options.append(f'error-log-format "E %ST %tsc {fields}"')
    unique = r.random() < 0.15
    if unique:
        options.append(f'unique-id-format "%[{r.choice(UID)}]"')
        fields += " %ID"
    return mode, front, client, steps, fields, options


def run(binary, seed):
    mode, front, client, steps, fields, options = case(seed)
    port, log_port = free_port(), free_port()
    d = tempfile.mkdtemp(prefix="lsa-")
    bind = {"h1": "", "h2": " proto h2", "proxy": " accept-proxy"}[front]
    backend = "http-request return status 200" if mode == "http" else "default_backend b"
    text = f"""global
    stats socket {d}/s
    nbthread 1
defaults
    mode {mode}
    timeout client 300ms
    timeout server 1s
    timeout connect 100ms
    retries 0
frontend f
    bind 127.0.0.1:{port}{bind}
    log 127.0.0.1:{log_port} format raw local0
    log-format "L %OG %ST %tsc {fields}"
    log-steps {steps}
    """ + "\n    ".join(options) + f"\n    {backend}\nbackend b\n    server x 127.0.0.1:1\n"
    open(d + "/c.cfg", "w").write(text)
    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(("127.0.0.1", log_port))
    out = []
    proc = subprocess.Popen([binary, "-db", "-f", d + "/c.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, preexec_fn=tied)
    try:
        for _ in range(200):
            if proc.poll() is not None:
                break
            with socket.socket(socket.AF_UNIX) as probe:
                if probe.connect_ex(d + "/s") == 0:
                    break
            time.sleep(0.02)
        time.sleep(0.1)
        if proc.poll() is not None:
            said = proc.stderr.read().decode(errors="replace").replace(d, "D")
            return ["refused " + re.sub(r"\(\d+\)", "", l) for l in said.splitlines() if "ALERT" in l], text
        s = socket.create_connection(("127.0.0.1", port))
        s.settimeout(1.5)
        sent = [H2] if front == "h2" and client == "good" else CLIENTS[client]
        head = [b"PROXY TCP4 10.0.0.1 10.0.0.2 1000 80\r\n"] if front == "proxy" else []
        got = b""
        try:
            for part in head + sent:
                s.sendall(part)
                time.sleep(0.1)
            while True:
                piece = s.recv(4096)
                if not piece:
                    break
                got += piece
        except OSError:
            pass  # a reset or the end of the wait
        s.close()
        if front == "h2":
            kinds, at = [], 0
            while at + 9 <= len(got):
                size = int.from_bytes(got[at : at + 3], "big")
                kinds.append(got[at + 3])
                at += 9 + size
            out.append(f"frames {[k for k in kinds if k in (1, 3, 7)]}")
        else:
            out.append("answer " + b"|".join(re.findall(rb"HTTP/1\.1 (\d+)", got)).decode())
        time.sleep(0.15)
        sink.settimeout(0.25)
        try:
            while True:
                out.append("log " + sink.recv(65535).decode(errors="replace").strip())
        except OSError:
            pass
        table = b""
        try:
            c = socket.socket(socket.AF_UNIX)
            c.connect(d + "/s")
            c.sendall(b"show stat\n")
            while True:
                piece = c.recv(65536)
                if not piece:
                    break
                table += piece
        except OSError:
            out.append(f"no stats socket, status {proc.poll()}")
        for row in csv.DictReader(io.StringIO(table.decode().lstrip("# "))):
            if row["pxname"] == "f":
                keys = ("stot", "req_tot", "ereq", "eint", "hrsp_2xx", "hrsp_4xx", "hrsp_5xx", "dreq")
                out.append("stat " + " ".join(f"{k}={row.get(k, '')}" for k in keys))
        out.append(f"alive {proc.poll() is None}")
    finally:
        proc.kill()
        proc.wait()
        sink.close()
        shutil.rmtree(d, True)
    out = [l.replace(str(port), "PORT") for l in out]
    return [re.sub(r"(lsa-[^/ ]*|127\.0\.0\.1:\d+)", "X", l) for l in out], text


def main():
    reference, ours, first = sys.argv[1], sys.argv[2], int(sys.argv[3])
    seeds = range(first, first + (int(sys.argv[4]) if len(sys.argv) > 4 else 40))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        pairs = list(pool.map(lambda n: (n, run(reference, n), run(ours, n)), seeds))
    # A case on which the reference does not stay up says nothing: left out.
    out = [n for n, a, _ in pairs if any(l.startswith("no stats") for l in a[0])]
    pairs = [p for p in pairs if p[0] not in out]
    bad = [(n, a, b) for n, a, b in pairs if a[0] != b[0]]
    for n, a, b in bad:
        print("seed", n, "DIFFERS")
        print(a[1])
        print(" ref ", a[0])
        print(" ours", b[0])
    refused = sum(a[0][:1] != [] and a[0][0].startswith("refused") for _, a, _ in pairs)
    print(f"{len(pairs)} seeds, {len(bad)} differ, {refused} refused, {len(out)} left out")


if __name__ == "__main__":
    main()
