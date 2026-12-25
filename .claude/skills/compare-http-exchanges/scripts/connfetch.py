#!/usr/bin/env python3
"""Fetches about connections and streams, per protocol: what the reference and ours answer for HTTP/1, HTTP/2 and
HTTP/3 clients, towards HTTP/1 and HTTP/2 servers, and for TCP mode, in request rules, response rules and logs.

  connfetch.py [--ours PATH] [--only KIND,..] [--show]

The origin server and the HTTP/3 client are a reference haproxy of its own, the same for both runs.
"""
import argparse, os, re, resource, socket, subprocess, sys, tempfile, time

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
REF = "/home/user/upstream/ref/haproxy"

REQUEST = """src_is_local fc_src_is_local dst_is_local fc_dst_is_local dst_conn fc_http_major fc_nb_streams
fc_rcvd_proxy fc_settings_streams_limit bc_http_major bc_nb_streams bc_settings_streams_limit bc_src bc_dst
bc_src_port bc_dst_port fs.id bs.id fs.aborted bs.aborted fs.rst_code bs.rst_code fc_unacked fc_sacked fc_lost
fc_retrans fc_fackets fc_reordering fc_rtt fc_rttvar bc_rtt(us) bc_rttvar last_rule_line last_entity
waiting_entity txn.id32 accept_date accept_date(ms) request_date request_date(us)
internal.strm.is_htx method capture.req.uri cur_max_retries""".split()
HTX = """internal.htx.nbblks internal.htx.size internal.htx.data internal.htx.used internal.htx.free
internal.htx.free_data internal.htx.has_eom""".split()
for pos in ("head", "tail", "first", "0", "1", "3", "9"):
    for what in ("type", "size", "start_line", "hdrname", "hdrval", "data"):
        HTX.append(f"internal.htx_blk.{what}({pos})")
ALL = REQUEST + HTX


def early(e):
    """Whether a request rule may name it: nothing about the server's side is there yet."""
    return not e.startswith(("bc_", "bs.")) and e != "cur_max_retries"


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def normalize(name, value):
    if value in ("", None):
        return value
    base = name.split("(")[0]
    if base in ("accept_date", "request_date"):
        return "DATE%d" % len(value)
    if base in ("fc_rtt", "fc_rttvar", "bc_rtt", "bc_rttvar"):
        return "N" if value.isdigit() else value
    if base in ("bc_src_port", "bc_dst_port"):
        return "PORT" if value.isdigit() else value
    value = re.sub(r"(last_entity|:)(\d{4,})", r"\1N", value)
    value = re.sub(r"/tmp/[^:]*/", "DIR/", value)
    return value


def config(ports, directory, ours_dir):
    lines = ["global", "    thread-groups 1", "    nbthread 2", "    tune.http.maxhdr 1000", "    tune.bufsize 65536","    log stdout len 65535 format raw local0",
             "    tune.h2.fe.max-concurrent-streams 30", "defaults", "    log global",
             "    timeout client 5s", "    timeout server 5s", "    timeout connect 2s"]
    for front, bind in (("h1", f"bind 127.0.0.1:{ports['h1']}"), ("h2", f"bind 127.0.0.1:{ports['h2']} proto h2"),
                        ("h3", f"bind quic4@127.0.0.1:{ports['h3']} ssl crt {directory}/cert.pem alpn h3")):
        lines += [f"frontend {front}", "    mode http", f"    {bind}", "    option http-buffer-request",
                  "    http-request set-var(txn.be) req.hdr(x-be)", "    use_backend %[var(txn.be)]",
                  "    default_backend s1"]
        fmt = " ".join(f"l{i}=%{{+Q}}[{e}]" for i, e in enumerate(REQUEST) if e != "cur_max_retries")
        lines.append(f'    log-format "{front} {fmt.replace(chr(34), chr(92) + chr(34))}"')
        for i, e in enumerate(ALL):
            if early(e):
                lines.append(f"    http-request set-var-fmt(txn.q{i}) %[{e}]")
    for be, server in (("s1", f"server a 127.0.0.1:{ports['o1']}"),
                       ("s2", f"server a 127.0.0.1:{ports['o2']} proto h2")):
        lines += [f"backend {be}", "    mode http", f"    {server}"]
        for i, e in enumerate(ALL):
            lines.append(f"    http-response set-header q{i} %[var(txn.q{i})]")
            lines.append(f"    http-response set-header r{i} %[{e}]")
    tcp = " ".join(f"l{i}=%{{+Q}}[{e}]" for i, e in enumerate(REQUEST) if e != "cur_max_retries")
    lines += ["frontend ftcp", "    mode tcp", f"    bind 127.0.0.1:{ports['tcp']}", "    default_backend btcp",
              "    tcp-request inspect-delay 1s", "    tcp-request content accept if { req.len gt 0 }"]
    lines += [f"    tcp-request content set-var-fmt(sess.q{i}) %[{e}]" for i, e in enumerate(REQUEST) if early(e)]
    lines.append(f'    log-format "tcp {tcp} " ')
    lines += ["backend btcp", "    mode tcp", f"    server a 127.0.0.1:{ports['o1']}",
              "    tcp-response content accept if { res.len gt 0 }"]
    return "\n".join(lines) + "\n"


def origin_config(ports, directory):
    return f"""global
    expose-experimental-directives
    nbthread 1
    tune.http.maxhdr 1000
    tune.bufsize 65536
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 2s
frontend o1
    bind 127.0.0.1:{ports['o1']}
    http-request return status 200 content-type text/plain string hello
frontend o2
    bind 127.0.0.1:{ports['o2']} proto h2
    http-request return status 200 content-type text/plain string hello
frontend gw
    bind 127.0.0.1:{ports['gw']}
    default_backend q
backend q
    server px quic4@127.0.0.1:{ports['h3']} ssl verify none alpn h3 sni str(localhost)
"""


def wait_port(port, proc):
    for _ in range(100):
        if proc.poll() is not None:
            raise SystemExit("a proxy did not start")
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise SystemExit("nobody listens")


def request(port, be, body=b""):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.settimeout(5)
    head = b"POST /p?a=1 HTTP/1.1\r\nhost: h.example\r\nx-be: %s\r\nx-one: 1\r\ncontent-length: %d\r\n\r\n" % (
        be.encode(), len(body))
    s.sendall(head + body)
    data = b""
    while b"hello" not in data:
        more = s.recv(65536)
        if not more:
            break
        data += more
    s.close()
    return data


def curl(args):
    return subprocess.run(["curl", "-s", "-i", "--max-time", "5"] + args, capture_output=True).stdout


def fetch(kind, ports):
    proto, be = kind.split("-")
    if proto == "h1":
        return request(ports["h1"], be, b"abc")
    if proto == "tcp":
        return request(ports["tcp"], be, b"abc")
    base = ["-H", f"x-be: {be}", "-H", "x-one: 1", "-d", "abc"]
    if proto == "h2":
        return curl(["--http2-prior-knowledge"] + base + [f"http://127.0.0.1:{ports['h2']}/p?a=1"])
    return curl(base + [f"http://127.0.0.1:{ports['gw']}/p?a=1"])


KINDS = ["h1-s1", "h1-s2", "h2-s1", "h2-s2", "h3-s1", "h3-s2", "tcp-s1"]


def run(exe, ports, directory, kinds):
    path = os.path.join(directory, "cfg")
    with open(path, "w") as f:
        f.write(config(ports, directory, directory))
    log = open(os.path.join(directory, "log"), "w+b")
    proc = subprocess.Popen([exe, "-f", path, "-db"], stdout=log, stderr=subprocess.STDOUT)
    results = {}
    try:
        try:
            wait_port(ports["h1"], proc)
        except SystemExit:
            log.seek(0)
            sys.exit(log.read().decode("latin1")[-3000:])
        time.sleep(0.3)
        log.seek(0, os.SEEK_END)
        skip = log.tell()  # the line of the probe connection
        for kind in kinds:
            data = fetch(kind, ports)
            headers = {}
            for line in data.split(b"\r\n\r\n")[0].split(b"\r\n")[1:]:
                name, _, value = line.decode("latin1").partition(":")
                headers[name.lower()] = value.strip()
            results[kind] = {"status": data.split(b"\r\n")[0].decode("latin1")[-3:], "headers": headers}
            time.sleep(0.2)
    finally:
        proc.terminate()
        proc.wait(5)
    log.seek(skip)
    for line in log.read().decode("latin1").splitlines():
        m = re.match(r"(h1|h2|h3|tcp) l0=", line)
        if not m:
            continue
        found = dict(re.findall(r'l(\d+)=("(?:[^"\\]|\\.)*"|-)', line))
        for kind in kinds:
            if kind.startswith(m[1]) and "log" not in results[kind]:
                results[kind]["log"] = found
                break
    return results


def values(result, kind):
    out = {}
    names = REQUEST if kind.startswith("tcp") else ALL
    for i, e in enumerate(names):
        if not kind.startswith("tcp"):
            for phase, p in (("req", "q"), ("res", "r")):
                out[(phase, e)] = normalize(e, result["headers"].get(f"{p}{i}"))
        if e in REQUEST:
            out[("log", e)] = normalize(e, result.get("log", {}).get(str(i), "").strip('"'))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ours", default="target/debug/haproxy")
    ap.add_argument("--only")
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()
    kinds = args.only.split(",") if args.only else KINDS
    with tempfile.TemporaryDirectory(prefix="connfetch-") as directory:
        subprocess.run(f"openssl req -x509 -newkey rsa:2048 -keyout {directory}/k -out {directory}/c -days 2 -nodes "
                       f"-subj /CN=localhost 2>/dev/null && cat {directory}/c {directory}/k > {directory}/cert.pem",
                       shell=True, check=True)
        ports = {k: free_port() for k in ("h1", "h2", "tcp", "o1", "o2", "gw")}
        ports["h3"] = free_port(socket.SOCK_DGRAM)
        with open(f"{directory}/origin.cfg", "w") as f:
            f.write(origin_config(ports, directory))
        origin = subprocess.Popen([REF, "-f", f"{directory}/origin.cfg", "-db"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        try:
            wait_port(ports["gw"], origin)
            ref = run(REF, ports, directory, kinds)
            if args.show:
                for kind in kinds:
                    print("==", kind, ref[kind]["status"], "log" in ref[kind])
                    for key, value in values(ref[kind], kind).items():
                        if value not in (None, ""):
                            print("  ", *key, repr(value))
                return
            ours = run(os.path.abspath(args.ours), ports, directory, kinds)
        finally:
            origin.terminate()
            origin.wait(5)
    bad = 0
    for kind in kinds:
        a, b = values(ref[kind], kind), values(ours[kind], kind)
        same = sum(1 for k in a if a[k] == b.get(k))
        present = sum(1 for k in a if a[k] not in (None, "") and a[k] == b.get(k))
        diff = [k for k in a if a[k] != b.get(k)]
        print(f"== {kind}: status {ref[kind]['status']}/{ours[kind]['status']} log {'log' in ref[kind]}/"
              f"{'log' in ours[kind]}: {same} of {len(a)} same, {present} of them with a value")
        for k in diff:
            print(f"   {k[0]} {k[1]}: ref={a[k]!r} ours={b.get(k)!r}")
        bad += len(diff)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
