#!/usr/bin/env python3
"""Runs cases of cases.py against the reference and ours side by side.

    python3 -B run.py REF OURS [CASE...]      # diffs; all cases without names
    python3 -B run.py --show REF OURS CASE    # prints both transcripts
"""
import concurrent.futures
import difflib
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "compare-resolvers"))
import cases  # noqa: E402
import dns  # noqa: E402
import server  # noqa: E402


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


def cli(path, command, timeout=10):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(path)
    s.sendall(command.encode() + b"\n")
    out = b""
    while True:
        more = s.recv(65536)
        if not more:
            break
        out += more
    s.close()
    return out.decode("latin-1")


def served(port):
    """The subject, issuer, names and key of what the bind line serves."""
    pem = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
                          "-servername", "a.example.com", "-showcerts"],
                         input=b"", capture_output=True, timeout=15).stdout
    count = pem.count(b"BEGIN CERTIFICATE")
    text = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer", "-ext",
                           "subjectAltName"], input=pem, capture_output=True, timeout=15).stdout
    return f"chain of {count}: " + " ".join(text.decode().split())


def names(srv, rules, asked):
    """The name server of a case. `rules` says what a domain gets: `good`
    (default), `wrong`, `nx`, `silent`, `servfail`, `empty`, `two` (a second,
    wrong record before the right one) or ("late", N, what) for the queries
    before the Nth."""
    def answer(query, tcp, times):
        asked.add((query.name, query.kind))
        label, _, domain = query.name.partition(".")
        what = rules.get(domain, "good")
        if isinstance(what, tuple):
            what = what[2] if times < what[1] else "good"
        if what == "silent":
            return []
        if what in ("nx", "servfail"):
            return [(0, dns.reply(query, rcode=3 if what == "nx" else 2))]
        texts = []
        if what == "wrong":
            texts = ["not-the-token"]
        elif what in ("good", "two"):
            texts = (["something else"] if what == "two" else []) + \
                (srv.records(domain) or ["issuer; accounturi=x"])
        records = [dns.record(query.name, dns.TXT, bytes([len(t)]) + t.encode()) for t in texts]
        return [(0, dns.reply(query, records))]
    return dns.Server(answer)


def one(binary, side, case, keep):
    d = tempfile.mkdtemp(prefix=f"acme-{case['name']}-{side}-")
    out = []
    log = []
    acme_port, http_port, https_port = free_ports(3)
    say = out.append
    srv = server.Server(d, acme_port, http_port, rules=case.get("rules", ()),
                        days=case.get("days", 90), say=say, eab_key=case.get("eab_key"),
                        issuers=case.get("issuers", ("ca.example",)), tls=case.get("tls"))
    asked = set()
    ns = names(srv, case["dns"], asked) if "dns" in case else None
    proc = None
    try:
        config = cases.config(case, d, acme_port, http_port, https_port, srv,
                              ns.port if ns else 0)
        with open(d + "/haproxy.cfg", "w") as f:
            f.write(config)
        command = [binary, "-f", "haproxy.cfg", "-db"]
        if case.get("empty_resolv_conf"):
            # In a mount namespace of its own, which needs root.
            open(d + "/resolv.conf", "w").close()
            command = ["unshare", "-m", "sh", "-c",
                       'mount --bind resolv.conf /etc/resolv.conf && exec "$@"', "sh", *command]
        proc = subprocess.Popen(command, cwd=d,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def read():
            for line in proc.stdout:
                log.append(line.decode("latin-1").rstrip("\n"))
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        sock = d + "/sock"
        for _ in range(200):
            if os.path.exists(sock) or proc.poll() is not None:
                break
            time.sleep(0.05)
        if proc.poll() is None:
            case.get("script", cases.renew)(Ctx(d, sock, https_port, srv, say, proc, log))
    except Exception as e:  # part of the result
        say(f"!!! {type(e).__name__}: {e}")
    finally:
        if proc:
            if proc.poll() is None:
                # A coverage build (../upstream/ref-cov) writes its counts
                # only where it exits by itself.
                stop = signal.SIGUSR1 if "GCOV_PREFIX" in os.environ else signal.SIGTERM
                proc.send_signal(stop)
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            else:
                say(f"!!! exited with {proc.returncode}")
            reader.join(5)
        srv.close()
        if ns:
            ns.stopped = True
            say(f"=== asked {sorted(asked)}")
    checked = [line for line in out if line.startswith("--- validation")]
    out = [line for line in out if not line.startswith("--- validation")] + sorted(checked)
    say = out.append
    say("=== log")
    out.extend(log)
    text = normal("\n".join(out), d, acme_port, http_port, https_port)
    if not keep:
        shutil.rmtree(d, ignore_errors=True)
    return text


class Ctx:
    def __init__(self, d, sock, https, srv, say, proc, log):
        self.log = log
        self.dir, self.sock, self.https, self.server = d, sock, https, srv
        self.say, self.proc = say, proc

    def cli(self, command):
        self.say(f"$ {command}")
        answer = cli(self.sock, command)
        # An empty answer would land anywhere between what the server says.
        if answer.strip():
            self.say(answer.rstrip("\n"))
        return answer

    def served(self):
        self.say("served: " + served(self.https))

    def logged(self, what, count=1, limit=20):
        """Until `count` lines of the log say `what`."""
        end = time.monotonic() + limit
        while time.monotonic() < end and self.proc.poll() is None:
            if sum(what in line for line in self.log) >= count:
                return
            time.sleep(0.1)
        self.say(f"(no {count} lines of {what!r} after {limit}s)")

    def wait(self, limit=60, quiet=False):
        """Until no task runs."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            if "\tRunning\t" not in cli(self.sock, "acme status"):
                return
            time.sleep(0.25)
        self.say(f"(still running after {limit}s)")


def normal(text, d, *ports):
    text = re.sub(r"acme_ctx=0x[0-9a-f]+", "acme_ctx=P", text)
    text = re.sub(r"<\d+>\[\d\d\|(?=acme)", "[--|", text)
    text = text.replace(d, "$D")
    text = re.sub(r"(path to executable is |\[)/\S*/haproxy", r"\1haproxy", text)
    for port, name in zip(ports, ("$ACME", "$HTTP", "$HTTPS")):
        text = re.sub(rf"\b{port}\b", name, text)
    # The key of an account is new in every run.
    text = re.sub(r"('INVALID [\w-]+)\.[\w-]+'", r"\1.<thumbprint>'", text)
    # Times, client ports and timers.
    text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", "<date>", text)
    text = re.sub(r"\d+d \d+h\d\dm\d\ds", "<duration>", text)
    text = re.sub(r"127\.0\.0\.1:\d{4,5} \[[^]]*\]", "127.0.0.1:<port> [<date>]", text)
    text = re.sub(r"\[\d\d/\w{3}/\d{4}:[\d:.]+\]", "[<date>]", text)
    text = re.sub(r"(?<= )-?\d+/-?\d+/-?\d+/-?\d+/\+?\d+(?= )", "<timers>", text)
    text = re.sub(r"\(\d+\) : ", "(pid) : ", text)
    text = re.sub(r"at position \d+ is empty", "at position <n> is empty", text)
    text = re.sub(r"(<timers> \d+) \d+ (.*/cert/)", r"\1 <size> \2", text)
    text = re.sub(r"after [01]s$", "after ~0s", text, flags=re.M)
    text = re.sub(r'((?:thumbprint |dns-01-record "|TXT record to "|expected "))[\w-]{43}',
                  r"\1<digest>", text)
    text = re.sub(r"^<0>[\dT:.+-]+ ", "<0><time> ", text, flags=re.M)
    return text


def main():
    args = sys.argv[1:]
    show = keep = False
    while args and args[0].startswith("--"):
        flag = args.pop(0)
        show |= flag == "--show"
        keep |= flag == "--keep"
    ref, ours, names = args[0], os.path.abspath(args[1]), args[2:]
    todo = [c for c in cases.CASES if not names or c["name"] in names]
    # The binary is copied once, so that a build beside does not change it.
    tmp = tempfile.mkdtemp(prefix="acme-bin-")
    shutil.copy(ours, tmp + "/haproxy")
    subprocess.run(["strip", tmp + "/haproxy"])
    ours = tmp + "/haproxy"
    different = []
    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        jobs = {c["name"]: (pool.submit(one, ref, "c", c, keep), pool.submit(one, ours, "rs", c, keep))
                for c in todo}
        for name, (a, b) in jobs.items():
            a, b = a.result(), b.result()
            if show:
                print(f"######## {name}: reference\n{a}\n######## {name}: ours\n{b}")
            if a != b:
                different.append(name)
                print(f"######## {name} differs")
                for line in difflib.unified_diff(a.split("\n"), b.split("\n"), "reference", "ours",
                                                 lineterm="", n=3):
                    print(line)
            else:
                print(f"same: {name} ({a.count(chr(10))} lines)")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"{len(todo) - len(different)} of {len(todo)} the same; differ: {' '.join(different)}")


if __name__ == "__main__":
    main()
