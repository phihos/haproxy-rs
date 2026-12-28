#!/usr/bin/env python3
"""Random comparison of `trace ssl` over the handshakes of a `bind` line.

    traces.py <ref> <ours> <first seed> <last seed>   or   traces.py <ref> <ours> show <seed>

Each seed is a `bind` line (certificate, strict-sni, client verification,
minimum version), a client (server name, version, client certificate, one which
leaves at once or sends nonsense) and a level and verbosity. Compared are the
lines of the levels error to state, the connection's address left out.
"""
import concurrent.futures
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

# `LEVELS=012345` compares the lines of data and developer too.
LEVELS = os.environ.get("LEVELS", "0123")


def case(seed):
    rng = random.Random(seed)
    bind = rng.choice(["", "", "strict-sni", "ssl-min-ver TLSv1.3", "verify required ca-file @ca",
                       "verify optional ca-file @ca", "alpn h2,http/1.1", "no-tls-tickets"])
    key = rng.choice(["rsa", "rsa", "ec"])
    client = rng.choice(["-servername a.test", "-servername a.test", "-noservername", "-servername zz.test",
                         "-tls1_2 -servername a.test", "-cert @cl -servername a.test",
                         "-cert @own -servername a.test", "leave", "nonsense"])
    level = rng.choice(["error", "proto", "state", "state", "data", "developer"])
    verbosity = rng.choice(["clean", "clean", "simple", "minimal", "advanced", "complete"])
    return bind, key, client, level, verbosity


def certificate(d, name, subject, kind):
    args = ["-newkey", "rsa:2048"] if kind == "rsa" else ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
    subprocess.run(["openssl", "req", "-x509", *args, "-nodes", "-keyout", f"{d}/{name}.key", "-out", f"{d}/{name}.crt",
                    "-days", "30", "-subj", f"/CN={subject}", "-addext", f"subjectAltName=DNS:{subject}"],
                   check=True, capture_output=True)
    with open(f"{d}/{name}.pem", "w") as f:
        f.write(open(f"{d}/{name}.crt").read() + open(f"{d}/{name}.key").read())


def certificates():
    d = tempfile.mkdtemp(prefix="trace-ssl-certs-")
    for kind in ["rsa", "ec"]:
        certificate(d, kind, "a.test", kind)
    certificate(d, "cl", "client.test", "rsa")
    return d


def run(binary, seed, certs):
    bind, key, client, level, verbosity = case(seed)
    d = tempfile.mkdtemp(prefix="trace-ssl-")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    bind = bind.replace("@ca", f"{certs}/cl.crt")
    with open(f"{d}/h.cfg", "w") as f:
        f.write(f"""global
  nbthread 1
traces
  trace ssl sink stderr level {level} verbosity {verbosity} start now
defaults
  mode http
  timeout client 3s
  timeout server 3s
  timeout connect 3s
frontend fe
  bind 127.0.0.1:{port} ssl crt {certs}/{key}.pem {bind}
  http-request return status 200
""")
    with open(f"{d}/err", "wb") as err:
        p = subprocess.Popen([binary, "-db", "-f", f"{d}/h.cfg"], stdout=subprocess.DEVNULL, stderr=err)
    try:
        time.sleep(0.3)
        if client in ("leave", "nonsense"):
            with socket.create_connection(("127.0.0.1", port), 2) as s:
                if client == "nonsense":
                    s.sendall(b"GET / HTTP/1.1\r\n\r\n")
                    time.sleep(0.2)
        else:
            args = client.replace("@cl", f"{certs}/cl.pem").replace("@own", f"{certs}/rsa.pem").split()
            try:
                subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-quiet", *args],
                               input=b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", capture_output=True,
                               timeout=3)
            except subprocess.TimeoutExpired:
                pass
        time.sleep(0.3)
    except OSError:
        pass
    finally:
        p.kill()
        p.wait()
    with open(f"{d}/err", "rb") as f:
        out = f.read().decode("latin1")
    shutil.rmtree(d)
    found = []
    for line in out.split("\n"):
        line = re.sub(r"^<\d+>", "", line)
        match = re.match(r"\[\d\d\|ssl\|(\d)\|", line)
        if match and match[1] in LEVELS:
            found.append(re.sub(r"conn=0x[0-9a-f]+", "conn=P", line))
    return found


def main():
    ref, ours = sys.argv[1], sys.argv[2]
    certs = certificates()
    try:
        if sys.argv[3] == "show":
            import difflib
            seed = int(sys.argv[4])
            print(case(seed))
            a, b = run(ref, seed, certs), run(ours, seed, certs)
            print("\n".join(difflib.unified_diff(a, b, "ref", "ours", lineterm="", n=2)) or f"equal, {len(a)} lines")
            print("\n".join(a) if not a == b else "")
            return
        seeds = range(int(sys.argv[3]), int(sys.argv[4]))
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            both = lambda s: run(ref, s, certs) != run(ours, s, certs)
            bad = [s for s, differs in zip(seeds, pool.map(both, seeds)) if differs]
        print(f"differ {len(bad)} of {len(seeds)} {bad[:30]}")
    finally:
        shutil.rmtree(certs)


main()
