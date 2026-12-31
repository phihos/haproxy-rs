#!/usr/bin/env python3
"""What is resumed and what is not: a session made on one bind line under one server name is offered to
another (or the same) line under another name, and what the client and the fetches say is compared.

    resume.py REFERENCE OURS [name-part ...]      # -v prints every case
    resume.py REFERENCE OURS random SEED COUNT    # names and lines drawn anew for the second handshake
    resume.py REFERENCE OURS rotate [0]           # `set ssl tls-key` between the two, lines with and without
                                                  # `allow-0rtt`; 0 is `tune.ssl.cachesize 0`

    resume.py REFERENCE OURS --quic OPENSSL ...   # the same over QUIC with an `openssl` of 3.5 (openssl35.sh)

Over QUIC the second handshake alone tells what was resumed: there is no request, so no fetches, no early
data, and the lines with TLS 1.3 only.

A line with `!!` is a case which only we resume: there must be none.
"""
import atexit, concurrent.futures, os, random, re, shutil, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from handshakes import free_ports

BODY = ("R=%[ssl_fc_is_resumed] S=%[ssl_fc_sni] H=%[ssl_fc_has_sni] CU=%[ssl_c_used] CS=%[ssl_c_s_dn] "
        "V=%[ssl_c_verify] F=%[ssl_f_s_dn] A=%[ssl_fc_alpn] P=%[ssl_fc_protocol]")
# The `openssl` with `s_client -quic`, when the bind lines are QUIC ones.
QUIC = None
NAMES = [None, "default.example", "a.test", "b.test", "c.test", "x.example.com", "A.Test", "a.test."]


def certificates(d):
    subprocess.run(["sh", os.path.join(HERE, "pki.sh"), d], check=True)
    def q(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
    def leaf(name, sans, kind="rsa"):
        if kind == "rsa":
            q("genrsa", "-out", name + ".key", "2048")
        else:
            q("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", name + ".key")
        q("req", "-new", "-key", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name)
        open(os.path.join(d, "ext.cnf"), "w").write("subjectAltName=%s\n" % ",".join("DNS:" + s for s in sans))
        q("x509", "-req", "-in", name + ".csr", "-CA", "root.crt", "-CAkey", "root.key", "-CAcreateserial",
          "-out", name + ".crt", "-days", "30", "-extfile", "ext.cnf")
        with open(os.path.join(d, name + ".pem"), "wb") as out:
            for part in (name + ".crt", name + ".key"):
                out.write(open(os.path.join(d, part), "rb").read())
    leaf("ab", ["a.test", "b.test"])
    leaf("ab2", ["a.test", "b.test"])
    leaf("abec", ["a.test", "b.test"], "ec")
    leaf("aonly", ["a.test"])
    leaf("bonly", ["b.test"])
    ca_files(d)
    with open(os.path.join(d, "signer.pem"), "wb") as out:
        for part in ("root.crt", "root.key"):
            out.write(open(os.path.join(d, part), "rb").read())
    open(os.path.join(d, "keys"), "w").write("".join(
        __import__("base64").b64encode(bytes([i]) * 48).decode() + "\n" for i in (1, 2, 3)))


def ca_files(d):
    """CA files for ssl_ctx_hash_store()."""
    def read(name):
        return open(os.path.join(d, name), "rb").read()
    def write(name, data):
        open(os.path.join(d, name), "wb").write(data)
    write("ca-ri.crt", read("root.crt") + read("inter.crt"))
    write("ca-ir.crt", read("inter.crt") + read("root.crt"))
    write("ca-riri.crt", read("root.crt") + read("inter.crt") + read("root.crt") + read("inter.crt"))
    # One which is there twice side by side counts once, behind another subject again.
    write("ca-rrii.crt", read("root.crt") * 2 + read("inter.crt") * 2)
    write("ca-rir.crt", read("root.crt") + read("inter.crt") + read("root.crt"))


# Lines compared with each other alone, under the group they are in.
PARTS = {
    "store": ["ri", "ir", "riri", "rrii", "rir", "r-i", "i-r"],
}


# One line each, compared with "base": what a session of one may do on the other.
VARIANTS = {
    "base": "crt {d}/ab.pem",
    "twin": "crt {d}/ab.pem",
    "othercert": "crt {d}/ab2.pem",
    "eccert": "crt {d}/abec.pem",
    "alpn": "crt {d}/ab.pem alpn http/1.1",
    "alpnx": "crt {d}/ab.pem alpn foo",
    "min13": "crt {d}/ab.pem ssl-min-ver TLSv1.3",
    "max12": "crt {d}/ab.pem ssl-max-ver TLSv1.2",
    "ciphers": "crt {d}/ab.pem ciphers ECDHE-RSA-CHACHA20-POLY1305 ciphersuites TLS_CHACHA20_POLY1305_SHA256",
    "curves": "crt {d}/ab.pem curves P-384",
    "strict": "crt {d}/ab.pem strict-sni",
    "prefer": "crt {d}/ab.pem prefer-client-ciphers",
    "list": "crt-list {d}/l-plain",
    "filter": "crt-list {d}/l-filter",
    "filter2": "crt-list {d}/l-filter2",
    "optional": "crt {d}/ab.pem ca-file {d}/ca.crt verify optional",
    "required": "crt {d}/ab.pem ca-file {d}/ca.crt verify required",
    "reqtwin": "crt {d}/ab.pem ca-file {d}/ca.crt verify required",
    "reqnonames": "crt {d}/ab.pem ca-file {d}/ca.crt verify required no-ca-names",
    "reqverifyfile": "crt {d}/ab.pem ca-verify-file {d}/ca.crt verify required",
    "reqca2": "crt {d}/ab.pem ca-file {d}/ca-inter.crt verify required",
    "reqcrl": "crt {d}/ab.pem ca-file {d}/ca.crt crl-file {d}/root.crl verify required",
    "reqign": "crt {d}/ab.pem ca-file {d}/ca.crt verify required crt-ignore-err 20",
    "reqcaign": "crt {d}/ab.pem ca-file {d}/ca.crt verify required ca-ignore-err all",
    # The same certificate, per name with other settings.
    "split": "crt-list {d}/l-split",
    "splitver": "crt-list {d}/l-splitver",
    "splitcerts": "crt-list {d}/l-certs",
    "early": "crt {d}/ab.pem allow-0rtt",
    "earlytwin": "crt {d}/ab.pem allow-0rtt",
    "gen": "crt {d}/default.pem generate-certificates ca-sign-file {d}/signer.pem",
    "genreq": "crt {d}/default.pem generate-certificates ca-sign-file {d}/signer.pem ca-file {d}/ca.crt verify optional",
    "multi": "crt {d}/default.pem crt {d}/aonly.pem crt {d}/bonly.pem crt {d}/wild.pem",
    "multistrict": "crt {d}/default.pem crt {d}/ab.pem strict-sni",
    "lifetime": "crt {d}/ab.pem tls-ticket-keys {d}/keys no-alpn",
    "ri": "crt {d}/ab.pem ca-file {d}/ca-ri.crt verify required",
    "ir": "crt {d}/ab.pem ca-file {d}/ca-ir.crt verify required",
    "riri": "crt {d}/ab.pem ca-file {d}/ca-riri.crt verify required",
    "rrii": "crt {d}/ab.pem ca-file {d}/ca-rrii.crt verify required",
    "rir": "crt {d}/ab.pem ca-file {d}/ca-rir.crt verify required",
    "r-i": "crt {d}/ab.pem ca-file {d}/ca.crt ca-verify-file {d}/inter.crt verify required",
    "i-r": "crt {d}/ab.pem ca-file {d}/inter.crt ca-verify-file {d}/ca.crt verify required",
}
LISTS = {
    "l-plain": ["{d}/ab.pem"],
    "l-filter": ["{d}/ab.pem a.test"],
    "l-filter2": ["{d}/ab.pem b.test a.test"],
    "l-split": ["{d}/default.pem", "{d}/ab.pem a.test",
                "{d}/ab.pem [verify required ca-file {d}/ca.crt] b.test"],
    "l-splitver": ["{d}/default.pem", "{d}/ab.pem [ssl-max-ver TLSv1.2] a.test",
                   "{d}/ab.pem [alpn foo ciphers ECDHE-RSA-CHACHA20-POLY1305] b.test"],
    "l-certs": ["{d}/default.pem", "{d}/aonly.pem", "{d}/bonly.pem [verify optional ca-file {d}/ca.crt]"],
}
# A QUIC line refuses these, or has no TLS 1.3 left with them.
NOT_OVER_QUIC = {"max12", "splitver"}
# How the sessions travel from one line to another.
MODES = {"own": "", "keys": " tls-ticket-keys {d}/keys", "cache": " no-tls-tickets"}


def udp_ports(count):
    """A TCP port which is free may be one the other proxy has for QUIC."""
    held = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(count)]
    for s in held:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


class Proxy:
    def __init__(self, binary, directory, pki, name):
        lines = [(v, m) for v in VARIANTS for m in MODES if not (v == "lifetime" and m != "own")
                 and not (QUIC and v in NOT_OVER_QUIC)]
        self.ports = dict(zip(lines, udp_ports(len(lines)) if QUIC else free_ports(len(lines))))
        config = ["global", "    tune.ssl.default-dh-param 2048", "defaults", "    mode http",
                  "    timeout client %s" % ("700ms" if QUIC else "3s"), "    timeout server 3s", "    timeout connect 3s"]
        for (v, m), port in self.ports.items():
            options = VARIANTS[v] + MODES[m]
            config += ["frontend %s-%s" % (v, m),
                       "    bind %s127.0.0.1:%d ssl %s%s" % ("quic4@" if QUIC else "", port,
                           options.format(d=pki), " alpn h3" if QUIC and " alpn " not in options else ""),
                       '    http-request return status 200 content-type text/plain lf-string "%s"' % BODY]
        path = os.path.join(directory, name + ".cfg")
        open(path, "w").write("\n".join(config) + "\n")
        self.log = open(os.path.join(directory, name + ".log"), "w")
        self.process = subprocess.Popen([binary, "-f", path], stdout=self.log, stderr=subprocess.STDOUT)
        atexit.register(self.process.kill)
        time.sleep(1.5)
        if self.process.poll() is not None:
            sys.exit("%s did not start:\n%s" % (name, open(self.log.name).read()))


def run(port, version, name, extra, session_out=None, session_in=None):
    command = [QUIC or "openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-ign_eof"]
    # `-quic` takes no option of a version.
    command += ["-quic", "-alpn", "h3"] if QUIC else [version]
    command += ["-servername", name] if name else ["-noservername"]
    command += extra
    if session_out:
        command += ["-sess_out", session_out]
    if session_in:
        command += ["-sess_in", session_in]
    request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
    try:
        p = subprocess.run(command, input=b"" if QUIC or "-early_data" in extra else request,
                           capture_output=True, timeout=8)
        text = p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    out = []
    for line in text.splitlines():
        if "alert number" in line:
            out.append("alert " + line.rsplit(" ", 1)[-1])
        elif line.startswith(("New, ", "Reused, ")):
            out.append(line.split(",")[0])
        elif line.startswith("R="):
            # s_client writes beside the response.
            out.append(re.sub(r"(P=TLSv1\.[23]).*", r"\1", line))
        elif line.startswith("Early data was"):
            out.append(line)
    return " ".join(dict.fromkeys(out))


def one(proxy, directory, pki, number, case):
    version, mode, first, second = case["version"], case["mode"], case["first"], case["second"]
    session = os.path.join(directory, "s%d-%d" % (proxy.number, number))
    cert = ["-cert", pki + "/client.pem", "-key", pki + "/client.pem"]
    a = run(proxy.ports[first[0], mode], version, first[1], cert if case["cert"] else [], session_out=session)
    if not os.path.exists(session):
        return a + " -- no session"
    extra = cert if case["again"] else []
    if case.get("early"):
        data = os.path.join(directory, "early")
        extra = extra + ["-early_data", data]
    b = run(proxy.ports[second[0], mode], case.get("version2", version), second[1], extra, session_in=session)
    os.remove(session)
    return "%s -- %s" % (a, b)


def label(case):
    f = lambda x: "%s:%s" % (x[0], x[1])
    return "%s %s %s>%s%s%s%s" % (case["version"][1:], case["mode"], f(case["first"]), f(case["second"]),
                                  " cert" if case["cert"] else "", " again" if case["again"] else "",
                                  " early" if case.get("early") else "")


def cases():
    out = []
    def add(version, mode, first, second, cert=False, again=False, **more):
        out.append(dict(version=version, mode=mode, first=first, second=second, cert=cert, again=again, **more))
    for version in ("-tls1_2", "-tls1_3"):
        for mode in ("own", "cache"):
            for one_ in NAMES:
                for two in NAMES:
                    add(version, mode, ("multi", one_), ("multi", two))
            for line in ("gen", "genreq", "split", "splitver", "splitcerts", "multistrict", "strict"):
                for one_, two in [("a.test", "b.test"), ("b.test", "a.test"), ("a.test", None), (None, "a.test"),
                                  ("a.test", "a.test"), ("g1.gen", "g2.gen"), ("g1.gen", "g1.gen"),
                                  ("g1.gen", None), (None, "g1.gen"), ("default.example", "g1.gen")]:
                    cert = line in ("genreq", "split", "splitcerts") and "b.test" in (one_, two)
                    add(version, mode, (line, one_), (line, two), cert=cert)
                    if cert:
                        add(version, mode, (line, one_), (line, two), cert=cert, again=True)
        for mode in ("keys", "cache", "own"):
            for v in VARIANTS:
                if v in ("gen", "genreq", "multi", "lifetime", "early", "earlytwin") or any(v in p for p in PARTS.values()):
                    continue
                for a, b in (("base", v), (v, "base"), ("required", v), (v, "required")):
                    cert = any(x.startswith(("req", "optional", "split")) for x in (a, b))
                    for names in (("a.test", "a.test"), ("a.test", "b.test")):
                        add(version, mode, (a, names[0]), (b, names[1]), cert=cert)
    for mode in ("own", "keys", "cache"):
        for a, b in [("early", "early"), ("early", "earlytwin"), ("early", "base"), ("base", "early")]:
            for names in (("a.test", "a.test"), ("a.test", "b.test"), (None, "a.test"), ("a.test", None)):
                add("-tls1_3", mode, (a, names[0]), (b, names[1]), early=True)
    for version in ("-tls1_2", "-tls1_3"):
        for lines in PARTS.values():
            for a in lines:
                for b in lines:
                    add(version, "keys", (a, "a.test"), (b, "a.test"), cert=True)
    # Sessions of a line with `allow-0rtt` and of one without which share the keys, with and without
    # early data.
    for a, b in (("early", "base"), ("base", "early")):
        for names in (("a.test", "a.test"), ("a.test", "b.test")):
            add("-tls1_3", "keys", (a, names[0]), (b, names[1]))
    for version2, version in (("-tls1_3", "-tls1_2"), ("-tls1_2", "-tls1_3")):
        for mode in ("own", "keys", "cache"):
            add(version, mode, ("base", "a.test"), ("base", "b.test"), version2=version2)
    return out


def drawn(seed, count):
    r = random.Random(seed)
    lines = [v for v in VARIANTS if v != "lifetime"]
    names = NAMES + ["g1.gen", "g2.gen", "y.example.com", "no.example.com", "192.0.2.1", "DEFAULT.example"]
    out = []
    for _ in range(count):
        first = r.choice(lines)
        second = first if r.random() < 0.6 else r.choice(lines)
        cert = r.random() < 0.5
        version = r.choice(["-tls1_2", "-tls1_3"])
        case = dict(version=version, mode=r.choice(list(MODES)), first=(first, r.choice(names)),
                    second=(second, r.choice(names)), cert=cert, again=cert and r.random() < 0.3)
        if version == "-tls1_3" and r.random() < 0.1:
            case["early"] = True
        out.append(case)
    return out


def rotate(binaries, directory, pki, size):
    """One session of a line with the keys file, offered again after each new key."""
    keys = os.path.join(pki, "keys")
    seen = []
    for number, binary in enumerate(binaries):
        ports = dict(zip(("early", "plain"), free_ports(2)))
        stats = os.path.join(directory, "stats%d" % number)
        config = ["global", "    stats socket %s level admin" % stats]
        if size is not None:
            config.append("    tune.ssl.cachesize %s" % size)
        config += ["defaults", "    mode http", "    timeout client 3s"]
        for name, port in ports.items():
            config += ["frontend " + name, "    bind 127.0.0.1:%d ssl crt %s/ab.pem tls-ticket-keys %s%s"
                       % (port, pki, keys, " allow-0rtt" if name == "early" else ""),
                       '    http-request return status 200 content-type text/plain lf-string "%s"' % BODY]
        path = os.path.join(directory, "rotate%d.cfg" % number)
        open(path, "w").write("\n".join(config) + "\n")
        process = subprocess.Popen([binary, "-f", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        atexit.register(process.kill)
        time.sleep(1.5)
        results, sessions = [], {}
        for version in ("-tls1_2", "-tls1_3"):
            for one_ in ports:
                sessions[version, one_] = os.path.join(directory, "r%d%s%s" % (number, version, one_))
                run(ports[one_], version, "a.test", [], session_out=sessions[version, one_])
        for turn in range(4):
            if turn:
                line = __import__("base64").b64encode(bytes([turn + 3]) * 48).decode()
                with socket.socket(socket.AF_UNIX) as s:
                    s.connect(stats)
                    s.sendall(("set ssl tls-key %s %s\n" % (keys, line)).encode())
                    s.recv(4096)
            for (version, one_), session in sessions.items():
                for two, port in ports.items():
                    b = run(port, version, "a.test", [], session_in=session)
                    results.append(("%s %s>%s after %d" % (version[1:], one_, two, turn), b))
        process.kill()
        seen.append(results)
    different = 0
    for (label_, c), (_, o) in zip(*seen):
        different += c != o
        mark = "!!" if o.startswith("Reused") and not c.startswith("Reused") else "  " if c == o else "<>"
        print("%s %s: C %s | ours %s" % (mark, label_, c.split()[0], o.split()[0]))
    print("%d cases, %d differ" % (len(seen[0]), different))


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    args = [a for a in args if a != "-v"]
    reference, ours, wanted = args[0], args[1], args[2:]
    global QUIC
    if wanted[:1] == ["--quic"]:
        QUIC, wanted = wanted[1], wanted[2:]
    directory = tempfile.mkdtemp(prefix="tls-resume.")
    atexit.register(shutil.rmtree, directory, True)
    pki = os.path.join(directory, "pki")
    os.mkdir(pki)
    certificates(pki)
    for name, lines in LISTS.items():
        open(os.path.join(pki, name), "w").write("".join(l.format(d=pki) + "\n" for l in lines))
    open(os.path.join(directory, "early"), "w").write("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    if wanted[:1] == ["rotate"]:
        return rotate([reference, ours], directory, pki, wanted[1] if wanted[1:] else None)
    proxies = [Proxy(reference, directory, pki, "reference"), Proxy(ours, directory, pki, "ours")]
    for number, proxy in enumerate(proxies):
        proxy.number = number
    if wanted[:1] == ["random"]:
        chosen = drawn(int(wanted[1]), int(wanted[2]))
    else:
        chosen = [c for c in cases() if not wanted or any(w in label(c) for w in wanted)]
    if QUIC:
        chosen = [c for c in chosen if c["version"] == "-tls1_3" and not c.get("early") and "version2" not in c
                  and not {c["first"][0], c["second"][0]} & NOT_OVER_QUIC]
    def both(item):
        number, case = item
        return case, [one(p, directory, pki, number, case) for p in proxies]
    different = only_ours = 0
    reused = [0, 0]
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for case, (c, o) in pool.map(both, enumerate(chosen)):
            seen = [x.split(" -- ")[-1].startswith("Reused") for x in (c, o)]
            reused = [reused[0] + seen[0], reused[1] + seen[1]]
            only_ours += seen[1] and not seen[0]
            different += c != o
            if c != o or verbose:
                mark = "!!" if seen[1] and not seen[0] else "  " if c == o else "<>"
                print("%s %s\n     C    %s\n     ours %s" % (mark, label(case), c, o))
    print("%d cases, %d differ, resumed: C %d, ours %d, only ours %d"
          % (len(chosen), different, reused[0], reused[1], only_ours))


main()
