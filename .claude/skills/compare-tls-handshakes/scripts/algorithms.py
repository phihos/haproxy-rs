#!/usr/bin/env python3
"""Handshakes with the keys, groups, signatures and suites beyond what every TLS library has,
through the reference and ours, in both directions.

    algorithms.py [-v] [name-part ...]

`bind` cases: `openssl s_client` against frontends with such certificates and lists. `server` cases:
both proxies connect to `openssl s_server` with such a certificate; compared are the status, the
log line and what the server's page says of the connection.
"""
import base64, os, re, shutil, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import handshakes as hs

# Certificates: name -> (key options of `req -newkey`, issuer or None, digest options of signing).
EC = lambda curve: ["ec", "-pkeyopt", "ec_paramgen_curve:" + curve]
PSS = ["rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"]
CERTS = {
    "ca521": (EC("P-521"), None, ["-sha512"]),
    "ec521": (EC("P-521"), "ca521", ["-sha512"]),
    "ec521-256": (EC("P-521"), "ca521", ["-sha256"]),
    "ec256by521": (EC("P-256"), "ca521", ["-sha384"]),
    "ec256": (EC("P-256"), "ec256ca", []),
    "ec256ca": (EC("P-256"), None, []),
    "client521": (EC("P-521"), "ca521", ["-sha512"]),
    "client256": (EC("P-256"), "ca521", ["-sha256"]),
    "capss": (PSS, None, []),
    "pss": (PSS, "capss", []),
    "pssby521": (PSS, "ca521", ["-sha256"]),
    "rsabypss": (["rsa:2048"], "capss", []),
    "pss384": (PSS + ["-pkeyopt", "rsa_pss_keygen_md:sha384", "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha384",
                      "-pkeyopt", "rsa_pss_keygen_saltlen:48"], "capss", []),
    "rsa": (["rsa:2048"], "rsaca", []),
    "rsaca": (["rsa:2048"], None, []),
    "clientpss": (PSS, "capss", []),
    # Padding PSS by an ordinary key, with a salt as long as the key allows, or none.
    "rsa-psssalt": (["rsa:2048"], "rsaca", ["-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt",
                                             "rsa_pss_saltlen:max"]),
    "client-psssalt": (["rsa:2048"], "rsaca", ["-sha384", "-sigopt", "rsa_padding_mode:pss", "-sigopt",
                                               "rsa_pss_saltlen:0"]),
    "client-pssca": (["rsa:2048"], "capss", ["-sha256"]),
}
BINDS = {
    "ec521": "crt {d}/ec521.pem",
    "ec521-256": "crt {d}/ec521-256.pem",
    "ec256by521": "crt {d}/ec256by521.pem",
    "ec521-12": "crt {d}/ec521.pem ssl-max-ver TLSv1.2",
    "curves521": "crt {d}/rsa.pem curves P-521",
    "curves384-521": "crt {d}/rsa.pem curves P-384:P-521",
    "ecdhe521": "crt {d}/rsa.pem ecdhe secp521r1",
    "verify521": "crt {d}/rsa.pem ca-file {d}/ca521.crt verify required",
    "verify521-384": "crt {d}/rsa.pem ca-file {d}/ca521.crt verify required curves P-384",
    "verify521-521": "crt {d}/rsa.pem ca-file {d}/ca521.crt verify required curves P-521:X25519",
    "pss": "crt {d}/pss.pem",
    "pss384": "crt {d}/pss384.pem",
    "pssby521": "crt {d}/pssby521.pem",
    "rsabypss": "crt {d}/rsabypss.pem",
    "pss-rsa": "crt {d}/pss.pem crt {d}/ec256.pem",
    "verifypss": "crt {d}/rsa.pem ca-file {d}/capss.crt verify required",
    "rsa": "crt {d}/rsa.pem",
    "verifyrsa": "crt {d}/rsa.pem ca-file {d}/rsaca.crt verify required",
    # The parameters of DHE are those of the certificate's file.
    "dhe": "crt {d}/dh2048.pem",
    "dhe3072": "crt {d}/dh3072.pem",
    "dhe-g5": "crt {d}/dhg5.pem",
    "dhe-only": "crt {d}/dh2048.pem ciphers DHE-RSA-AES128-GCM-SHA256 ssl-max-ver TLSv1.2",
    "dhe-none": "crt {d}/rsa.pem ciphers DHE-RSA-AES128-GCM-SHA256 ssl-max-ver TLSv1.2",
    "ffdhe": "crt {d}/rsa.pem curves ffdhe2048 ciphers ECDHE-RSA-AES256-GCM-SHA384",
    "ffdhe-two": "crt {d}/rsa.pem curves ffdhe4096:ffdhe2048 ciphers ECDHE-RSA-AES256-GCM-SHA384",
    "ffdhe-mixed": "crt {d}/dh2048.pem curves X25519:ffdhe3072",
}
# A certificate file with DH parameters: (certificate, named group, generator instead of 2).
DH = {"dh2048": ("rsa", "ffdhe2048", None), "dh3072": ("rsa", "ffdhe3072", None),
      "dhg5": ("rsa", "ffdhe2048", 5)}
CLIENT = lambda name: " -cert {d}/%s.crt -key {d}/%s.key" % (name, name)


def bind_cases():
    out = []
    def add(name, front, args=""):
        out.append(("bind-%s %s" % (name, args), front, args))
    for front in ["ec521", "ec521-256", "ec256by521", "ec521-12", "pss", "pss384", "pssby521", "rsabypss",
                  "pss-rsa"]:
        for args in ["", "-tls1_2", "-tls1_3", "-tls1_2 -sigalgs ECDSA+SHA256", "-tls1_2 -sigalgs ECDSA+SHA512",
                     "-tls1_3 -sigalgs ECDSA+SHA512", "-tls1_2 -curves P-256", "-tls1_2 -curves P-521:P-256",
                     "-tls1_3 -curves P-256", "-sigalgs rsa_pss_pss_sha256", "-sigalgs rsa_pss_rsae_sha256",
                     "-sigalgs rsa_pss_pss_sha384", "-sigalgs rsa_pss_pss_sha512", "-sigalgs RSA+SHA256",
                     "-tls1_2 -sigalgs rsa_pss_pss_sha256", "-tls1_2 -sigalgs rsa_pss_rsae_sha256",
                     "-tls1_2 -cipher aRSA", "-tls1_2 -cipher aECDSA"]:
            add(front, front, args)
    for front in ["curves521", "curves384-521", "ecdhe521", "rsa"]:
        for args in ["", "-tls1_2", "-tls1_3", "-curves P-521", "-tls1_2 -curves P-521", "-curves P-384:P-521",
                     "-curves P-256", "-curves X25519:P-521"]:
            add(front, front, args)
    for front in ["verify521", "verify521-384", "verify521-521"]:
        for cert in ["client521", "client256"]:
            for args in ["-tls1_2", "-tls1_3", "-tls1_2 -curves P-256:P-384:P-521:X25519",
                         "-tls1_2 -curves P-384:P-521"]:
                add(front, front, args + CLIENT(cert))
    for args in ["-tls1_2", "-tls1_3"]:
        add("verifypss", "verifypss", args + CLIENT("clientpss"))
        add("verifypss", "verifypss", args + CLIENT("client-pssca"))
        add("verifyrsa", "verifyrsa", args + CLIENT("client-psssalt"))
    add("verifypss", "verifypss", "-tls1_3 -client_sigalgs rsa_pss_pss_sha256" + CLIENT("clientpss"))
    for front in ["dhe", "dhe3072", "dhe-g5", "dhe-only", "dhe-none"]:
        for args in ["-tls1_2 -cipher DHE", "-tls1_2 -cipher DHE-RSA-CHACHA20-POLY1305",
                     "-tls1_2 -cipher DHE -curves P-256", "-tls1_2 -cipher DHE -curves ffdhe4096",
                     "-tls1_2 -cipher DHE -sigalgs RSA+SHA256", "-tls1_2", "-tls1_3", ""]:
            add(front, front, args)
    for front in ["ffdhe", "ffdhe-two", "ffdhe-mixed", "rsa"]:
        for args in ["", "-tls1_2", "-tls1_2 -cipher DHE", "-curves ffdhe2048", "-curves ffdhe3072",
                     "-curves ffdhe4096", "-curves ffdhe8192", "-curves ffdhe3072:X25519",
                     "-curves P-256:ffdhe2048", "-tls1_2 -curves ffdhe2048"]:
            add(front, front, args)
    return out


# name -> (arguments of s_server, options of the server line)
SERVERS = {
    "ec521": ("-cert {d}/ec521.pem", "verify required ca-file {d}/ca521.crt"),
    "ec521-12": ("-cert {d}/ec521.pem -tls1_2", "verify required ca-file {d}/ca521.crt"),
    "ec521-none": ("-cert {d}/ec521.pem", "verify none"),
    "ec521-curves": ("-cert {d}/ec521.pem -tls1_2", "verify required ca-file {d}/ca521.crt curves P-256:X25519"),
    "ec521-sigalgs": ("-cert {d}/ec521.pem", "verify none sigalgs ECDSA+SHA256"),
    "group521": ("-cert {d}/rsa.pem -curves P-521", "verify required ca-file {d}/rsaca.crt"),
    "group521-12": ("-cert {d}/rsa.pem -curves P-521 -tls1_2", "verify required ca-file {d}/rsaca.crt"),
    "curves521": ("-cert {d}/rsa.pem", "verify none curves P-521"),
    "clientcert521": ("-cert {d}/rsa.pem -Verify 3 -CAfile {d}/ca521.crt -verify_return_error",
                      "verify none crt {d}/client521.pem"),
    "pss": ("-cert {d}/pss.pem", "verify required ca-file {d}/capss.crt"),
    "pss-12": ("-cert {d}/pss.pem -tls1_2", "verify required ca-file {d}/capss.crt"),
    "pss384": ("-cert {d}/pss384.pem", "verify required ca-file {d}/capss.crt"),
    "rsabypss": ("-cert {d}/rsabypss.pem", "verify required ca-file {d}/capss.crt"),
    "pss-rsae-only": ("-cert {d}/pss.pem", "verify none sigalgs rsa_pss_rsae_sha256"),
    "psssalt": ("-cert {d}/rsa-psssalt.pem", "verify required ca-file {d}/rsaca.crt"),
    "clientpss": ("-cert {d}/rsa.pem -Verify 3 -CAfile {d}/capss.crt -verify_return_error",
                  "verify none crt {d}/clientpss.pem"),
    "dhe": ("-cert {d}/rsa.pem -tls1_2 -cipher DHE -dhparam {d}/ffdhe2048.dh",
            "verify required ca-file {d}/rsaca.crt"),
    "dhe3072": ("-cert {d}/rsa.pem -tls1_2 -cipher DHE-RSA-CHACHA20-POLY1305 -dhparam {d}/ffdhe3072.dh",
                "verify required ca-file {d}/rsaca.crt"),
    "dhe4096-lines": ("-cert {d}/rsa.pem -tls1_2 -dhparam {d}/ffdhe4096.dh",
                      "verify none ciphers DHE-RSA-AES256-GCM-SHA384"),
    "dhe-curves": ("-cert {d}/rsa.pem -tls1_2 -cipher DHE -dhparam {d}/ffdhe2048.dh",
                   "verify none curves P-256"),
    "ffdhe": ("-cert {d}/rsa.pem -curves ffdhe3072", "verify none"),
    "ffdhe-line": ("-cert {d}/rsa.pem", "verify none curves ffdhe4096"),
    "ffdhe-line-12": ("-cert {d}/rsa.pem -tls1_2", "verify none curves ffdhe2048:X25519"),
}


def make_pki(d):
    def run(*args):
        subprocess.run(args, check=True, capture_output=True, cwd=d)
    pending = dict(CERTS)
    while pending:
        for name, (key, issuer, digest) in list(pending.items()):
            if issuer in pending:
                continue
            open(d + "/ext", "w").write("subjectAltName=DNS:default.example\n" if issuer else
                                        "basicConstraints=critical,CA:TRUE\n")
            if issuer is None:
                run("openssl", "req", "-x509", "-newkey", *key, "-nodes", "-keyout", name + ".key", "-out",
                    name + ".crt", "-days", "30", "-subj", "/CN=" + name, *digest)
            else:
                run("openssl", "req", "-new", "-newkey", *key, "-nodes", "-keyout", name + ".key", "-out",
                    name + ".csr", "-subj", "/CN=" + name)
                run("openssl", "x509", "-req", "-in", name + ".csr", "-CA", issuer + ".crt", "-CAkey",
                    issuer + ".key", "-set_serial", str(len(pending) + 1), "-days", "30", "-extfile", "ext",
                    "-out", name + ".crt", *digest)
            open(d + "/" + name + ".pem", "w").write(open(d + "/" + name + ".crt").read() +
                                                     open(d + "/" + name + ".key").read())
            del pending[name]
    for group in ["ffdhe2048", "ffdhe3072", "ffdhe4096"]:
        run("openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:" + group,
            "-out", group + ".dh")
    for name, (certificate, group, generator) in DH.items():
        parameters = open(d + "/" + group + ".dh").read()
        if generator:
            der = bytearray(base64.b64decode("".join(parameters.split("\n")[1:-2])))
            # The generator is the last integer: 02 01 02.
            der[der.rindex(b"\x02\x01\x02") + 2] = generator
            parameters = "-----BEGIN DH PARAMETERS-----\n%s-----END DH PARAMETERS-----\n" % (
                base64.encodebytes(bytes(der)).decode())
        open(d + "/" + name + ".pem", "w").write(open(d + "/" + certificate + ".pem").read() + parameters)


PAGE = re.compile(r"^(New, |Reused, |\s+Protocol|\s+Cipher |Client certificate|No client certificate|"
                  r"subject=|Supported Elliptic|Shared Elliptic|Peer signature type|Peer signing digest)")


class Backends:
    def __init__(self, d, wanted):
        self.servers, self.ports = [], {}
        for name, (args, _) in SERVERS.items():
            if wanted and not any(w in "server-" + name for w in wanted):
                continue
            port = hs.free_port()
            self.ports[name] = port
            self.servers.append(subprocess.Popen(
                ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-www"] + args.format(d=d).split(),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL))
        time.sleep(0.3)

    def config(self, d):
        out = []
        for name, port in self.ports.items():
            out += ["frontend srv-" + name, "    bind 127.0.0.1:{%s}" % name,
                    "    default_backend be-" + name, "backend be-" + name,
                    "    server s 127.0.0.1:%d ssl no-ssl-reuse %s" % (port, SERVERS[name][1].format(d=d))]
        return out


def page(port):
    try:
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: default.example\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(5)
            while True:
                got = s.recv(65536)
                if not got:
                    break
                data += got
    except OSError as e:
        return [type(e).__name__]
    text = data.decode(errors="replace")
    return [text.split("\r\n")[0]] + sorted(set(l.strip() for l in text.splitlines() if PAGE.match(l)))


class Proxy(hs.Proxy):
    def __init__(self, binary, directory, pki, name, backends, fronts):
        self.ports = {front: hs.free_port() for front in fronts}
        self.backend = {n: hs.free_port() for n in backends.ports}
        config = ["global", "    log stdout format raw local0", "defaults", "    mode http", "    log global",
                  "    option httpslog", "    timeout client 3s", "    timeout server 3s",
                  "    timeout connect 3s", "    retries 0"]
        for front in fronts:
            options = BINDS[front]
            config += ["frontend " + front, "    bind 127.0.0.1:%d ssl %s" % (self.ports[front], options.format(d=pki)),
                       "    http-request return status 200"]
        config += [l.format(**{n: p for n, p in self.backend.items()}) if "{" in l else l
                   for l in backends.config(pki)]
        path = os.path.join(directory, name + ".cfg")
        open(path, "w").write("\n".join(config) + "\n")
        self.log = os.path.join(directory, name + ".log")
        self.process = subprocess.Popen([binary, "-f", path], stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.process.poll() is not None:
                sys.exit("%s did not start:\n%s" % (name, open(self.log).read()))
            try:
                socket.create_connection(("127.0.0.1", next(iter(self.ports.values()), 0) or next(iter(self.backend.values()))), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.2)
        self.read = os.path.getsize(self.log)


def normal(lines):
    # The time of the line and the port of the client.
    return [re.sub(r"127\.0\.0\.1:\d+ ", "", re.sub(r"\[[^\]]*\] ", "", l)) for l in lines]


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    wanted = [a for a in args if a != "-v"]
    directory = tempfile.mkdtemp(prefix="tls-algorithms.")
    pki = os.path.join(directory, "pki")
    os.mkdir(pki)
    make_pki(pki)
    backends = Backends(pki, wanted)
    proxies = []
    different = total = 0
    try:
        cases = bind_cases() + [("server-" + n, None, n) for n in backends.ports]
        cases = [c for c in cases if not wanted or any(w in c[0] for w in wanted)]
        fronts = sorted(set(f for _, f, _ in cases if f))
        proxies = [Proxy(hs.REF, directory, pki, "reference", backends, fronts),
                   Proxy(hs.OURS, directory, pki, "ours", backends, fronts)]
        for name, front, options in cases:
            total += 1
            results = []
            for proxy in proxies:
                if front:
                    seen = hs.client(proxy.ports[front], options.replace("{d}", pki), True, directory)
                else:
                    seen = page(proxy.backend[options])
                logged = normal(proxy.logged())
                if not front:
                    # The page of s_server is as long as what it lists of the client.
                    logged = [re.sub(r" 200 \d+ ", " 200 N ", l) for l in logged]
                results.append((seen, logged))
            if results[0] != results[1]:
                different += 1
            if verbose or results[0] != results[1]:
                print("==", name)
                for label, a, b in (("client", results[0][0], results[1][0]), ("log", results[0][1], results[1][1])):
                    if a == b:
                        if verbose:
                            print("  %s: %s" % (label, a))
                    else:
                        print("  %s reference: %s" % (label, [l for l in a if l not in b] or a))
                        print("  %s ours:      %s" % (label, [l for l in b if l not in a] or b))
    finally:
        for p in [p.process for p in proxies] + backends.servers:
            p.kill()
        shutil.rmtree(directory, ignore_errors=True)
    print("%d of %d cases differ" % (different, total))
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
