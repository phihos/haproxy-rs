#!/usr/bin/env python3
"""Runs the same TLS handshakes against the reference and ours with `openssl s_client`,
and prints where what the client sees or what gets logged differs.

    handshakes.py [name-part ...]   only the cases whose name has one of the parts
    handshakes.py -v ...            print every case with what both showed
    handshakes.py random SEED COUNT COUNT handshakes drawn from frontends, client settings and certificates
Clients which offer only suites docs/DEVIATIONS.md excludes are left out and counted.
"""
import json, os, random, re, shutil, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../../.."))
sys.path.insert(0, os.path.join(ROOT, ".claude/skills/catch-up/scripts"))
OURS = os.environ.get("OURS", os.path.join(ROOT, "target/debug/haproxy"))
REF = os.environ.get("HAPROXY_REF", os.path.join(ROOT, "../../../../upstream/ref/haproxy"))
if not os.path.exists(REF):
    REF = "/home/user/upstream/ref/haproxy"

# name -> bind options; {d} is the directory of the certificates.
FRONTENDS = {
    "sni": "crt-list {d}/list.txt",
    "strict": "crt-list {d}/list.txt strict-sni",
    "plain": "crt {d}/default.pem",
    "multi": "crt {d}/www.pem crt {d}/ecwww.pem crt {d}/wild.pem",
    "alpn": "crt {d}/default.pem alpn foo,http/1.1,bar",
    "noalpn": "crt {d}/default.pem no-alpn",
    "v12": "crt {d}/default.pem ssl-max-ver TLSv1.2",
    "v13": "crt {d}/default.pem ssl-min-ver TLSv1.3",
    "lists": "crt {d}/default.pem ciphers ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256 "
             "ciphersuites TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256 curves P-384:P-256 "
             "sigalgs rsa_pss_rsae_sha384:RSA+SHA256",
    "prefer": "crt {d}/default.pem prefer-client-ciphers",
    "eddsa": "crt {d}/ed.pem",
    "notickets": "crt {d}/default.pem no-tls-tickets",
    "required": "crt {d}/default.pem ca-file {d}/ca.crt verify required",
    "optional": "crt {d}/default.pem ca-file {d}/ca.crt verify optional",
    "nonames": "crt {d}/default.pem ca-file {d}/ca.crt verify optional no-ca-names",
    "verifyfile": "crt {d}/default.pem ca-verify-file {d}/ca.crt verify required",
    "chain": "crt {d}/default.pem ca-file {d}/ca-inter.crt verify required",
    "crl": "crt {d}/default.pem ca-file {d}/ca-inter.crt crl-file {d}/both.crl verify required",
    "crlroot": "crt {d}/default.pem ca-file {d}/ca-inter.crt crl-file {d}/root.crl verify required",
    "ignall": "crt {d}/default.pem ca-file {d}/ca.crt verify required ca-ignore-err all crt-ignore-err all",
    "ign20": "crt {d}/default.pem ca-file {d}/ca.crt verify required crt-ignore-err 20",
    "ign2021": "crt {d}/default.pem ca-file {d}/ca.crt verify required crt-ignore-err 20,21",
    "ignexp": "crt {d}/default.pem ca-file {d}/ca.crt verify required crt-ignore-err X509_V_ERR_CERT_HAS_EXPIRED",
    "ignca": "crt {d}/default.pem ca-file {d}/ca.crt verify required ca-ignore-err all",
}


def cases():
    c = []
    def add(name, front, args="", send=True):
        c.append((name, front, args, send))
    for sni in ["default.example", "www.example.com", "WWW.Example.COM", "a.example.com", "no.example.com",
                "a.b.example.com", "p384.example.com", "nothing.test", "ed.example.com", None]:
        for front in ["sni", "strict", "multi"]:
            add("sni-%s-%s" % (front, sni), front, "-servername %s" % sni if sni else "-noservername")
        add("sni12-%s" % sni, "sni", "-tls1_2 " + ("-servername %s" % sni if sni else "-noservername"))
    add("sni-rsa-only", "sni", "-servername www.example.com -sigalgs rsa_pss_rsae_sha256")
    add("sni-ec-only", "sni", "-servername www.example.com -sigalgs ecdsa_secp256r1_sha256")
    add("sni-rsa-cipher-only", "sni", "-servername www.example.com -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256")
    add("sni-wild-alpn", "sni", "-servername a.example.com -alpn h2,http/1.1")
    for front in ["plain", "alpn", "noalpn"]:
        for offered in ["", "-alpn http/1.1", "-alpn h2,http/1.1", "-alpn bar,foo", "-alpn zzz"]:
            add("alpn-%s-%s" % (front, offered), front, offered)
    for front in ["plain", "v12", "v13", "lists", "prefer"]:
        for args in ["", "-tls1_2", "-tls1_3", "-tls1_1 -cipher DEFAULT@SECLEVEL=0", "-curves P-256",
                     "-curves P-384:P-256", "-curves X25519", "-curves P-521",
                     "-tls1_2 -cipher ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
                     "-tls1_2 -cipher ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384",
                     "-ciphersuites TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
                     "-ciphersuites TLS_AES_128_GCM_SHA256", "-sigalgs rsa_pss_rsae_sha512",
                     "-sigalgs ecdsa_secp256r1_sha256"]:
            add("neg-%s-%s" % (front, args), front, args)
    certs = ["", "client", "clientec", "client384", "clienti:clienti.chain", "clienti", "clientserver",
             "clientother", "self", "clientexp", "clientfuture", "clientrev", "clientsmall"]
    for front in ["required", "optional", "chain", "crl", "crlroot", "ignall", "ign20", "ign2021",
                  "ignexp", "ignca", "verifyfile"]:
        for cert in certs:
            name, _, chain = cert.partition(":")
            args = "-cert {d}/%s.crt -key {d}/%s.key" % (name, name) if name else ""
            if chain:
                args += " -cert_chain {d}/%s" % chain
            add("cert-%s-%s" % (front, cert or "none"), front, args)
    for front in ["required", "nonames", "verifyfile"]:
        add("cert12-%s-none" % front, front, "-tls1_2")
        add("cert12-%s-client" % front, front, "-tls1_2 -cert {d}/client.crt -key {d}/client.key")
        add("cert-names-%s" % front, front, "-cert {d}/client.crt -key {d}/client.key")
    for args in ["-tls1_2", "-tls1_3", "-tls1_2 -sigalgs rsa_pss_rsae_sha256"]:
        add("eddsa-" + args, "eddsa", args)
    add("edclient", "sni", "-servername ed.example.com -cert {d}/client.crt -key {d}/client.key")
    add("ednocert", "sni", "-servername ed.example.com")
    for front in ["plain", "notickets", "optional", "ignall", "v12"]:
        for version in ["-tls1_2", "-tls1_3"]:
            extra = "-cert {d}/client.crt -key {d}/client.key" if front in ("optional", "ignall") else ""
            if front == "v12" and version == "-tls1_3":
                continue
            add("resume-%s%s" % (front, version), front, "%s %s RESUME" % (version, extra))
            if front == "plain":
                add("resume-noticket-%s%s" % (front, version), front, "%s -no_ticket RESUME" % version)
    add("resume-ignored-error", "ignall", "-tls1_3 -cert {d}/self.crt -key {d}/self.key RESUME")
    add("resume-other-sni", "sni", "-servername www.example.com RESUME:a.example.com")
    return c


def drawn(seed, count):
    r = random.Random(seed)
    certs = ["client", "clientec", "client384", "clienti:clienti.chain", "clienti", "clientserver", "clientother",
             "self", "clientexp", "clientfuture", "clientrev", "clientsmall"]
    c = []
    for n in range(count):
        front = r.choice(list(FRONTENDS))
        args = []
        sni = r.choice(["default.example", "www.example.com", "WWW.Example.COM", "a.example.com", "no.example.com",
                        "p384.example.com", "ed.example.com", "x.y.example.com", "nothing.test", None])
        args.append("-servername " + sni if sni else "-noservername")
        version = r.choice(["", "", "-tls1_2", "-tls1_3"])
        if version:
            args.append(version)
        for option, values in [
                ("-curves", ["P-256", "P-384:P-256", "X25519", "P-521", "X448:P-256", "brainpoolP256r1"]),
                ("-sigalgs", ["RSA+SHA224", "ECDSA+SHA224:ECDSA+SHA1", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha512", "ecdsa_secp256r1_sha256",
                              "ecdsa_secp384r1_sha384:ed25519", "rsa_pkcs1_sha256", "RSA+SHA384:ECDSA+SHA256"]),
                ("-cipher", ["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
                             "ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384", "AES128-SHA",
                             "DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256"]),
                ("-ciphersuites", ["TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256",
                                   "TLS_AES_128_CCM_SHA256"]),
                ("-alpn", ["http/1.1", "h2,http/1.1", "bar,foo", "zzz", "h2"])]:
            if r.random() < 0.18:
                args += [option, r.choice(values)]
        if r.random() < (0.6 if "crt" in front or front in ("required", "optional", "chain", "ignall") else 0.15):
            name, _, chain = r.choice(certs).partition(":")
            args.append("-cert {d}/%s.crt -key {d}/%s.key" % (name, name))
            if chain:
                args.append("-cert_chain {d}/" + chain)
        if r.random() < 0.1:
            args.append("-no_ticket")
        if r.random() < 0.15:
            args.append("RESUME")
        c.append(("r%03d-%s" % (n, front), front, " ".join(args), True))
    return c


def excluded(front, words):
    """Whether the client offers nothing but suites which docs/DEVIATIONS.md excludes: static RSA, CBC, NULL,
    PSK and SRP, or nothing but signatures with SHA-224. Only a client held to TLS 1.2 does, by itself or by the frontend. No frontend here has DH
    parameters, so a DHE suite does not count."""
    # Held to TLS 1.2 with SHA-224 as the only algorithm for the certificate's key: rustls signs with none.
    if "-sigalgs" in words and ("-tls1_2" in words or front == "v12") and "-tls1_3" not in words and \
            words[words.index("-sigalgs") + 1] == "RSA+SHA224":
        return True
    # Held to TLS 1.2 with a curve no frontend here has: the reference is left with static RSA.
    if "-curves" in words and "-cipher" not in words and ("-tls1_2" in words or front == "v12") and \
            "-tls1_3" not in words and all(c.startswith("brainpool") for c in words[words.index("-curves") + 1].split(":")):
        return True
    if "-cipher" not in words or not ("-tls1_2" in words or front == "v12") or "-tls1_3" in words:
        return False
    asked = words[words.index("-cipher") + 1]
    listed = subprocess.run(["openssl", "ciphers", "-s", "-tls1_2", asked], capture_output=True, text=True).stdout
    names = [n for n in listed.strip().split(":") if n and not n.startswith("TLS_")]
    served = lambda n: n.startswith("ECDHE-") and ("GCM" in n or "CHACHA20" in n or "CCM" in n)
    return bool(names) and not any(map(served, names))


def free_ports(count):
    """Held all at once: two frontends on one port would share it, and a case would reach either."""
    held = [socket.socket() for _ in range(count)]
    for s in held:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in held]
    for s in held:
        s.close()
    return ports


class Proxy:
    def __init__(self, binary, directory, pki, name):
        self.ports = dict(zip(FRONTENDS, free_ports(len(FRONTENDS))))
        config = ["global", "    log stdout format raw local0", "defaults", "    mode http", "    log global",
                  "    option httplog", "    timeout client 3s", "    timeout server 3s", "    timeout connect 3s"]
        for front, options in FRONTENDS.items():
            config += ["frontend " + front, "    bind 127.0.0.1:%d ssl %s" % (self.ports[front], options.format(d=pki)),
                       "    http-request return status 200"]
        path = os.path.join(directory, name + ".cfg")
        open(path, "w").write("\n".join(config) + "\n")
        self.log = os.path.join(directory, name + ".log")
        self.process = subprocess.Popen([binary, "-f", path], stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.process.poll() is not None:
                sys.exit("%s did not start:\n%s" % (name, open(self.log).read()))
            try:
                socket.create_connection(("127.0.0.1", self.ports["plain"]), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(0.2)
        self.read = os.path.getsize(self.log)

    def logged(self):
        time.sleep(0.1)
        with open(self.log, "rb") as f:
            f.seek(self.read)
            data = f.read()
        self.read += len(data)
        out = []
        for line in data.decode(errors="replace").splitlines():
            if line.startswith("["):
                continue
            line = re.sub(r"^127\.0\.0\.1:\d+ \[[^\]]*\] ", "", line)
            line = re.sub(r" -?\d+/-?\d+/-?\d+/-?\d+/\+?\d+ ", " T ", line)
            line = re.sub(r" \d+/\d+/\d+/\d+/\d+ ", " C ", line)
            out.append(line)
        return out


KEEP = re.compile(r"^(New, |Reused, |Server Temp Key|Peer signature type|Peer signing digest|subject=|"
                  r"Acceptable client|No client certificate CA|ALPN protocol|No ALPN|"
                  r"Verify return code|OCSP)")


def client(port, args, send, directory):
    words = args.split()
    resume = next((w for w in words if w.startswith("RESUME")), None)
    words = [w for w in words if not w.startswith("RESUME")]

    def run(extra, sni=None):
        command = ["openssl", "s_client", "-connect", "127.0.0.1:%d" % port, "-ign_eof"] + words + extra
        if "-servername" not in command and "-noservername" not in command:
            command += ["-servername", "default.example"]
        if sni:
            command[command.index("-servername") + 1] = sni
        request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n" if send else b""
        try:
            p = subprocess.run(command, input=request, capture_output=True, timeout=8)
            text = p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")
        except subprocess.TimeoutExpired as e:
            text = "TIMEOUT"
        out = []
        names = False
        for line in text.splitlines():
            alert = re.search(r":error:[0-9A-F]+:SSL routines:[^:]*:([^:]*):.*alert number (\d+)", line)
            if alert:
                out.append("alert %s %s" % (alert.group(2), alert.group(1)))
            elif line.startswith("Acceptable client certificate CA names"):
                out.append(line)
                names = True
            elif names and line.startswith("CN"):
                out.append(line)
            elif KEEP.match(line):
                names = False
                if line not in out:
                    out.append(line)
        # The response may follow other output on its line.
        status = re.search(r"HTTP/1\.1 \d+", text)
        # Without a group or a signature for its versions the client sends an
        # alert in place of its hello.
        alone = ["no hello"] if "has read 0 bytes" in text else []
        return out + ([status.group(0)] if status else []) + alone

    if not resume:
        return run([])
    session = os.path.join(directory, "session-%d" % port)
    if os.path.exists(session):
        os.remove(session)
    other = resume.partition(":")[2] or None
    first = run(["-sess_out", session])
    second = run(["-sess_in", session], other) if os.path.exists(session) else ["no session"]
    pick = lambda lines: [l for l in lines if l.startswith(("New", "Reused", "HTTP", "alert", "no hello"))]
    return pick(first) + ["--"] + pick(second)


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    wanted = [a for a in args if a != "-v"]
    directory = tempfile.mkdtemp(prefix="tls-hs.")
    pki = os.path.join(directory, "pki")
    os.mkdir(pki)
    subprocess.run(["sh", os.path.join(HERE, "pki.sh"), pki], check=True)
    proxies = [Proxy(REF, directory, pki, "reference"), Proxy(OURS, directory, pki, "ours")]
    different = total = left_out = 0
    random_cases = wanted[:1] == ["random"]
    sample = {"cases": [], "reached": [], "differ": [], "crashed": []}
    try:
        for name, front, options, send in drawn(int(wanted[1]), int(wanted[2])) if random_cases else cases():
            if wanted and not random_cases and not any(w in name for w in wanted):
                continue
            if excluded(front, options.split()):
                left_out += 1
                continue
            total += 1
            options = options.replace("{d}", pki)
            results = []
            for proxy in proxies:
                seen = client(proxy.ports[front], options, send, directory)
                log = proxy.logged()
                if "no hello" in seen:
                    # Whether the reference reads the alert or the close first
                    # varies from run to run.
                    log = [re.sub(r"(SSL handshake failure \(error:0A0000F4:.*|Connection closed during SSL handshake)$",
                                  "alert or close", line) for line in log]
                results.append((seen, log))
            sample["cases"].append(name)
            # The point: the reference finished a handshake or refused it with an alert.
            if any(line.startswith(("New,", "Reused,", "alert", "HTTP")) for line in results[0][0]):
                sample["reached"].append(name)
            if proxies[0].process.poll() is not None:
                sample["crashed"].append(name)
            if results[0] != results[1]:
                sample["differ"].append(name)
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
        for proxy in proxies:
            proxy.process.kill()
        shutil.rmtree(directory, ignore_errors=True)
    print("%d of %d cases differ; %d left out, which offer only suites or signatures that are not served" % (different, total, left_out))
    if random_cases:
        print("SAMPLE " + json.dumps(sample))
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
