#!/usr/bin/env python3
"""Which keys and signatures each security level leaves on a `bind` line: handshakes of
`openssl s_client` against both proxies, with the alert and the error each logs, and the same
for hellos with `signature_algorithms_cert`, which s_client cannot send.

    levels.py <reference haproxy> <our haproxy> [name-part]
"""
import atexit, os, re, shutil, socket, struct, subprocess, sys, tempfile, time

PKI = r"""
set -e
q() { openssl "$@" >/dev/null 2>&1; }
q req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj /CN=ca -addext basicConstraints=critical,CA:TRUE
q req -x509 -newkey rsa:4096 -nodes -keyout ca4.key -out ca4.crt -days 30 -subj /CN=ca4 -sha512 -addext basicConstraints=critical,CA:TRUE
q req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout caec.key -out caec.crt -days 30 -subj /CN=caec -sha384 -addext basicConstraints=critical,CA:TRUE
leaf() { # name issuer digest keyopts...
  n=$1; ca=$2; md=$3; shift 3
  q req -new -newkey "$@" -nodes -keyout $n.key -out $n.csr -subj /CN=$n
  q x509 -req -$md -in $n.csr -CA $ca.crt -CAkey $ca.key -CAcreateserial -out $n.crt -days 30
  cat $n.crt $n.key $ca.crt > $n.pem
}
leaf r2 ca sha256 rsa:2048
leaf r2by4 ca4 sha512 rsa:2048
leaf r3 ca4 sha512 rsa:3072
leaf r4 ca4 sha512 rsa:4096
leaf r8 ca4 sha512 rsa:7680
leaf e2 caec sha256 ec -pkeyopt ec_paramgen_curve:P-256
leaf e3 caec sha384 ec -pkeyopt ec_paramgen_curve:P-384
leaf e5 caec sha512 ec -pkeyopt ec_paramgen_curve:P-521
leaf ed ca4 sha512 ed25519
leaf e2byr ca sha256 ec -pkeyopt ec_paramgen_curve:P-256
"""
BINARIES = [os.path.abspath(b) for b in sys.argv[1:3]]
PART = sys.argv[3] if len(sys.argv) > 3 else ""
D = tempfile.mkdtemp(prefix="tls-levels.")
atexit.register(shutil.rmtree, D, True)
os.chdir(D)
subprocess.run(["sh", "-c", PKI], check=True)
CERTS = ["r2", "r2by4", "r3", "r4", "r8", "e2", "e3", "e5", "ed", "e2byr"]
LEVELS = [1, 2, 3, 4, 5]
def config(base):
    out = ("global\n  log stdout format raw local0\ndefaults\n  mode http\n  log global\n  option httplog\n"
           "  error-log-format \"%ft %[ssl_fc_err_str]\"\n  timeout client 5s\n  timeout server 5s\n"
           "  timeout connect 5s\n")
    ports = {}
    for c in CERTS:
        for level in LEVELS:
            port = base + len(ports)
            ports[(c, level)] = port
            out += ("frontend f%d\n  bind 127.0.0.1:%d ssl crt %s/%s.pem ciphers DEFAULT:@SECLEVEL=%d\n"
                    "  http-request return status 200\n" % (len(ports), port, D, c, level))
    return out, ports


ports = {}
for n, (binary, base) in enumerate([(BINARIES[0], 21000), (BINARIES[1], 22000)]):
    text, ports[n] = config(base)
    with open("lv%d.cfg" % n, "w") as f:
        f.write(text)
    process = subprocess.Popen([binary, "-f", "lv%d.cfg" % n], stdout=open("lv%d.log" % n, "w"),
                               stderr=subprocess.STDOUT)
    atexit.register(process.kill)
    time.sleep(0.5)
    assert process.poll() is None, open("lv%d.log" % n).read()

CLIENTS = ["", "-tls1_2", "-tls1_3"]
CLIENTS += ["-tls1_3 -sigalgs " + s for s in [
    "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256:ed25519", "rsa_pss_rsae_sha384:ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha512:ecdsa_secp521r1_sha512", "rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256"]]
CLIENTS += ["-tls1_2 -sigalgs " + s for s in ["RSA+SHA256:ECDSA+SHA256", "RSA+SHA384:ECDSA+SHA384", "ed25519"]]
# What TLS 1.3 takes no signature of.
CLIENTS += ["-sigalgs " + s + v for s in ["RSA+SHA256", "RSA+SHA1", "ECDSA+SHA1", "RSA+SHA256:ed25519"]
            for v in ["", " -tls1_2", " -tls1_3"]]


def error(n, offset):
    with open("lv%d.log" % n) as f:
        f.seek(offset)
        lines = [x for x in f.read().split("\n") if "error:" in x]
    return re.sub(r".*(error:[0-9A-F]+:[^:]*::[^/]*).*", r"\1", lines[-1]) if lines else ""


def handshake(n, key, args):
    offset = os.path.getsize("lv%d.log" % n)
    command = "openssl s_client -connect 127.0.0.1:%d -cipher DEFAULT:@SECLEVEL=0 %s" % (ports[n][key], args)
    r = subprocess.run(command.split(), input=b"", capture_output=True, timeout=10)
    out = (r.stdout + r.stderr).decode("latin1")
    time.sleep(0.05)
    alert = re.search(r"SSL alert number (\d+)", out)
    if alert:
        return "alert %s | %s" % (alert.group(1), error(n, offset))
    found = [re.search(p, out) for p in
             [r"Cipher is (\S+)", r"Peer signature type: (\S+)", r"Peer signing digest: (\S+)"]]
    return "ok " + " ".join(m.group(1) if m else "-" for m in found)


def capture(version):
    """The ClientHello s_client sends."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        p = subprocess.Popen(["openssl", "s_client", "-connect", "127.0.0.1:%d" % s.getsockname()[1],
                              version, "-noservername"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        c, _ = s.accept()
        c.settimeout(2)
        data = c.recv(65536)
        c.close()
        p.kill()
    return data


def with_certificate_signatures(record, schemes):
    """The record of a ClientHello with `signature_algorithms_cert` appended. Only the server's
    first answer can be looked at then: the transcript is no longer s_client's."""
    body = record[9:]
    at = 34
    at += 1 + body[at]
    at += 2 + int.from_bytes(body[at:at + 2], "big")
    at += 1 + body[at]
    size = int.from_bytes(body[at:at + 2], "big")
    listed = b"".join(struct.pack(">H", s) for s in schemes)
    extension = struct.pack(">HHH", 50, len(listed) + 2, len(listed)) + listed
    new = body[:at] + struct.pack(">H", size + len(extension)) + body[at + 2:at + 2 + size] + extension
    message = b"\x01" + len(new).to_bytes(3, "big") + new
    return b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message


def first_answer(n, key, data):
    offset = os.path.getsize("lv%d.log" % n)
    with socket.create_connection(("127.0.0.1", ports[n][key]), 3) as c:
        c.settimeout(3)
        c.sendall(data)
        answer = c.recv(65536)
        time.sleep(0.05)
    time.sleep(0.1)
    return "alert %d | %s" % (answer[6], error(n, offset)) if answer[0] == 21 else "hello"


cases = [(k, a) for k in ports[0] for a in CLIENTS if PART in "%s-%d %s" % (k + (a,))]
results = [[handshake(n, k, a) for k, a in cases] for n in (0, 1)]
for version in ["-tls1_2", "-tls1_3"]:
    hello = capture(version)
    for scheme in [0x0401, 0x0804, 0x0806, 0x0403, 0x0503, 0x0601, 0x0807, 0x0201, 0x0809]:
        data = with_certificate_signatures(hello, [scheme])
        for cert in ["r2", "r2by4", "e3", "ed", "e2byr"]:
            name = "%s signature_algorithms_cert=%04x" % (version, scheme)
            if PART in "%s-1 %s" % (cert, name):
                cases.append(((cert, 1), name))
                for n in (0, 1):
                    results[n].append(first_answer(n, (cert, 1), data))
bad = 0
for (key, args), a, b in zip(cases, *results):
    if a != b:
        bad += 1
        print("%s-%d [%s]\n   C    %s\n   ours %s" % (key + (args, a, b)))
print(bad, "of", len(cases), "differ")
