#!/usr/bin/env python3
"""fuzz_ocsp_update.py <repo> <reference dir> <work dir> <seed> <seconds>

The same responses, well formed, damaged or signed by the wrong one, to the
update task of the reference and of ours; prints where their log lines differ.
Each seed makes its own certificates in <work dir>/<seed> (with openssl) and
takes the ports 18200+2*seed and the next, and 100 above them."""
import http.server, os, queue, random, re, resource, socket, subprocess, sys, threading, time

resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
repo, reference = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
seed, seconds = int(sys.argv[4]), float(sys.argv[5])
rnd = random.Random(seed)
REF = f"{reference}/haproxy"
OURS = f"{repo}/target/debug/haproxy"
os.makedirs(f"{sys.argv[3]}/{seed}", exist_ok=True)
os.chdir(f"{sys.argv[3]}/{seed}")
work = "w"
os.makedirs(work, exist_ok=True)

PKI = r"""
set -e
exec 2>gen.err
ec() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes "$@"; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3000 -subj /CN=Root -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign,digitalSignature
ec -keyout inter.key -out inter.csr -subj /CN=Inter
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > ca.ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -set_serial 2 -days 3000 -extfile ca.ext -out inter.pem
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 3000 -subj /CN=Other -addext basicConstraints=critical,CA:TRUE
# leaves: s1 under root, s2 and s3 under inter
leaf() { # name ca serial
  printf "authorityInfoAccess=OCSP;URI:http://127.0.0.1:18080/%s\n" $1 > ext
  ec -keyout $1.key -out $1.csr -subj /CN=$1
  openssl x509 -req -in $1.csr -CA $2.pem -CAkey $2.key -set_serial $3 -days 2000 -extfile ext -out $1.crt
}
leaf s1 root 4097; leaf s2 inter 4098; leaf s3 inter 4099
cat s1.crt root.pem s1.key > s1.pem
cat s2.crt inter.pem root.pem s2.key > s2.pem
cat s3.crt inter.pem s3.key > s3.pem
# responders
resp() { # name ca ext days [keytype]
  if [ "$5" = rsa ]; then openssl req -newkey rsa:2048 -nodes -keyout $1.key -out $1.csr -subj /CN=$1;
  elif [ "$5" = ed ]; then openssl req -newkey ed25519 -nodes -keyout $1.key -out $1.csr -subj /CN=$1;
  elif [ "$5" = p384 ]; then openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout $1.key -out $1.csr -subj /CN=$1;
  else ec -keyout $1.key -out $1.csr -subj /CN=$1; fi
  printf "%b\n" "$3" > $1.ext
  openssl x509 -req -in $1.csr -CA $2.pem -CAkey $2.key -set_serial $RANDOM$RANDOM -days $4 -extfile $1.ext -out $1.pem
}
resp d1 root 'extendedKeyUsage=OCSPSigning' 100
resp d2 root 'keyUsage=digitalSignature' 100
resp d3 other 'extendedKeyUsage=OCSPSigning' 100
resp d4 root 'extendedKeyUsage=OCSPSigning' -1
resp d5 inter 'extendedKeyUsage=OCSPSigning\nnoCheck=ignored' 100
resp d6 inter 'extendedKeyUsage=serverAuth,OCSPSigning' 100 rsa
resp d7 inter 'extendedKeyUsage=anyExtendedKeyUsage' 100
resp d8 root 'extendedKeyUsage=OCSPSigning' 100 ed
resp d9 root 'extendedKeyUsage=OCSPSigning' 100 p384
resp d10 root 'extendedKeyUsage=OCSPSigning\n1.2.3.4=critical,ASN1:UTF8String:x' 100 rsa
resp d11 root 'extendedKeyUsage=critical,OCSPSigning\nkeyUsage=keyAgreement' 100
resp d12 s1 'extendedKeyUsage=OCSPSigning' 100
resp d13 root 'basicConstraints=CA:TRUE' 100
: > index.txt
for s in 1001 1002 1003; do printf "V\t351231235959Z\t\t$s\tunknown\t/CN=x$s\n" >> index.txt; done
sed 's/^V\t351231235959Z\t\t/R\t351231235959Z\t250101000000Z,keyCompromise\t/' index.txt > revoked.txt
: > none.txt
"""

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True)

subprocess.run(["bash", "-c", PKI], check=True)

LEAVES = {"s1": "root", "s2": "inter", "s3": "inter"}
for name, ca in LEAVES.items():
    sh(f"openssl ocsp -issuer {ca}.pem -cert {name}.crt -reqout {work}/{name}.req -no_nonce")
    sh(f"openssl ocsp -issuer {ca}.pem -cert {name}.crt -reqout {work}/{name}.sha256.req -no_nonce -sha256 -issuer {ca}.pem") 

SIGNERS = ["root", "inter", "other", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "s1"]

def make(leaf, signer, out, req=None, extra="", index="index.txt", ca=None, times="-ndays 7"):
    ca = ca or LEAVES[leaf]
    req = req or f"{work}/{leaf}.req"
    key = f"{signer}.key"
    cert = f"{signer}.crt" if signer.startswith("s") else f"{signer}.pem"
    r = sh(f"openssl ocsp -index {index} -CA {ca}.pem -rsigner {cert} -rkey {key} -reqin {req} -respout {out} {times} {extra}")
    return os.path.exists(out) and os.path.getsize(out) > 0

bases = []
def base(tag, leaf, *args, **kw):
    out = f"{work}/{tag}.der"
    if make(leaf, *args, out, **kw):
        bases.append((leaf, tag, open(out, "rb").read()))

for leaf in LEAVES:
    for signer in SIGNERS:
        base(f"{leaf}-{signer}", leaf, signer)
        base(f"{leaf}-{signer}-kid", leaf, signer, extra="-resp_key_id")
        base(f"{leaf}-{signer}-nocerts", leaf, signer, extra="-resp_no_certs")
        chain = "root.pem" if LEAVES[leaf] == "root" else "inter.pem"
        base(f"{leaf}-{signer}-other", leaf, signer, extra=f"-rother {chain}")
    ca = LEAVES[leaf]
    for extra in ["-rmd sha1", "-rmd sha224", "-rmd sha384", "-rmd sha512", "-rmd md5"]:
        base(f"{leaf}-ca{extra.replace(' ', '')}", leaf, ca, extra=extra)
    for signer in ["d6", "d10"]:
        for extra in ["-rsigopt rsa_padding_mode:pss", "-rsigopt rsa_padding_mode:pss -rsigopt rsa_pss_saltlen:20 -rmd sha384"]:
            base(f"{leaf}-{signer}-pss{len(extra)}", leaf, signer, extra=extra)
    base(f"{leaf}-revoked", leaf, ca, index="revoked.txt")
    base(f"{leaf}-unknown", leaf, ca, index="none.txt")
    base(f"{leaf}-nonext", leaf, ca, times="")
    base(f"{leaf}-short", leaf, ca, times="-nmin 2")
    base(f"{leaf}-long", leaf, ca, times="-nmin 30")
    base(f"{leaf}-sha256id", leaf, ca, req=f"{work}/{leaf}.sha256.req")
    base(f"{leaf}-sha256id-d1", leaf, "d1", req=f"{work}/{leaf}.sha256.req")
    for other in LEAVES:
        if other != leaf:
            base(f"{leaf}-about-{other}", other, LEAVES[other])
            bases[-1] = (leaf,) + bases[-1][1:]

def mutate(data):
    d = bytearray(data)
    kind = rnd.randrange(10)
    if kind < 5:
        for _ in range(rnd.choice([1, 1, 1, 2, 3])):
            i = rnd.randrange(len(d))
            # headers of structures are near the start and before lists
            if rnd.random() < 0.3:
                i = rnd.randrange(min(120, len(d)))
            d[i] ^= 1 << rnd.randrange(8) if rnd.random() < 0.6 else rnd.randrange(1, 256)
    elif kind == 5:
        d = d[: rnd.randrange(len(d))]
    elif kind == 6:
        d += bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 20)))
    elif kind == 7:
        i = rnd.randrange(len(d))
        del d[i : i + rnd.randrange(1, 8)]
    elif kind == 8:
        i = rnd.randrange(len(d))
        d[i:i] = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 6)))
    else:
        # the last bytes of the signature or the certificates
        i = len(d) - 1 - rnd.randrange(min(300, len(d)))
        d[i] ^= rnd.randrange(1, 256)
    return bytes(d)

class Side:
    def __init__(self, binary, port, tag):
        self.files = {}
        self.dir = f"{work}/{tag}"
        os.makedirs(self.dir, exist_ok=True)
        files = self.files
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                name = self.path.split("/")[3]
                body = files.get(name, b"")
                self.send_response(200)
                self.send_header("Content-Type", "application/ocsp-response")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        open(f"{self.dir}/cfg", "w").write(f"""global
    stats socket unix@{self.dir}/stats level admin
    log stdout format raw local0
    ocsp-update.mode on
    tune.ssl.ocsp-update.mindelay 3600
    tune.ssl.ocsp-update.maxdelay 7200
    ocsp-update.httpproxy 127.0.0.1:{port}
    nbthread 1
frontend f
    mode http
    timeout client 2s
    bind 127.0.0.1:{port + 100} ssl crt s1.pem crt s2.pem crt s3.pem
""")
        self.proc = subprocess.Popen([binary, "-f", f"{self.dir}/cfg", "-db"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()
        for _ in range(100):
            if os.path.exists(f"{self.dir}/stats"):
                break
            time.sleep(0.05)

    def error(self, leaf):
        """What `show ssl ocsp-updates` puts in brackets behind the status."""
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(f"{self.dir}/stats")
            s.sendall(b"show ssl ocsp-updates\n")
            out = b""
            while more := s.recv(65536):
                out += more
        for line in out.split(b"\n"):
            m = re.search(rb"\| " + leaf.encode() + rb"\.pem .*\| \d \| [^|(]*(\(.*\))?$", line)
            if m:
                return (m.group(1) or b"").decode("latin1")
        return "no row"

    def read(self):
        for line in self.proc.stdout:
            self.lines.put(line)

    def one(self, leaf, data):
        self.files[leaf] = data
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(f"{self.dir}/stats")
            s.sendall(f"update ssl ocsp-response {leaf}.pem\n".encode())
            while s.recv(4096):
                pass
        end = time.time() + 5
        while time.time() < end:
            try:
                line = self.lines.get(timeout=1)
            except queue.Empty:
                continue
            m = re.search(rb"<OCSP-UPDATE> (s\d).pem (\d \".*\") \d+ \d+", line)
            if m and m.group(1).decode() == leaf:
                return m.group(2).decode("latin1") + " " + self.error(leaf)
        return "no line (exit %s)" % self.proc.poll()

# the responses of the first start are not about anything here
a = Side(REF, 18200 + seed % 40 * 2, "ref")
b = Side(OURS, 18201 + seed % 40 * 2, "ours")
# each has no file: an update of each certificate fails at once
for side in (a, b):
    time.sleep(0.5)
    while not side.lines.empty():
        side.lines.get()

start = time.time()
count, differ, said = 0, {}, {}
def case(leaf, tag, data):
    global count
    x, y = a.one(leaf, data), b.one(leaf, data)
    count += 1
    said[x] = said.get(x, 0) + 1
    if x != y:
        key = (x, y)
        differ.setdefault(key, []).append(tag)
        open(f"{work}/diff-{len(differ)}-{len(differ[key])}-{leaf}.der", "wb").write(data) if len(differ[key]) < 3 else None

for leaf in LEAVES:
    case(leaf, "empty", b"")
for leaf, tag, data in bases:
    case(leaf, tag, data)
    if time.time() - start > seconds:
        break
while time.time() - start < seconds:
    leaf, tag, data = rnd.choice(bases)
    case(leaf, tag, mutate(data))
for p in (a, b):
    p.proc.kill()
    p.proc.wait()
print(f"seed {seed}: {len(bases)} bases, {count} cases")
for k, v in sorted(said.items(), key=lambda x: -x[1]):
    print(f"  {v:6} {k}")
print("differences:", sum(map(len, differ.values())))
for k, v in differ.items():
    print(f"  {len(v)} ref={k[0]} ours={k[1]} e.g. {v[:6]}")
