# Common to the scripts here: the two servers, each behind the reference as client.
import os, sys, tempfile
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
UP = os.environ.get("UPSTREAM", "/home/user/upstream/ref")
# A directory of one's own for configurations and logs; it needs the certificate.
W = os.environ.get("W") or tempfile.mkdtemp(prefix="quic-")
if not os.path.exists(W + "/s.pem"):
    certs = os.path.join(HERE, "../../../../crates/hap-tls/src/client/testdata")
    with open(W + "/s.pem", "w") as pem:
        pem.write(open(certs + "/server.crt").read() + open(certs + "/server.key").read())
import socket, subprocess, time, sys, os, re, resource, hashlib, signal
REF = UP + "/haproxy"
OURS = os.environ.get("OURS", os.path.abspath("target/debug/haproxy"))
BASE = int(os.environ.get("BASE", "27500"))
FORMAT = r'"%ft %b/%s %ST %B %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %{+Q}r %HV ssl=%[ssl_fc] %sslv %sslc %[ssl_fc_alpn] %[ssl_fc_sni] %U sid=%rt Th=%Th"'
def server_cfg(port, back, extra, fextra, bind):
    return f"""global
  stats socket {W}/s{port}.sock level admin
  limited-quic
{extra}
defaults
  mode http
  log stdout format raw local0
  log-format {FORMAT}
  timeout client 5s
  timeout server 5s
  timeout connect 1s
frontend f
  bind quic4@127.0.0.1:{port} ssl crt {W}/s.pem alpn h3 {bind}
  http-request set-header x-v %[req.ver]
{fextra}
  default_backend b
backend b
  server s 127.0.0.1:{back}
"""
def client_cfg(http, quic, extra="", reuse="", proto=""):
    return f"""global
  limited-quic
  expose-experimental-directives
  nbthread 1
defaults
  mode http
  timeout client 20s
  timeout server 20s
  timeout connect 3s
{extra}
frontend g
  log stdout format raw local0
  option httplog
  bind 127.0.0.1:{http} {proto}
  default_backend b
backend b
{reuse}
  server s quic4@127.0.0.1:{quic} ssl verify none alpn h3 sni str(a.example)
"""
def start(binary, cfg, name):
    path = f"{W}/{name}.cfg"
    open(path, "w").write(cfg)
    log = open(f"{W}/{name}.log", "w")
    return subprocess.Popen([binary, "-f", path, "-db"], stdout=log, stderr=subprocess.STDOUT)
def wait_port(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close(); return
        except OSError:
            time.sleep(0.05)
    raise SystemExit("no listener on %d" % port)
def exchange(port, data, timeout=8, pieces=None):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    out = b""
    try:
        for part in (pieces or [data]):
            s.sendall(part); time.sleep(0.05 if pieces else 0)
        while True:
            b = s.recv(65536)
            if not b: break
            out += b
    except socket.timeout:
        out += b"<timeout>"
    except OSError as e:
        out += b"<%s>" % type(e).__name__.encode()
    s.close()
    return out
def norm(out):
    out = re.sub(rb"(?i)date: [^\r]*", b"date: X", out)
    if len(out) > 1500:
        out = out[:600] + b"...len=%d md5=%s..." % (len(out), hashlib.md5(out).hexdigest().encode()) + out[-100:]
    return out
def req(path, method="GET", headers=(), body=b""):
    h = "".join(f"{x}\r\n" for x in headers)
    if body and not any(x.lower().startswith("transfer") for x in headers):
        h += f"content-length: {len(body)}\r\n"
    return f"{method} {path} HTTP/1.1\r\nhost: a.example\r\n{h}connection: close\r\n\r\n".encode() + body
def chunked(body, size, trailers=b""):
    out = b""
    for i in range(0, len(body), size):
        c = body[i:i+size]; out += b"%x\r\n" % len(c) + c + b"\r\n"
    return out + b"0\r\n" + trailers + b"\r\n"
