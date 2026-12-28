#!/usr/bin/env python3
"""Instructions per request of the HTTP/3 layer and the mux of a listener (callgrind, one thread), which answers by
itself: the difference of a run with N and one with 2N requests (callgrind_control stalls a listener here). The reference is the client and keeps one connection. It speaks clear QMux: ours built without
VALGRIND_BUG_494162=1 panics at a TLS handshake under valgrind, and the streams are the same code.

    icount.py BINARY... [N=1000]        each binary in turn under callgrind; stable to about 0.5%

KEEP=prefix keeps each dump (PREFIX.BINARY.N) for callgrind_annotate.
W is a directory for its files (common.py wants one). EXTRA adds lines to the listener's configuration."""
import os, sys, subprocess, tempfile, time, glob, re, signal, socket
sys.dont_write_bytecode = True
# glibc copies what is longer than some 4 kB with `rep movsb`, which callgrind counts once per byte: a value that grows past
# it then seems to cost thousands of instructions. Copies are counted as the vector moves they are otherwise.
os.environ.setdefault("GLIBC_TUNABLES", "glibc.cpu.x86_rep_movsb_threshold=100000000")
os.environ.setdefault("W", tempfile.mkdtemp(prefix="qicount-"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import W, client_cfg, start, wait_port
N = int(os.environ.get("N", "1000"))
Q, CL = int(os.environ.get("BASE", "25300")), int(os.environ.get("BASE", "25300")) + 1
REQ = b"GET /a HTTP/1.1\r\nhost: a\r\n\r\n"

def requests(s, n):
    for _ in range(n):
        s.sendall(REQ)
        got = b""
        while not got.endswith(b"x" * 20):
            b = s.recv(65536)
            assert b, got
            got += b

def run(binary, n):
    """The instructions of the whole process which served `n` requests."""
    cfg = f"""global
  expose-experimental-directives
  nbthread 1
  chroot /
{os.environ.get("EXTRA", "")}
defaults
  mode http
  timeout client 100s
frontend f
  bind 127.0.0.1:{Q} proto qmux
  http-request return status 200 string {"x" * 20} content-type text/plain
"""
    open(f"{W}/under.cfg", "w").write(cfg)
    out = f"{W}/cg"
    under = subprocess.Popen(["valgrind", "--tool=callgrind", f"--callgrind-out-file={out}", binary, "-f",
                              f"{W}/under.cfg", "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = client_cfg(CL, Q).replace("quic4@127.0.0.1:%d ssl verify none alpn h3 sni str(a.example)" % Q,
                                       "127.0.0.1:%d proto qmux" % Q)
    client = start(os.environ.get("REF", "/home/user/upstream/ref/haproxy"), client, "cli")
    try:
        time.sleep(4)
        wait_port(CL)
        s = socket.create_connection(("127.0.0.1", CL))
        s.settimeout(30)
        requests(s, n)
        under.terminate()
        under.wait(30)
        dump = open(out).read()
        if "summary:" not in dump and "totals:" not in dump:
            raise SystemExit(f"no counts, exit {under.returncode}: {dump[:300]!r} {glob.glob(out + '*')}")
        if os.environ.get("KEEP"):
            open(f"{os.environ['KEEP']}.{os.path.basename(binary)}.{n}", "w").write(dump)
        return int(re.search(r"^(?:summary|totals): (\d+)", dump, re.M).group(1))
    finally:
        under.kill(); under.wait()
        client.kill(); client.wait()
        for f in glob.glob(out + "*"):
            os.remove(f)

for binary in sys.argv[1:]:
    low, high = run(binary, N), run(binary, 2 * N)
    print(f"{binary}: {(high - low) / N:.0f} instructions a request", flush=True)
