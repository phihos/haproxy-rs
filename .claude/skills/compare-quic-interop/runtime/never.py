# Peers which never read, while others come and go: the server's VmRSS over time. never.py [SECONDS [CONNS]]
# CONNS connections each ask for 20 bodies of 1 MB and then goes silent (`mute`: nothing is
# acknowledged) or acknowledges and gives no more credit (`credit`).
# EXTRA=lines of `global`, WARM=seconds to wait after the start.
import os, sys, time, resource, subprocess
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common, probe
from qcrypto import varint

secs = float(sys.argv[1]) if len(sys.argv) > 1 else 12
conns = int(sys.argv[2]) if len(sys.argv) > 2 else 50
B = int(os.environ.get("BASE", "27900"))
STREAMS = int(os.environ.get("STREAMS", "20"))


def rss(p):
    return int([l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")][0].split()[1])


def stalled(port, kind):
    c, ok = probe.connect(port)
    c.h3_setup()
    get = c.h3_frame(1, c.qpack_get(b"/big1000000"))
    c.send_1rtt(b"".join(c.stream_frame(4 * j, get) for j in range(STREAMS)))
    if kind == "credit":
        end = time.time() + 0.5
        while time.time() < end:
            c.recv_all(0.05)
            c.send_1rtt(c.ack_frame(3))
    return c


def other(port):
    c, ok = probe.connect(port)
    c.h3_setup()
    c.request(0, b"/a", wait=0.5)
    c.send_1rtt(b"\x1d" + varint(0x100) + varint(0))
    c.sock.close()


back = subprocess.Popen([sys.executable, "-I", f"{common.HERE}/backend.py", str(B)])
resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
try:
    for kind in os.environ.get("KINDS", "mute,credit").split(","):
        for i, name in enumerate(os.environ.get("NAMES", "ref,ours").split(",")):
            port = B + 1 + i
            extra = "  nbthread 1\n" + os.environ.get("EXTRA", "")
            cfg = common.server_cfg(port, B, extra, "", "").replace("timeout client 5s", "timeout client 60s")
            srv = common.start(probe.BINS[name], cfg.replace("log stdout format raw local0", "no log"), f"{name}-never")
            try:
                time.sleep(float(os.environ.get("WARM", "0.5")))
                other(port)
                before, kept, came, marks = rss(srv), [], 0, []
                for n in range(conns):
                    kept.append(stalled(port, kind))
                made, start = rss(srv), time.time()
                while time.time() - start < secs:
                    other(port)
                    came += 1
                    if time.time() - start > (len(marks) + 1) * secs / 4:
                        marks.append(rss(srv))
                if os.environ.get("AFTER"):  # e.g. a vgdb or gdb command, given the server's pid
                    subprocess.run(f"{os.environ['AFTER']} {srv.pid}", shell=True)
                print(kind, name, "KiB before", before, "with", conns, "stalled", made, "then", marks, "after", came,
                      "others, alive", srv.poll() is None, flush=True)
                for c in kept:
                    c.sock.close()
            finally:
                srv.terminate()
                srv.wait()
finally:
    back.kill()
