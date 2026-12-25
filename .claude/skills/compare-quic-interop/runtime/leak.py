# Streams which never become requests, round after round: the server's memory, and how many it takes in the time.
# leak.py reset|bad|empty|get SECONDS PORT. What both let a peer keep open (unidirectional streams: three) is bounded by
# the stream limit and needs no rounds.
import os, sys, subprocess, time, signal

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe
from qcrypto import varint

kind, secs, port = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 27810


def rss(p):
    return int([l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")][0].split()[1])


def go(name):
    path = f"{probe.W}/l{port}.cfg"
    open(path, "w").write(probe.cfg(port, extra="  nbthread 1"))
    srv = subprocess.Popen([probe.BINS[name], "-f", path, "-db"], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        time.sleep(.5)
        c, ok = probe.connect(port)
        c.h3_setup()
        limit = [100]
        old = c.on_frames

        def frames(space, fr):
            for t, i in fr:
                if t == 0x12:
                    limit[0] = max(limit[0], i)
            old(space, fr)

        c.on_frames = frames
        before = rss(srv)
        sid, marks = 0, []
        full = c.h3_frame(1, c.qpack_get())
        end, mark = time.time() + secs, time.time() + secs / 4
        while time.time() < end and not c.closed:
            batch = b""
            while (sid >> 2) < limit[0] and len(batch) < 900:
                if kind == "reset":  # half a HEADERS frame, then RESET_STREAM
                    batch += c.stream_frame(sid, full[:5], fin=False) + varint(4) + varint(sid) + varint(0x10c) + varint(5)
                elif kind == "bad":  # two :method
                    batch += c.stream_frame(sid, c.h3_frame(1, b"\0\0\xd1\xd1"))
                elif kind == "empty":
                    batch += varint(4) + varint(sid) + varint(0x10c) + varint(0)
                else:
                    batch += c.stream_frame(sid, full)
                sid += 4
            c.send_1rtt(c.ack_frame(3) + batch)
            c.recv_all(0.002 if batch else 0.02)
            c.streams.clear()
            c.events.clear()
            if time.time() > mark:
                marks.append((sid // 4, rss(srv)))
                mark += secs / 4
        print(kind, name, "streams", sid // 4, "KiB before", before, "(streams, KiB)", marks, "closed", c.closed,
              "alive", srv.poll() is None, flush=True)
    finally:
        srv.send_signal(signal.SIGKILL)
        srv.wait()


go("ref")
go("ours")
