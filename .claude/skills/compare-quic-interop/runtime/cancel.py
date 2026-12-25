# Clients which leave or stall in the middle of an exchange; the log lines tell how the server took it.
from exchanges import *
import common
common.FORMAT = r'"%ST %B %HU %tsc %fc|"'
def abort(data, after=0.5, read=0, rst=False):
    def f(h):
        s = socket.create_connection(("127.0.0.1", h), timeout=5)
        s.sendall(data)
        got = b""
        try:
            while len(got) < read:
                b = s.recv(65536)
                if not b: break
                got += b
        except socket.timeout: pass
        time.sleep(after)
        if rst:
            import struct
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close(); time.sleep(0.5)
        return b"%d" % (len(got) >= read)
    return f
def stall(data, timeout=12):
    def f(h):
        t = time.time()
        out = norm(exchange(h, data, timeout=timeout))
        return out + b" after %d" % round(time.time() - t)
    return f
partial = b"POST /p HTTP/1.1\r\nhost: a.example\r\ncontent-length: 1000\r\nconnection: close\r\n\r\nabc"
cases = [abort(req("/slow")), abort(req("/drip"), 0.7, 40), abort(req("/big30000000"), 0.3, 100000), abort(partial),
         abort(partial, rst=True), abort(req("/slow"), rst=True),
         abort(b"POST /p HTTP/1.1\r\nhost: a.example\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n"),
         req("/a"), stall(partial), stall(req("/slow")), stall(req("/a"))]
names = sys.argv[1:] or ("ref","ours")
res, logs = run(cases, names=names)
for i in range(len(cases)):
    r = [res[n][i] for n in names]
    if len(set(r)) > 1 or len(names) == 1: print(i, r)
for n in names: print(n); print("\n".join(" ".join(l.split()) for l in logs[n]))
