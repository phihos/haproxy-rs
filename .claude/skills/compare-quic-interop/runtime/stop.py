# A soft stop with requests under way: stop.py [global line] [bind options]
from exchanges import *
import common, threading
common.FORMAT = r'"%ST %B %HU %tsc|"'
def sig(name_sig):
    def f(h):
        out = {}
        def go(k, r): out[k] = norm(exchange(h, r, timeout=10))[:200]
        ts = [threading.Thread(target=go, args=(k, req(p))) for k, p in enumerate(["/slow", "/drip"])]
        for t in ts: t.start()
        time.sleep(0.6)
        srv = subprocess.run(["pgrep", "-f", name_sig], capture_output=True, text=True).stdout.split()
        t0 = time.time()
        for p in srv: os.kill(int(p), signal.SIGUSR1)
        for t in ts: t.join()
        later = norm(exchange(h, req("/a"), timeout=8))[:80]
        time.sleep(0.5)
        alive = subprocess.run(["pgrep", "-f", name_sig], capture_output=True).returncode == 0
        return repr((sorted(out.items()), later, "alive" if alive else "gone")).encode()
    return f
import sys
extra = sys.argv[1] if len(sys.argv) > 1 else ""
bind = sys.argv[2] if len(sys.argv) > 2 else ""
for n in ("ref", "ours"):
    res, logs = run([sig(f"{common.W}/{n}-srv.cfg")], names=(n,), extra=extra, bind=bind)
    print(n, res[n][0].decode(), logs[n])
