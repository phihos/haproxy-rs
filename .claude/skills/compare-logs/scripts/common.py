"""Proxies, the CLI and the masking of what changes from run to run."""
import atexit, json, os, re, resource, shutil, signal, socket, subprocess, sys, tempfile, threading, time
sys.dont_write_bytecode = True
resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
# A directory of this run: unix socket paths have to be short.
D = tempfile.mkdtemp(prefix="logs.")
atexit.register(shutil.rmtree, D, True)
def free(k=socket.SOCK_STREAM):
    s=socket.socket(socket.AF_INET,k); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
class Proxy:
    def __init__(self, binary, cfg, d, name="h"):
        os.makedirs(d,exist_ok=True)
        self.dir=d
        open(f"{d}/{name}.cfg","w").write(cfg)
        self.err=open(f"{d}/{name}.err","wb")
        self.p=subprocess.Popen([binary,"-db","-f",f"{d}/{name}.cfg"],start_new_session=True,stdout=self.err,stderr=subprocess.STDOUT)
        import threading
        self.t=threading.Timer(90,self.kill); self.t.start()
    def alive(self): return self.p.poll() is None
    def kill(self):
        try: os.killpg(self.p.pid,9)
        except Exception: pass
        self.p.wait(); self.t.cancel()
def cli(path, cmd, wait=5):
    s=socket.socket(socket.AF_UNIX); s.settimeout(wait); s.connect(path); s.sendall(cmd.encode()+b"\n"); s.shutdown(socket.SHUT_WR); r=b""
    try:
        while True:
            d=s.recv(65536)
            if not d: break
            r+=d
    except socket.timeout: r+=b"<timeout>"
    s.close(); return r
def ready(path, n=100):
    for i in range(n):
        try:
            s=socket.socket(socket.AF_UNIX); s.connect(path); s.close(); return True
        except OSError: time.sleep(0.05)
    return False
def mask(b):
    b=re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?([+-]\d\d:\d\d|Z)",b"ISODATE",b)
    b=re.sub(rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 0-9]\d \d\d:\d\d:\d\d",b"DATE",b)
    b=re.sub(rb"\[\d+\]:",b"[PID]:",b)
    b=re.sub(rb"(mytag|haproxy) \d+ ",rb"\1 PID ",b)
    b=re.sub(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\n",b"ISODATE.\n",b)
    return b

class Sample:
    """The last line of a run, for compare-with-reference/scripts/sample_runtime.py. `ROUNDS=n` in the
    environment: so many seeds, whatever differs, instead of a time."""
    def __init__(self):
        self.rounds=int(os.environ.get("ROUNDS","0"))
        self.lines={"cases":[],"reached":[],"differ":[],"crashed":[]}
    def add(self, seed, reached, differs):
        self.lines["cases"].append(seed)
        if reached: self.lines["reached"].append(seed)
        if differs: self.lines["differ"].append(seed)
    def over(self, done, end, bad):
        return done>=self.rounds if self.rounds else time.time()>=end or bad>=4
    def print(self):
        if self.rounds: print("SAMPLE "+json.dumps(self.lines))
