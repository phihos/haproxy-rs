#!/usr/bin/env python3
# Requests, one after another, over HTTP/3 to the reference and to ours; answers and log lines are compared.
from common import *
import json
def run(cases, rules="", bind="", extra="", cextra="", names=("ref","ours"), back_needed=True, show=True):
    back = subprocess.Popen([sys.executable, "-I", f"{HERE}/backend.py", str(BASE)])
    procs=[back]; res={}; logs={}
    try:
        for i,name in enumerate(names):
            binary = REF if name=="ref" else OURS
            q,h = BASE+1+2*i, BASE+2+2*i
            server = start(binary, server_cfg(q, BASE, extra, rules, bind), f"{name}-srv"); procs.append(server)
            time.sleep(0.3)
            client = start(REF, client_cfg(h,q,cextra), f"{name}-cli"); procs.append(client)
            wait_port(h)
            res[name]=[c(h) if callable(c) else norm(exchange(h,c)) for c in cases]
            time.sleep(0.5)
            server.send_signal(signal.SIGTERM); client.send_signal(signal.SIGTERM); server.wait(8); client.wait(8)
            logs[name]=[l for l in open(f"{W}/{name}-srv.log").read().splitlines() if l.startswith("f") or l[:1].isdigit()]
    finally:
        for p in procs:
            if p.poll() is None: p.kill()
    return res,logs
def report(cases,res,logs, all=False):
    bad=0
    for i,c in enumerate(cases):
        a,b=res["ref"][i],res["ours"][i]
        if a!=b or all:
            bad+=a!=b
            print("== case",i, c if callable(c) else c[:80]); print(" ref ",a[:600]); print(" ours",b[:600])
    print(len(cases),"cases,",bad,"differ")
    mask=lambda l: re.sub(r"sid=\d+ Th=-?\d+","",l)
    import difflib
    for line in difflib.unified_diff(list(map(mask,logs["ref"])),list(map(mask,logs["ours"])),"ref","ours",lineterm="",n=0): print(line[:300])

CASES = [req("/a"), req("/a?q=1", "HEAD"), req("/big100"), req("/big16384"), req("/big100000"), req("/big3000000"),
    req("/chunked"), req("/trailers"), req("/trailers", headers=["te: trailers"]), req("/early"), req("/close"), req("/204"), req("/304"),
    req("/big50", "HEAD"), req("/short"), req("/badchunk"), req("/nothing"), req("/hdrs"), req("/drip"),
    req("/p", "POST", body=b"hello"), req("/p", "POST", body=b"z"*200000), req("/p", "POST", body=b"z"*3000000),
    req("/p", "POST", ["transfer-encoding: chunked"], chunked(b"q"*50000, 1000)),
    req("/p", "POST", ["transfer-encoding: chunked"], chunked(b"abc", 3, b"x-a: 1\r\n")),
    req("/p", "POST", ["expect: 100-continue"], b"waited"),
    req("/deny"), req("/redirect"), req("/return"), req("/big100000", headers=["cookie: a=1", "cookie: b=2"]), req("/c", headers=["cookie: a=1", "cookie: b=2"]),
    req("/p", "POST", body=b""), req("/o", "OPTIONS"), req("/deny", "POST", body=b"n"*500000), req("/return", "POST", body=b"n"*3000000),
    req("/hdr", headers=["x-h: " + "v"*4000]), req("/a", "DELETE"), req("*", "OPTIONS"),
]
if __name__ == "__main__":
    res, logs = run(CASES, "  http-request deny if { path /deny }\n  http-request redirect location /x if { path /redirect }\n  http-request return status 200 content-type text/plain string hi if { path /return }\n")
    report(CASES, res, logs)
