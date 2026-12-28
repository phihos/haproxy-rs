#!/usr/bin/env python3
# Requests, one after another, over HTTP/3 to the reference and to ours; answers and log lines are compared.
from common import *
import json
import random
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
            if (server.poll() or 0) < 0: CRASHED.add(name)
            server.send_signal(signal.SIGTERM); client.send_signal(signal.SIGTERM); server.wait(8); client.wait(8)
            logs[name]=[l for l in open(f"{W}/{name}-srv.log").read().splitlines() if l.startswith("f") or l[:1].isdigit()]
    finally:
        for p in procs:
            if p.poll() is None: p.kill()
    return res,logs
CRASHED=set()
RULES="  http-request deny if { path /deny }\n  http-request redirect location /x if { path /redirect }\n  http-request return status 200 content-type text/plain string hi if { path /return }\n"
def draw(seed, count):
    """`count` requests, each with its number in the path so that its log line can be found."""
    R=random.Random(seed); out=[]
    for n in range(count):
        method=R.choice(["GET","GET","GET","HEAD","POST","POST","PUT","DELETE","OPTIONS"])
        path=R.choice(["/a","/p","/p/%2f","/a/../b","//x","/chunked","/trailers","/early","/close","/204","/304","/short",
            "/badchunk","/nothing","/hdrs","/deny","/redirect","/return","/big%d"%R.choice([0,1,100,16383,16384,70000,R.randrange(300000)])])
        headers=[R.choice(["te: trailers","cookie: a=1","cookie: b=2","x-h: "+"v"*R.choice([1,200,5000,20000]),"accept: */*",
            "x-empty:","expect: 100-continue","connection: x-a","x-a: 1","content-type: a/b","host: other"]) for _ in range(R.choice([0,0,1,2,4]))]
        body=b""
        if method in ("POST","PUT") or R.random()<0.05:
            body=b"q"*R.choice([0,1,5,1200,16384,70000,R.randrange(300000)])
            if R.random()<0.3:
                headers=[h for h in headers if not h.startswith("expect")]+["transfer-encoding: chunked"]
                body=chunked(body,R.choice([1000,4096,65000]),R.choice([b"",b"x-t: 1\r\n"]))
        out.append(req("%s?c=%d&"%(path,n),method,headers,body))
    return out
def sample(seed, count):
    cases=draw(seed,count)
    res,logs=run(cases,RULES)
    mask=lambda l: re.sub(r" \d+/\d+/\d+/\d+/\+?\d+ "," C ",re.sub(r"sid=\d+ Th=-?\d+","",l))
    line=lambda name,i: [mask(l) for l in logs[name] if "?c=%d& "%i in l]
    out={"cases":list(range(count)),"reached":[],"differ":[],"crashed":list(range(count)) if "ref" in CRASHED else []}
    for i in range(count):
        # The point: the reference answered the request.
        if res["ref"][i].startswith(b"HTTP/1."): out["reached"].append(i)
        if res["ref"][i]!=res["ours"][i] or line("ref",i)!=line("ours",i):
            out["differ"].append(i)
            if len(out["differ"])<=int(os.environ.get("SHOW","3")):
                print("== case",i,cases[i][:200]); print(" ref ",res["ref"][i][:300],line("ref",i)); print(" ours",res["ours"][i][:300],line("ours",i))
    print(count,"cases,",len(out["differ"]),"differ")
    print("SAMPLE "+json.dumps(out))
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
    if sys.argv[1:2] == ["random"]:
        sample(int(sys.argv[2]), int(sys.argv[3]))
    else:
        res, logs = run(CASES, RULES)
        report(CASES, res, logs)
