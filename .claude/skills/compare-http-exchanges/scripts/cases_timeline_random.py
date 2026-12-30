# Random cases for timeline.py: answers before the request has ended, times kinds of answer, options, framing and ends of
# the client. SEED=1 N=250 WORKERS=12 STAT=1 python3 -B timeline.py cases_timeline_random.py; on two builds it shows what is new.
import random,os
r=random.Random(int(os.environ["SEED"])); N=int(os.environ["N"])
CASES=[]
NEXT=b"GET /n HTTP/1.1\r\nHost: a\r\n\r\n"
R=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
RC=b"HTTP/1.1 413 Big\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno"
RK=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
NC=b"HTTP/1.1 204 No\r\n\r\n"
KIND={
 "deny":dict(rules="http-request deny"),"deny429":dict(rules="http-request deny deny_status 429"),
 "return":dict(rules="http-request return status 200 content-type a/b string hi"),
 "redirect":dict(rules="http-request redirect location /x"),
 "reject":dict(rules="http-request reject"),
 "tarpit":dict(rules="timeout tarpit 700ms\n    http-request tarpit"),
 "respdeny":dict(rules="http-response deny",serve=["head",("send",R),"drain"]),
 "waitbody":dict(rules="http-request wait-for-body time 700ms"),
 "waitdeny":dict(rules="http-request wait-for-body time 700ms\n    http-request deny"),
 "502":dict(serve=["head","close"]),"garbage":dict(serve=["head",("send",b"junk\r\n\r\n"),"drain"]),
 "504":dict(serve=["head","drain"],ts="700ms"),
 "ok":dict(serve=["head",("send",R),"drain"]),"okchunk":dict(serve=["head",("send",RK),"drain"]),
 "okclose":dict(serve=["head",("send",RC),"drain"]),"204":dict(serve=["head",("send",NC),"drain"]),
 "stats":dict(rules="stats enable\n    stats uri /u"),
 "monitor":dict(rules="monitor-uri /u"),
}
OPT=["","option httpclose","option http-server-close","timeout http-keep-alive 700ms","option http-buffer-request","http-request set-timeout client 700ms","option nolinger","option abortonclose","timeout http-request 700ms"]
for n in range(N):
    k=r.choice(list(KIND)); c=dict(KIND[k]); opt=r.choice(OPT)
    # NOLINGER=1: each case with `option nolinger` too, where the end of the server's side tells a reset from a close.
    c["rules"]=opt+"\n    "+c.get("rules","")
    if os.environ.get("NOLINGER") and opt!="option nolinger": c["rules"]="option nolinger\n    "+c["rules"]
    ver=r.choice([b"1.1"]*5+[b"1.0"]); extra=r.choice([b""]*6+[b"Connection: close\r\n",b"Expect: 100-continue\r\n",b"Connection: keep-alive\r\n"])
    m=r.choice([b"POST"]*4+[b"GET",b"PUT"])
    if ver==b"1.1" and r.random()<.5:
        head=b"Transfer-Encoding: chunked\r\n"; parts=[b"a\r\n0123456789\r\n",b"5\r\nabcde\r\n",b"0\r\n\r\n"]; how="chunk"
        if r.random()<.45:
            i=r.randrange(1,3); parts[i:]=[r.choice([b"zz\r\n",b"5\r\nabcdeX",b"-1\r\n",b"0\r\nbad header\r\n\r\n"])]; how="badchunk"
    else: head=b"Content-Length: 40\r\n"; parts=[b"0123456789",b"x"*30]; how="cl"
    send=[m+b" /u HTTP/"+ver+b"\r\nHost: a\r\n"+head+extra+b"\r\n"]
    end=r.choice(["all","all","next","next","stop","SHUT","CLOSE","RESET","nextSHUT"])
    if r.random()<.5: send[0]+=parts.pop(0)
    for i,p in enumerate(parts):
        if end in("stop","SHUT","CLOSE","RESET") and i==len(parts)-1: break
        send+=[1.0,p]
    if end.startswith("next"): send[-1]=send[-1]+NEXT if isinstance(send[-1],bytes) else NEXT
    if end in("SHUT","CLOSE","RESET","nextSHUT"): send+=[1.0,end.replace("next","")]
    c.setdefault("tc","1700ms"); c.setdefault("ts","3700ms")
    CASES.append(dict(c,name=f"{n} {k} [{opt}] {m.decode()} {ver.decode()} {how} {end} {extra.decode().strip()}",send=send,wait=4.2))
