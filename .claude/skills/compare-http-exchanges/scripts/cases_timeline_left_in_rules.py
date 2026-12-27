# A client which leaves during `pause` or `do-resolve` (timeline.py, STAT=1): the rules after it run on, and what they
# do not answer ends ahead of the server.
CASES=[]
GET = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
LF = BASE.replace("option httplog",'log-format "%ST %tsc %B %U %b/%s %TR/%Tw/%Tc/%Tr/%Ta v=%[var(txn.a)],%[var(txn.b)] %hs"')
for after in ("", "http-request set-var(txn.b) str(after)", "http-request deny", "http-request return status 200", "http-request pause 700ms\n    http-request set-var(txn.b) str(after)","http-request redirect location /x","use_backend nothing if TRUE"):
    for end in ("SHUT","CLOSE","RESET"):
        CASES.append(dict(name="pause;%s %s"%(after.split()[1] if after else "-",end), base=LF, rules="http-request pause 800ms\n    http-request set-var(txn.a) str(set)\n    "+after, extra="\nbackend nothing\n", send=[GET,0.2,end], wait=2.5))
        RES="\nresolvers ns\n    nameserver n1 127.0.0.1:{dead}\n    timeout resolve 800ms\n    timeout retry 800ms\n    resolve_retries 1\nbackend nothing\n"
        CASES.append(dict(name="resolve;%s %s"%(after.split()[1] if after else "-",end), base=LF, rules="http-request do-resolve(txn.ip,ns) hdr(host)\n    http-request set-var(txn.a) str(set)\n    "+after, extra=RES, send=[GET,0.2,end], wait=2.5))
    CASES.append(dict(name="abortonclose;%s"%(after.split()[1] if after else "-"), base=LF, rules="option abortonclose\n    http-request pause 800ms\n    http-request set-var(txn.a) str(set)\n    "+after, extra="\nbackend nothing\n", send=[GET,0.2,"CLOSE"], wait=2.5))
    CASES.append(dict(name="noabortonclose;%s"%(after.split()[1] if after else "-"), base=LF, rules="no option abortonclose\n    http-request pause 800ms\n    http-request set-var(txn.a) str(set)\n    "+after, extra="\nbackend nothing\n", send=[GET,0.2,"SHUT"], wait=2.5))
