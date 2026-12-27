# A `mode tcp` client which closes, half-closes or resets while the server connection is being made (timeline.py, STAT=1;
# the server is a listener with a full backlog). C closes at once only when nothing of the client's is held; a reset behind
# data is heard only where its socket is still read, which the content rules decide.
import socket as _s
CASES=[]
_full=_s.socket(); _full.bind(("127.0.0.1",0)); _full.listen(0); _fill=[]
for _i in range(3):
    c=_s.socket(); c.setblocking(False); c.connect_ex(("127.0.0.1",_full.getsockname()[1])); _fill.append(c)
TCPB = BASE.replace("mode http","mode tcp").replace("option httplog","option tcplog").replace("127.0.0.1:{s1}","127.0.0.1:%d"%_full.getsockname()[1])
for end in ("CLOSE","SHUT","RESET"):
    for nm,pre in (("",[0.2]),("data-",[b"abc",0.2]),("latedata-",[0.2,b"abc",0.2])):
        CASES.append(dict(name="tcp-"+nm+end, base=TCPB, send=pre+[end], wait=4.6))
        CASES.append(dict(name="tcp-abort-"+nm+end, base=TCPB, rules="option abortonclose", send=pre+[end], wait=4.6))
        CASES.append(dict(name="tcp-rules-"+nm+end, base=TCPB, rules="tcp-request inspect-delay 1s\n    tcp-request content accept if { req.len ge 1 }", send=pre+[end], wait=4.6))
R={"acc":"tcp-request content accept","accd":"tcp-request inspect-delay 1s\n    tcp-request content accept","we":"tcp-request inspect-delay 100ms\n    tcp-request content accept if WAIT_END","var":"tcp-request content set-var(sess.a) str(b)", "delayonly":"tcp-request inspect-delay 1s","conn":"tcp-request connection accept","rsp":"tcp-response content accept","len":"tcp-request inspect-delay 1s\n    tcp-request content accept if { req.len ge 1 }"}
for n,r in R.items():
    CASES.append(dict(name=n+"-early-RESET", base=TCPB, rules=r, send=[b"abc",0.4,"RESET"], wait=4.6))
    CASES.append(dict(name=n+"-late-RESET", base=TCPB, rules=r, send=[0.3,b"abc",0.2,"RESET"], wait=4.6))
    CASES.append(dict(name=n+"-late2-RESET", base=TCPB, rules=r, send=[0.3,b"abc",0.2,b"def",0.2,"RESET"], wait=4.6))
CASES.append(dict(name="none-late2-RESET", base=TCPB, send=[0.3,b"abc",0.2,b"def",0.2,"RESET"], wait=4.6))
CASES.append(dict(name="none-late2-SHUT", base=TCPB, send=[0.3,b"abc",0.2,b"def",0.2,"SHUT"], wait=4.6))
CASES.append(dict(name="retry-nodata-CLOSE", base=TCPB, send=[1.3,"CLOSE"], wait=3.6))
CASES.append(dict(name="retry-nodata-RESET", base=TCPB, send=[1.3,"RESET"], wait=3.6))
CASES.append(dict(name="retry-data-RESET", base=TCPB, send=[b"abc",1.3,"RESET"], wait=3.6))
