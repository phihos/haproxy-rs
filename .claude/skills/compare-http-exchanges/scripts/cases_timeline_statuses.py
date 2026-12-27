# 1xx set by a rule, a 101 whose status a rule changes, 100-continue to a half-closed client, and responses whose
# content-length a rule has changed (timeline.py, STAT=1). The 101 and filter cases still differ.
CASES=[]
def case(n,**k): CASES.append(dict(name=n,**k))
GET = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
UP = b"GET / HTTP/1.1\r\nhost: a\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n"
R101 = b"HTTP/1.1 101 SP\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n"
up = ["head",("send",R101),("sleep",0.3),("send",b"tunneldata"),"drain"]
for st in (200,201,103,102,100,199):
    r="http-response set-status %d"%st
    case("101to%d-idle"%st, rules=r, serve=up, send=[UP,0.5,b"cli"], wait=3, tc="1s", ts="1s")
    case("101to%d-close"%st, rules=r, serve=up, send=[UP,0.6,b"cli",0.3,"CLOSE"], wait=1)
    case("101to%d-sclose"%st, rules=r, serve=["head",("send",R101+b"xyz"),"close"], send=[UP], wait=1.5)
    case("101to%d-next"%st, rules=r, serve=up, send=[UP,0.6,GET], wait=1.5)
OKR = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
for st in (101,103,100):
    r="http-response set-status %d"%st
    case("200to%d"%st, rules=r, send=[GET], wait=3, tc="1s", ts="1s")
    case("200to%d-pipe"%st, rules=r, send=[GET+GET], wait=3, tc="1s", ts="1s")
    case("200to%d-upg-pipe"%st, rules=r, send=[UP+GET], wait=3, tc="1s", ts="1s")
    case("200to%d-fin"%st, rules=r, send=[GET,"SHUT"], wait=1.5)
    case("200to%d-nff-fin"%st, rules=r, send=[GET], serve=["head",("send",OKR),"close"], wait=1.5, base=BASE.replace("nbthread 1","nbthread 1\n    tune.disable-fast-forward"))
    case("200to%d-filter-close"%st, rules="filter trace quiet\n    "+r, send=[GET], serve=["head",("send",OKR),"close"], wait=1.5)
EXP = b"POST / HTTP/1.1\r\nhost: a\r\nexpect: 100-continue\r\ncontent-length: 4\r\n\r\n"
for i in range(8):
    case("half-100-%d"%i, serve=["head",("send",b"HTTP/1.1 100 Continue\r\n\r\n"),("sleep",0.3),("send",OKR),"drain"], send=[EXP,"SHUT"], wait=1.5)
    case("half-100-data-%d"%i, serve=["head",("send",b"HTTP/1.1 100 Continue\r\n\r\n"),("sleep",0.3),("send",OKR),"drain"], send=[EXP+b"abcd","SHUT"], wait=1.5)
# a response which fails for too much data
for nm,cl in (("short",2),("long",40)):
    case("resize-%s-atonce"%nm, rules="http-response set-header content-length %d"%cl, serve=["head",("send",b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabcdefgh"),"drain"], send=[GET], wait=3, tc="1s", ts="1s")
    case("resize-%s-late"%nm, rules="http-response set-header content-length %d"%cl, serve=["head",("send",b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n"),("sleep",0.3),("send",b"abcdefgh"),"drain"], send=[GET], wait=3, tc="1s", ts="1s")
    case("resize-%s-late-nff"%nm, rules="http-response set-header content-length %d"%cl, serve=["head",("send",b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n"),("sleep",0.3),("send",b"abcdefgh"),"drain"], send=[GET], wait=3, tc="1s", ts="1s", base=BASE.replace("nbthread 1","nbthread 1\n    tune.disable-fast-forward"))
