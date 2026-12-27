# A server which answers 101 or a CONNECT with 200 and closes at once, later, or before the client sends its
# bytes (timeline.py, STAT=1). C counts eresp for the atonce cases in some runs only.
CASES=[]
def case(n,**k): CASES.append(dict(name=n,**k))
GET = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
UP = b"GET / HTTP/1.1\r\nhost: a\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n"
R101 = b"HTTP/1.1 101 SP\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n"
for nm,extra in (("pipe",GET),("bytes",b"abc"),("none",b"")):
    case("%s-atonce"%nm, serve=["head",("send",R101+b"xyz"),"close"], send=[UP+extra], wait=3, tc="1s", ts="1s")
    case("%s-nodata"%nm, serve=["head",("send",R101),"close"], send=[UP+extra], wait=3, tc="1s", ts="1s")
    case("%s-later"%nm, serve=["head",("send",R101+b"xyz"),("sleep",0.5),"close"], send=[UP+extra], wait=3, tc="1s", ts="1s")
    case("%s-split"%nm, serve=["head",("send",R101+b"xyz"),"close"], send=[UP,0.3,extra], wait=3, tc="1s", ts="1s")
CON = b"CONNECT a:1 HTTP/1.1\r\nhost: a:1\r\n\r\n"
for nm,extra in (("bytes",b"abc"),("none",b"")):
    case("connect-%s-atonce"%nm, serve=["head",("send",b"HTTP/1.1 200 OK\r\n\r\nxyz"),"close"], send=[CON+extra], wait=3, tc="1s", ts="1s")
    case("connect-%s-later"%nm, serve=["head",("send",b"HTTP/1.1 200 OK\r\n\r\nxyz"),("sleep",0.5),"close"], send=[CON+extra], wait=3, tc="1s", ts="1s")
