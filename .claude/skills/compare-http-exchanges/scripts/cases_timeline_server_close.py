# Whether a server connection which is not kept ends with a FIN or a reset (timeline.py): the body with the head, split
# or after it. What a kept connection shows is the end of the run.
CASES=[]
GET = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
POST = b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\n\r\nabc"
H = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
HC = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
for opt in ("http-server-close","httpclose","http-keep-alive","nolinger"):
    r = "option "+opt
    for nm,req in (("get",GET),("post",POST),("getclose",GET.replace(b"host: a",b"host: a\r\nconnection: close"))):
        for h,hn in ((H,""),(HC,"-srvclose")):
            CASES.append(dict(name=f"{opt}-{nm}{hn}-late", rules=r, serve=["head",("send",h),("sleep",0.3),("send",b"abcd"),"drain"], send=[req], wait=1.5))
            CASES.append(dict(name=f"{opt}-{nm}{hn}-atonce", rules=r, serve=["head",("send",h+b"abcd"),"drain"], send=[req], wait=1.5))
            CASES.append(dict(name=f"{opt}-{nm}{hn}-split", rules=r, serve=["head",("send",h+b"ab"),("sleep",0.3),("send",b"cd"),"drain"], send=[req], wait=1.5))
