# A TCP stream turned into HTTP whose request head fails: what the backend of a `listen` counts (timeline.py, STAT=1).
CASES=[]
def case(n,**k): CASES.append(dict(name=n,**k))
L = BASE.replace("mode http","mode tcp",1).replace("option httplog","option tcplog")
for i in range(2):
    case("listen-switch-hdr-%d"%i, base=L, rules="tcp-request content switch-mode http", send=[b"GET / HTTP/1.1\r\n"], wait=3, tc="1s")
    case("listen-switch-part-%d"%i, base=L, rules="tcp-request content switch-mode http", send=[b"GET / HT"], wait=3, tc="1s")
    case("listen-switch-close-%d"%i, base=L, rules="tcp-request content switch-mode http", send=[b"GET / HTTP/1.1\r\n",0.5,"CLOSE"], wait=3, tc="1s")
    case("listen-switch-full-%d"%i, base=L, rules="tcp-request content switch-mode http", send=[b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"], wait=3, tc="1s")
case("listen-switch-bad", base=L, rules="tcp-request content switch-mode http", send=[b"GARBAGE\x01\r\n\r\n"], wait=3, tc="1s")
case("listen-switch-badver", base=L, rules="tcp-request content switch-mode http", send=[b"GET / HTTP/9.9\r\n\r\n"], wait=3, tc="1s")
case("listen-switch-badhdr", base=L, rules="tcp-request content switch-mode http", send=[b"GET / HTTP/1.1\r\nbad header\r\n\r\n"], wait=3, tc="1s")
case("listen-switch-deny", base=L, rules="tcp-request content switch-mode http\n    http-request deny", send=[b"GET / HTTP/1.1\r\n\r\n"], wait=3, tc="1s")
case("listen-switch-silent", base=L, rules="tcp-request content switch-mode http", send=[], wait=3, tc="1s")
case("listen-http-hdr", rules="", send=[b"GET / HTTP/1.1\r\n"], wait=3, tc="1s")
