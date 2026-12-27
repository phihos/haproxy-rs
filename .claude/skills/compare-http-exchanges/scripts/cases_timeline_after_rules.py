# `http-after-response` rules which fail, per kind of answer (timeline.py, STAT=1): what is counted and logged.
# The reject-stats cases still differ: C runs `tcp-response content` rules before a service has said anything.
CASES=[]
GET = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n"
BIG = "a"*3000
AF = "http-after-response add-header x-a " + BIG + "\n    http-after-response add-header x-b " + BIG
GB = BASE.replace("nbthread 1","nbthread 1\n    tune.bufsize 4096")
def case(n, **k): CASES.append(dict(name=n, base=GB, send=[GET], wait=1, **k))
case("srv", rules=AF)
case("srv-deny", rules="http-response deny\n    "+AF)
case("srv-return", rules="http-response return status 201\n    "+AF)
case("srv-redirect-req", rules="http-request redirect location /x\n    "+AF)
case("req-redirect-rule", rules="redirect location /x\n    "+AF)
case("return", rules="http-request return status 200\n    "+AF)
case("deny", rules="http-request deny\n    "+AF)
case("502", rules=AF, serve=["head","close"])
case("504", rules=AF, serve=["head",("sleep",3)], ts="300ms")
case("408", rules=AF, tc="300ms")
CASES[-1]["send"]=[b"GET / HT"]
case("stats", rules="stats enable\n    stats uri /\n    "+AF)
case("monitor", rules="monitor-uri /\n    "+AF)
case("503", rules="http-request use-service prometheus-exporter if FALSE\n    "+AF)
case("auth", rules="http-request auth\n    "+AF)
case("tarpit", rules="timeout tarpit 200ms\n    http-request tarpit\n    "+AF)
case("reject-stats", rules="stats enable\n    stats uri /\n    tcp-response content reject")
CASES[-1]["base"]=BASE
case("reject-stats-delay", rules="stats enable\n    stats uri /\n    tcp-response inspect-delay 1s\n    tcp-response content reject")
CASES[-1]["base"]=BASE
case("reject-stats-st", rules="stats enable\n    stats uri /\n    tcp-response content reject if { status 200 }")
CASES[-1]["base"]=BASE
case("close-stats", rules="stats enable\n    stats uri /\n    tcp-response content close")
CASES[-1]["base"]=BASE
case("accept-stats", rules="stats enable\n    stats uri /\n    tcp-response content accept")
CASES[-1]["base"]=BASE
case("reject-errorfile", rules="monitor-uri /\n    tcp-response content reject")
CASES[-1]["base"]=BASE
case("reject-return", rules="http-request return status 200\n    tcp-response content reject")
CASES[-1]["base"]=BASE
case("reject-server", rules="tcp-response content reject")
CASES[-1]["base"]=BASE
