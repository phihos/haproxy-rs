# `tcp-response content` rules over a TCP service and over a server which says its answer in two parts
# (timeline.py, STAT=1).
import os
import tempfile
CASES=[]
def case(n,**k): CASES.append(dict(name=n,**k))
LUA = os.path.join(tempfile.gettempdir(), "cases_timeline_services.lua")
open(LUA, "w").write('''
core.register_service("say", "tcp", function(applet)
    local l = applet:getline()
    applet:send("hello\\n")
    core.sleep(1)
    applet:send("bye\\n")
end)
core.register_service("late", "tcp", function(applet)
    core.msleep(500)
    applet:send("hello\\n")
end)
''')
B = BASE.replace("mode http", "mode tcp").replace("option httplog", "option tcplog").replace("nbthread 1", "nbthread 1\n    lua-load " + LUA)
for sv in ("say", "late"):
    u = "tcp-request content use-service lua." + sv
    for n, r in (("plain", ""), ("reject", "tcp-response content reject"), ("close", "tcp-response content close"),
                 ("delay-reject", "tcp-response inspect-delay 1500ms\n    tcp-response content reject"),
                 ("delay-if-hello", "tcp-response inspect-delay 1500ms\n    tcp-response content reject if { res.payload(0,0),bytes(0,5) -m str hello }"),
                 ("delay-if-bye", "tcp-response inspect-delay 1500ms\n    tcp-response content reject if { res.payload(0,0) -m sub bye }"),
                 ("delay-accept-if", "tcp-response inspect-delay 1500ms\n    tcp-response content accept if { res.len ge 4 }\n    tcp-response content reject"),
                 ("delay-len", "tcp-response inspect-delay 1500ms\n    tcp-response content reject if { res.len ge 100 }"),
                 ("delay-close-if", "tcp-response inspect-delay 1500ms\n    tcp-response content close if { res.len ge 4 }"),
                 ("if-hello", "tcp-response content reject if { res.len gt 0 }")):
        case(sv + "-" + n, base=B, rules=u + ("\n    " + r if r else ""), send=[b"x\n"], wait=4)
sv = ["head0",] if False else [("send",b"hello\n"),("sleep",1.0),("send",b"bye\n"),("sleep",2),"close"]
for n, r in (("if-bye", "tcp-response inspect-delay 1500ms\n    tcp-response content reject if { res.payload(0,0) -m sub bye }"),
             ("if-bin", "tcp-response inspect-delay 1500ms\n    tcp-response content reject if { res.payload(0,0),hex -m sub 627965 }")):
    case("server-" + n, base=B, rules=r, serve=sv, send=[b"x\n"], wait=4)
