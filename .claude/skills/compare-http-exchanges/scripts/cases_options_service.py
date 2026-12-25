# The address headers on a request which a service answers: Lua reports what it sees.
import os, tempfile
LUA = tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False)
LUA.write('''core.register_service("echo", "http", function(applet)
    local out = {}
    for _, n in ipairs({"x-forwarded-for", "x-original-to", "forwarded", "x-srv", "x_u"}) do
        for i = 0, 5 do
            local v = (applet.headers[n] or {})[i]
            if v then out[#out + 1] = n .. "=" .. v end
        end
    end
    local body = table.concat(out, ";")
    applet:set_status(200)
    applet:add_header("content-length", string.len(body))
    applet:start_response()
    applet:send(body)
end)
''')
LUA.close()
CONFIG = """
global
    nbthread 1
    lua-load %s
defaults
    mode http
    timeout client 2s
    timeout server 2s
    timeout connect 1s
""" % LUA.name
G = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 9.9.9.9\r\nX_U: 1\r\n\r\n"
def rule(*lines):
    return "".join("    %s\n" % l for l in lines)
BIND = "listen li\n    bind 127.0.0.1:{fe}\n"
OPTS = ["option forwardfor", "option originalto", "option forwarded", "http-send-name-header x-srv",
        "option http-restrict-req-hdr-names delete"]
CASES = [
    dict(name="listen", config=BIND + rule(*OPTS, "http-request use-service lua.echo"), send=G),
    dict(name="frontend", config="frontend f\n    bind 127.0.0.1:{fe}\n" + rule("option forwardfor", "option originalto", "http-request use-service lua.echo"), send=G),
    dict(name="backend", config="frontend f\n    bind 127.0.0.1:{fe}\n" + rule("option originalto", "default_backend b")
         + "backend b\n" + rule(*OPTS, "http-request use-service lua.echo"), send=G),
    dict(name="if-none", config=BIND + rule("option forwardfor if-none", "http-request use-service lua.echo"), send=G),
]
