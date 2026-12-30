#!/usr/bin/env python3
"""What rules, converters, maps, variables and Lua cost for one request.

    rules_cost.py LABEL=BINARY... [--kinds REGEX] [--turns 5] [--requests 20000] [--startup]

One proxy of each binary with one frontend a kind (`nbthread 1`), ten kept HTTP/1 connections (h2load), the binaries
taking turns; CPU from /proc/PID/task/*/schedstat. Prints us of CPU a request (median of the turns), what a kind adds
above its plain request and the factor of each label against the first (give the reference first). Before the timing
one request a kind goes to each proxy and the answers are compared. `--startup` measures instead the start with a
large Lua script (CPU seconds and VmRSS). Run alone under catch-up's quiet.sh.

The first tables (item rules-cost, December 2026, release builds, a shared machine): us of CPU a request, the
reference, ours before the item's changes and after, and after against the reference. A kind holds several rules of
its sort (see below), so compare a line with `plain`. Times of one build differ by a third from run to run here.

    kind                  C before  after factor
    plain                8.9   14.3   14.1   1.58
    f-headers           21.7   31.9   29.0   1.34
    f-cookies           23.0   20.7   31.1   1.35
    c-string            20.7   33.5   28.6   1.38
    c-encode            23.1   41.5   32.3   1.40
    c-time              25.4   43.8   33.4   1.31
    c-regsub            37.9   44.5   50.0   1.32
    replace-header      26.3   22.0   24.0   0.91
    m-ip-100000          9.5   26.0   16.7   1.76
    m-beg-100000         9.9   19.5   18.4   1.86
    m-int-100000      1765.7  451.9  440.2   0.25
    acl-200             28.2   32.8   31.5   1.12
    v-proc              26.3   25.3   33.5   1.27
    v-txn               28.5   38.6   35.6   1.25
    v-chain             28.0   52.3   46.3   1.65
    log-many            15.3   23.8   18.3   1.20
    use-backend-500     60.8   82.4   71.2   1.17
    use-server-500      59.8   73.8   74.8   1.25
    response-rules      29.3   34.0   30.5   1.04
    compression         23.2   34.6   33.6   1.45
    lua-noop            48.6   67.0   67.3   1.38
    lua-setvar          43.9   81.0   79.2   1.80
    lua-headers         48.0   60.4   49.6   1.03
    lua-fetch           52.7   62.9   53.7   1.02
    lua-conv            23.7   39.7   33.3   1.41
    lua-service         23.3   41.6   37.5   1.61
    lua-filter          78.3   79.2   88.7   1.13
    lp-loop             64.2  139.9  129.6   2.02
    lp-float            91.3  219.6  207.6   2.27
    lp-tconcat          73.5  104.1  103.6   1.41
    lp-table            66.7  104.1  100.8   1.51
    lp-sort             78.1  195.9  193.4   2.48
    lp-pattern          36.5   47.6   47.6   1.30
    lp-strlib          118.9  262.9  262.5   2.21
    lp-oop             186.6  372.4  368.9   1.98
    lp-closures        130.1  230.3  229.8   1.77
    lp-pcall            72.8  103.1  103.9   1.43
    lp-garbage         256.5  312.5  308.1   1.20
    lp-vararg           61.7  121.5  115.4   1.87
    m-ip-1000            7.8   23.1   17.7   2.27
    v-req               26.7   38.7   24.5   0.92
    captures             8.4   15.8   15.1   1.80
    c-ip                 9.7   18.6   18.8   1.94
    c-math              12.1   21.0   20.6   1.70
    lp-format           71.7   94.1  104.5   1.46

After item samples-speed (instructions a request above `plain`, `--prof`, `--profile quick` builds; the reference
last): f-headers 68k, 51k, 49k; f-cookies 103k, 76k, 71k; c-string 89k, 59k, 63k; captures 24k, 16k, 14k; v-chain
223k, 169k, 176k; c-ip 42k, 35k, 35k; c-regsub 251k, 152k, 154k; replace-header 112k, 103k, 91k; m-beg-100000 7.3k
against 4.3k (the hash of the standard library). Times of one build differ by a third on a loaded machine.

Item many-headers: hashing each prefix length is not what to replace. Alone in a loop over 100,000 keys of five lengths
it took 110 ns a lookup, a longest-prefix search in a `BTreeMap` (no weaker against keys from requests) 200 to 240 ns,
and with ten or 1,000 keys the hashes won by more.
`plain-h100` after it: 75k instructions, the reference 77k (115k before), and about the reference's time above `plain`.
"""
import argparse, base64, glob, hashlib, hmac, json, os, re, socket, statistics, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser()
ap.add_argument("bins", nargs="+")
ap.add_argument("--kinds", default="")
ap.add_argument("--turns", type=int, default=5)
ap.add_argument("--requests", type=int, default=20000)
ap.add_argument("--port", type=int, default=21000)
ap.add_argument("--startup", action="store_true")
ap.add_argument("--keep", help="directory for the files (kept)")
ap.add_argument("--prof", metavar="OUT", help="instead of timing, callgrind of each binary for the one kind of "
                "--kinds (give it anchored); prints instructions a request, leaves the dumps OUT.LABEL.[12]")
A = ap.parse_args()
BINS = [b.split("=", 1) for b in A.bins]
tmp = None
if A.keep:
    W = A.keep
    os.makedirs(W, exist_ok=True)
else:
    tmp = tempfile.TemporaryDirectory(prefix="rules-cost-")
    W = tmp.name


def put(name, text):
    with open(f"{W}/{name}", "w") as f:
        f.write(text)
    return f"{W}/{name}"


# ---- the request -----------------------------------------------------------------------------------------------------

def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


jwt_head = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
jwt_body = b64url(json.dumps({"sub": "user1234", "iss": "https://issuer.example", "exp": 4102444800,
                              "roles": ["a", "b", "c"], "n": 42}).encode())
JWT = f"{jwt_head}.{jwt_body}." + b64url(hmac.new(b"secretsecretsecret", f"{jwt_head}.{jwt_body}".encode(),
                                                   hashlib.sha256).digest())
JSON = json.dumps({"a": {"b": [1, 2, {"c": "deep value"}]}, "name": "x", "n": 7}, separators=(",", ":"))
PATH = "/re199/abc?a=1&b=two&name=x%20y&id=12345"
HEADERS = [
    ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36 123"),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("accept-encoding", "gzip"),
    ("cookie", "lang=en; theme=dark; sess=0123456789abcdef; trk=zzz"),
    ("x-forwarded-for", "203.0.113.7, 198.51.100.2, 192.0.2.1"),
    ("referer", "https://www.example.com/some/page?x=1"),
    ("x-json", JSON),
    ("authorization", "Bearer " + JWT),
]
BODY = "a=1&b=two&name=body+value&pad=" + "p" * 1000 + "&last=end"
put("body", BODY)


# ---- files of patterns -----------------------------------------------------------------------------------------------

def patterns(method, n):
    """n patterns of which none matches what the request holds"""
    f = {"str": lambda i: f"/path{i}/x", "beg": lambda i: f"/path{i}/", "end": lambda i: f".e{i}x",
         "sub": lambda i: f"sub{i}x", "dir": lambda i: f"dir{i}x", "dom": lambda i: f"d{i}.example.org",
         "reg": lambda i: f"^/re{i}x/[a-z]+$", "int": lambda i: str(1000000 + 2 * i),
         "ip": lambda i: f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"}[method]
    name = f"{method}{n}.lst"
    if not os.path.exists(f"{W}/{name}"):
        put(name, "".join(f(i) + "\n" for i in range(n)))
        put(name[:-4] + ".map", "".join(f"{f(i)} v{i}\n" for i in range(n)))
    return f"{W}/{name}", f"{W}/{name[:-4]}.map"


# ---- kinds -----------------------------------------------------------------------------------------------------------
# name -> dict(rules, final, body, server, filter, base, requests, defs)
KINDS = {}
RET = " http-request return status 200 content-type text/plain string x"


def kind(name, rules="", final=RET, body=False, server=False, base="plain", div=1, defs="", log=False, extra=()):
    if isinstance(rules, list):
        rules = "\n".join(" " + r for r in rules)
    KINDS[name] = dict(rules=rules, final=final, body=body, server=server, base=base, div=div, defs=defs, extra=list(extra))


def sv(exprs, times=1, var="txn.x"):
    return [f"http-request set-var({var}{i}) {e}" for i, e in enumerate(exprs * times)]


kind("plain")
kind("plain-post", body=True, base="plain-post")
kind("plain-server", final="", server=True, base="plain-server")
# fetches
kind("f-headers", sv(["hdr(host)", "req.hdr(x-forwarded-for,1)", "req.fhdr(accept)", "hdr_cnt(cookie)",
                      "req.hdr_names"], 4))
kind("f-cookies", sv(["req.cook(sess)", "req.cook(theme)", "cook_cnt", "req.cook_val(lang)", "req.cook_names"], 4))
kind("f-url", sv(["urlp(id)", "path", "query", "url", "urlp_val(a)", "pathq", "capture.req.uri"], 3))
kind("f-misc", sv(["src", "dst_port", "method", "req.ver", "date", "rand(100)", "unique-id", "fe_name"], 3))
kind("f-body", ["option http-buffer-request"] and sv(["req.body,length", "req.body_param(last)", "req.body_size",
                                                      "req.body_param(name)", "req.body,bytes(2,8)"], 2),
     body=True, base="plain-post")
# converters
kind("c-string", sv(["hdr(user-agent),lower", "hdr(user-agent),upper", "path,field(2,/)", "path,word(1,/)",
                     "hdr(host),concat(-,txn.a,-)", "hdr(user-agent),bytes(3,20),length",
                     "hdr(accept),ub64enc"], 3))
kind("c-math", sv(["int(5),add(3),mul(7),div(2),mod(100)", "rand,and(255),or(16),xor(3),neg,not,bool",
                   "path,djb2", "path,sdbm,wt6", "path,crc32", "path,crc32c"], 3))
kind("c-encode", sv(["hdr(user-agent),base64", "hdr(user-agent),base64,b64dec", "path,hex", "path,hex,hex2i",
                     "urlp(name),url_dec", "url,url_enc", "int(12345),hex"], 3))
kind("c-hash", sv(["hdr(user-agent),sha1,hex", "hdr(user-agent),sha2(256),hex", "path,digest(md5),hex",
                   "path,hmac(sha256,c2VjcmV0),hex", "path,xxh32", "path,xxh64", "path,xxh3"], 3))
kind("c-time", sv(["date,http_date", "date,ltime(%Y-%m-%dT%H:%M:%S)", "date,utime(%H%M)", "date,ms_ltime(%S)",
                   "int(1700000000),http_date(0)"], 4))
kind("c-ip", sv(["src,ipmask(24)", "src,ipmask(16,64)", "req.hdr(x-forwarded-for,1),ipmask(8)", "src,ipmask(24),hex"], 5))
kind("c-json", sv(["req.fhdr(x-json),json_query('$.a.b[2].c')", "req.fhdr(x-json),json_query('$.n',int)",
                   "req.fhdr(x-json),json(utf8s)", "req.fhdr(x-json),json_query('$.name')"], 3))
kind("c-jwt", sv(["var(txn.tok),jwt_header_query('$.alg')", "var(txn.tok),jwt_payload_query('$.sub')",
                  "var(txn.tok),jwt_verify(txn.alg,secretsecretsecret)"], 2))
kind("c-jwt", ["http-request set-var(txn.tok) http_auth_bearer", "http-request set-var(txn.alg) str(HS256)"]
     + sv(["var(txn.tok),jwt_header_query('$.alg')", "var(txn.tok),jwt_payload_query('$.sub')",
           "var(txn.tok),jwt_verify(txn.alg,secretsecretsecret)"], 2))
kind("c-regsub", sv(["'hdr(user-agent),regsub(\"[0-9]+\",x,g)'", "'path,regsub(\"^/(re[0-9]+)/\",\"/\\1x/\")'",
                     "'hdr(host),regsub(\".\",-,g)'", "'url,regsub(\"([a-z]+)=([0-9]+)\",\"\\2=\\1\",g)'"], 3))
kind("replace-header", ["http-request replace-header user-agent (.*)([0-9]+)(.*) \\1x\\3"] * 10)
kind("replace-simple", ["http-request replace-header accept-encoding ^gz(.*)$ gz\\1",
                        "http-request replace-value x-forwarded-for ^192\\.(.*)$ 193.\\1",
                        "http-request replace-path /re([0-9]+)/(.*) /re\\1/\\2",
                        "http-request replace-uri nomatch(.*) \\1"] * 3)
kind("headers-edit", [r for i in range(10) for r in (f"http-request set-header x-s{i} %[path]",
                                                     f"http-request add-header x-a{i} v{i}",
                                                     f"http-request del-header x-s{i}")])
# matching
for m, fetch, sizes in [("str", "path", (1, 1000, 100000)), ("beg", "path", (1, 1000, 100000)),
                        ("end", "path", (1, 1000, 100000)), ("sub", "path", (1, 1000)),
                        ("dir", "path", (1, 1000)), ("dom", "hdr(host)", (1, 1000)),
                        ("reg", "path", (1, 200, 1000)), ("int", "urlp_val(id)", (1, 1000, 100000)),
                        ("ip", "src", (1, 1000, 100000))]:
    for n in sizes:
        def rules(m=m, fetch=fetch, n=n):
            lst, mp = patterns(m, n)
            conv = {"int": "map_int", "ip": "map_ip", "str": "map_str"}.get(m, f"map_{m}")
            return [f"http-request set-header x-m 1 if {{ {fetch} -m {m} -f {lst} }}",
                    f"http-request set-header x-v %[{fetch},{conv}({mp},none)]"]
        big = n >= 1000 and m in ("end", "sub", "reg", "dir", "dom")
        kind(f"m-{m}-{n}", rules, div=4 if big else 1)
kind("acl-200", [f"http-request set-header x-a {i} if {{ path_beg /p{i}/ }} {{ hdr(host) -i h{i} }}" for i in range(200)])
kind("acl-mixed", ["acl internal src 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16", "acl api path_beg /api/",
                   "acl static path_end .css .js .png .jpg", "acl bot hdr_sub(user-agent) -i bot crawler spider",
                   "acl m_get method GET", "acl has_sess req.cook(sess) -m found", "acl big urlp_val(id) gt 100000"]
     + ["http-request set-header x-c 1 if api !internal or static m_get or bot has_sess big"] * 20)
# variables
for scope in ("proc", "sess", "txn", "req"):
    kind(f"v-{scope}", [f"http-request set-var({scope}.a{i}) hdr(host)" for i in range(20)]
         + [f"http-request set-header x-v %[var({scope}.a{i})]" for i in range(20)])
kind("v-res", [f"http-request set-var(txn.a{i}) hdr(host)" for i in range(3)]
     + [f"http-after-response set-var(res.a{i}) status" for i in range(20)]
     + [f"http-after-response set-header x-v %[var(res.a{i})]" for i in range(20)])
kind("v-chain", [f"http-request set-var(txn.v{i}) hdr(host),lower,concat(a,,)" for i in range(50)])
kind("v-fmt", [f"http-request set-var-fmt(txn.v{i}) %[src]-%[method]-%[path]" for i in range(20)]
     + ["http-request unset-var(txn.v0)", "http-request set-var(txn.n,ifnotexists) int(1),add(txn.n)"] * 5)
kind("captures", [f"http-request capture hdr(user-agent) len 100" for i in range(5)]
     + [f"capture request header {h} len 64" for h in ("host", "referer", "cookie", "accept", "x-json")])
# logs
kind("log-http", ["log 127.0.0.1:9 local0", "option httplog"])
LF = " ".join("%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq "
              "%hr %hs %{+Q}r %ID %rt %pid %Ts %ms %[var(txn.h)] %[var(txn.p),lower] %[src,ipmask(24)] %[status] %[date,http_date]"
              " %HM %HP %HV %HQ %U %si:%sp %fi:%fp".split())
kind("log-many", ["log 127.0.0.1:9 local0", "unique-id-format %{+X}o-%ci:%cp_%fi:%fp_%Ts_%rt:%pid",
                  "http-request set-var(txn.h) hdr(host)", "http-request set-var(txn.p) path",
                  f'log-format "{LF}"'], base="plain")
# tables
kind("t-track", ["stick-table type ip size 100k expire 60s store http_req_rate(10s),bytes_out_rate(10s),gpc0,conn_cur",
                 "http-request track-sc0 src", "http-request deny if { sc_http_req_rate(0) gt 100000000 }"])
kind("t-counters", ["stick-table type string len 64 size 100k expire 60s store gpc(2),gpc_rate(2,10s),gpt(2),http_req_cnt",
                    "http-request track-sc0 path", "http-request track-sc1 hdr(user-agent)"]
     + ["http-request sc-inc-gpc(0,0)", "http-request sc-set-gpt(0,0) 7",
        "http-request set-header x-c %[sc_get_gpc(0,0)],%[sc_gpc_rate(1,1)],%[sc_http_req_cnt(1)]",
        "http-request set-header x-t %[path,table_http_req_cnt(t-counters)],%[path,in_table(t-counters)]"] * 3)
# choosing a backend and a server
kind("use-backend-500", [f"use_backend be if {{ path_beg /q{i}/ }}" for i in range(500)], final="", server=True,
     base="plain-server")
kind("use-server-500", final="", server="us", base="plain-server")
kind("use-backend-map", ["use_backend %[path,map_beg(MAP,be)]"], final="", server=True, base="plain-server")
# actions which end the request
kind("deny", final=" http-request deny deny_status 403 if { path_beg /re }")
kind("redirect", final=" http-request redirect location https://www.example.com%[pathq] code 301")
kind("redirect-scheme", final=" http-request redirect scheme https")
kind("return-lf", final=" http-request return status 200 content-type text/plain lf-string %[src]-%[path]-%[hdr(host)]")
kind("after-response", [r for i in range(10) for r in (f"http-after-response set-header x-s{i} %[status]",)])
# responses of a server
kind("response-rules", ["http-response set-header x-s %[status]", "http-response del-header x-none",
                        "http-response replace-header content-type text/(.*) text/\\1",
                        "http-response set-var(txn.ct) res.hdr(content-type)",
                        "http-response set-header x-c %[res.hdr(content-length)]"] * 4,
     final="", server=True, base="plain-server")
kind("compression", ["filter compression", "compression algo gzip", "compression type text/plain"], final="",
     server=True, base="plain-server")

# unusual shapes: many header lines, a long cookie, large captures, expressions which go back a lot
MANY = [(f"x-h{i}", f"value-{i}") for i in range(88)]
kind("plain-h100", base="plain-h100", extra=MANY)
kind("w-headers100", sv(["hdr(x-h87)", "hdr_cnt(x-h50)", "req.hdr_names", "req.fhdr(accept)"], 2)
     + ["http-request replace-header x-h50 (.*) \\1x", "http-request del-header x-h7",
        "http-request set-header x-new %[hdr(x-h86)]"], base="plain-h100", extra=MANY)
JAR = [("cookie", "; ".join(f"c{i}=0123456789abcdef{i}" for i in range(150)))]
kind("plain-jar", base="plain-jar", extra=JAR)
kind("w-cookie-long", sv(["req.cook(c149)", "req.cook(none)", "cook_cnt", "req.cook_val(c0)", "req.cook_names"], 2),
     base="plain-jar", extra=JAR)
BIG = [("x-big", "abcdefgh " * 400)]
kind("plain-big", base="plain-big", extra=BIG)
kind("w-captures-large", ["http-request capture hdr(x-big) len 4000"] * 5
     + ["capture request header x-big len 4000"], base="plain-big", extra=BIG)
BACK = [("x-a", "a" * 18 + "!"), ("x-b", "a" * 600)]
kind("plain-back", base="plain-back", extra=BACK)
kind("w-regex-back", [r for i in range(2) for r in (
    "http-request set-header x-r1 1 if { req.hdr(x-a) -m reg ^(a|aa)+b$ }",
    "http-request set-header x-r2 1 if { req.hdr(x-b) -m reg a.*a.*b$ }",
    "http-request set-var(txn.r) 'req.hdr(x-b),regsub(\"(a+)(b?)\",y)'",
    "http-request replace-header x-a (a+)+(!) \\2\\1")], base="plain-back", extra=BACK, div=4)
kind("w-body-fetch", ["option http-buffer-request"] and sv(["req.body,length", "req.body_param(last)",
     "req.body,regsub(p+,q)", "req.body,word(2,&)", "req.body,lower,length"], 2), body=True, base="plain-post")

# ---- Lua -------------------------------------------------------------------------------------------------------------
LUA = r'''
core.register_action("noop", {"http-req"}, function(txn) end, 0)
core.register_action("setvar", {"http-req"}, function(txn) txn:set_var("txn.x", txn.sf:path()) end, 0)
core.register_action("headers", {"http-req"}, function(txn)
  local h = txn.http:req_get_headers()
  txn.http:req_set_header("x-l", h["host"][0] .. "-" .. h["user-agent"][0])
end, 0)
core.register_action("fetches", {"http-req"}, function(txn)
  local a = txn.f:src() .. txn.f:method() .. txn.sf:req_hdr("host") .. txn.sc:lower("ABC") .. txn.f:urlp("id")
  txn:set_priv(a)
end, 0)
core.register_fetches("fetch", function(txn) return "v" end)
core.register_converters("conv", function(s) return s .. "x" end)
core.register_service("httpsvc", "http", function(applet)
  applet:set_status(200)
  applet:add_header("content-type", "text/plain")
  applet:add_header("content-length", "1")
  applet:start_response()
  applet:send("x")
end)
local F = {}
F.__index = F
F.id = "f"
F.flags = filter.FLT_CFG_FL_HTX
function F:new() return setmetatable({}, F) end
function F:start_analyze(txn, chn) filter.register_data_filter(self, chn) end
function F:http_headers(txn, msg) end
function F:http_payload(txn, msg) end
function F:end_analyze(txn, chn) end
core.register_filter("flt", F, function(f, args) return f end)

local function pure(name, fn)
  core.register_action("p_" .. name, {"http-req"}, function(txn) txn:set_var("txn.r", fn()) end, 0)
end
pure("loop", function() local s = 0 for i = 1, 2000 do s = (s + i * i) % 1000003 end return s end)
pure("float", function() local s = 0.0 for i = 1, 1000 do s = s + math.sqrt(i) / (i + 0.5) end return math.floor(s) end)
pure("concat", function() local s = "" for i = 1, 100 do s = s .. "x" .. i end return #s end)
pure("tconcat", function() local t = {} for i = 1, 200 do t[#t + 1] = tostring(i) end return #table.concat(t, ",") end)
pure("table", function()
  local t = {} for i = 1, 200 do t[i] = i * 2 end
  local h = {} for i = 1, 100 do h["k" .. i] = i end
  local s = 0 for k, v in pairs(h) do s = s + v end
  for i, v in ipairs(t) do s = s + v end
  return s
end)
pure("sort", function()
  local t = {} for i = 1, 100 do t[i] = (i * 7919) % 101 end
  table.sort(t, function(a, b) return a < b end)
  table.insert(t, 1, 0) table.remove(t)
  return t[1] + table.unpack(t, 2, 4)
end)
pure("format", function()
  local n = 0
  for i = 1, 50 do n = n + #string.format("%d:%s %5.2f %q %-8s|%x", i, "abc", i / 7, "q\n", "ab", i * 255) end
  return n
end)
local subject = string.rep("key=value; other=123; ", 10)
pure("pattern", function()
  local n = 0
  for k, v in string.gmatch(subject, "(%w+)=([^;]*)") do n = n + #k + #v end
  local r, c = string.gsub(subject, "%d+", "N")
  local a, b = string.find(subject, "other=(%d+)")
  return n + c + a + #string.match(subject, "^(%a+)=")
end)
pure("strlib", function()
  local n = 0
  for i = 1, 200 do
    local s = string.sub(subject, i % 50, i % 50 + 20)
    n = n + string.byte(s, 1) + #string.upper(s) + #string.rep("a", 8) + #string.char(65, 66)
  end
  return n
end)
local V = {} V.__index = V
function V.new(x, y) return setmetatable({x = x, y = y}, V) end
function V:len() return self.x + self.y end
V.__add = function(a, b) return V.new(a.x + b.x, a.y + b.y) end
pure("oop", function()
  local acc = V.new(0, 0)
  for i = 1, 200 do acc = acc + V.new(i, 1) end
  local n = 0 for i = 1, 500 do n = n + acc:len() end
  return n
end)
pure("closures", function()
  local n = 0
  local function make(k) return function(v) return v + k end end
  for i = 1, 500 do n = make(i)(n) end
  return n
end)
pure("pcall", function()
  local n = 0
  for i = 1, 100 do
    local ok = pcall(function() return i end)
    local bad = pcall(error, "x")
    if ok and not bad then n = n + 1 end
  end
  return n
end)
pure("garbage", function()
  local keep
  for i = 1, 300 do keep = {i, {tostring(i)}, "s" .. i, function() return i end} end
  return keep[1]
end)
pure("vararg", function()
  local function f(...) return select("#", ...), ... end
  local n = 0 for i = 1, 300 do local c, a = f(i, 2, 3, 4) n = n + c + a end
  return n
end)
'''
LUAFILE = put("rc.lua", LUA)
kind("lua-noop", ["http-request lua.noop"] * 10)
kind("lua-setvar", ["http-request lua.setvar"] * 10)
kind("lua-headers", ["http-request lua.headers"] * 3)
kind("lua-fetches", ["http-request lua.fetches"] * 5)
kind("lua-fetch", sv(["lua.fetch"], 10))
kind("lua-conv", sv(["path,lua.conv"], 10))
kind("lua-service", final=" http-request use-service lua.httpsvc")
kind("lua-filter", ["filter lua.flt"], final="", server=True, base="plain-server")
for p in "loop float concat tconcat table sort format pattern strlib oop closures pcall garbage vararg".split():
    kind("lp-" + p, [f"http-request lua.p_{p}"], div=8)


# ---- start-up with a large script ------------------------------------------------------------------------------------

def startup():
    fns = []
    for i in range(4000):
        fns.append(f'M.f{i} = function(a, b) local t = {{name = "fn{i}", n = {i}, k{i} = "v{i}"}}\n'
                   f'  if a then return a + {i} .. t.name end\n  return string.format("%s-%d", t.name, b or {i}) end\n')
    big = put("big.lua", "local M = {}\n" + "".join(fns) + "data = {}\nfor i = 1, 100000 do data[i] = "
              "{id = i, name = 'n' .. i} end\ncore.register_fetches('big', function() return M.f1(1) end)\n")
    small = put("small.lua", "core.register_fetches('big', function() return 'x' end)\n")
    for script, what in ((None, "no script"), (small, "small script"), (big, "large script")):
        cfg = put("s.cfg", "global\n" + (f" lua-load {script}\n" if script else "") + " nbthread 1\n"
                  f"defaults\n mode http\n timeout client 1s\nfrontend f\n bind 127.0.0.1:{A.port}\n" + RET + "\n")
        res = {l: [] for l, _ in BINS}
        for _ in range(A.turns):
            for label, b in BINS:
                p = subprocess.Popen([b, "-db", "-f", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                wait_port(A.port, p)
                time.sleep(0.2)
                status = dict(l.split(":", 1) for l in open(f"/proc/{p.pid}/status"))
                res[label].append((cpu(p.pid), int(status["VmRSS"].split()[0])))
                p.kill()
                p.wait()
        print(f"{what:14}", "  ".join(f"{l}: {statistics.median(c for c, _ in v) / 1e3:6.1f} ms "
                                       f"{statistics.median(m for _, m in v):7.0f} kB" for l, v in res.items()))


# ---- running ---------------------------------------------------------------------------------------------------------

def cpu(pid):
    """us of CPU of all threads"""
    total = 0
    for t in os.listdir(f"/proc/{pid}/task"):
        total += int(open(f"/proc/{pid}/task/{t}/schedstat").read().split()[0])
    return total / 1000


def wait_port(port, proc):
    for _ in range(600):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            if proc.poll() is not None:
                sys.exit(f"proxy ended: {proc.args}")
            time.sleep(0.05)
    sys.exit("proxy does not listen")


def request(port, k):
    body = BODY.encode() if k["body"] else b""
    head = f"{'POST' if body else 'GET'} {PATH} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n"
    head += "".join(f"{n}: {v}\r\n" for n, v in HEADERS + k["extra"])
    if body:
        head += f"content-type: application/x-www-form-urlencoded\r\ncontent-length: {len(body)}\r\n"
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(head.encode() + b"connection: close\r\n\r\n" + body)
    out = b""
    while True:
        d = s.recv(65536)
        if not d:
            break
        out += d
    s.close()
    head, _, rest = out.partition(b"\r\n\r\n")
    lines = [l for l in head.split(b"\r\n") if not l.lower().startswith((b"date:", b"x-v:", b"x-unique"))]
    return b"\n".join(lines) + b"\n" + rest


def load(port, k, n):
    cmd = ["h2load", "--h1", "-c10", f"-n{n}"]
    for h, v in HEADERS + k["extra"]:
        cmd += ["-H", f"{h}: {v}"]
    if k["body"]:
        cmd += ["-d", f"{W}/body", "-H", "content-type: application/x-www-form-urlencoded"]
    out = subprocess.run(cmd + [f"http://127.0.0.1:{port}{PATH}"], capture_output=True, text=True, timeout=300).stdout
    m = re.search(r"(\d+) succeeded, (\d+) failed", out)
    codes = re.search(r"status codes: (.*)", out)
    return out, m, codes.group(1) if codes else "?"


def profile(k, path, binary, label, base):
    """Instructions a request and the functions: two runs under callgrind, the second with twice the requests, so
    that the start cancels out (callgrind_control does not find haproxy)."""
    n = max(A.requests // k["div"], 200)
    totals = []
    for runs in (1, 2):
        dump = f"{A.prof}.{label}.{runs}"
        p = subprocess.Popen(["valgrind", "--tool=callgrind", f"--callgrind-out-file={dump}.%p", binary, "-db", "-f",
                              path], stdout=subprocess.DEVNULL, stderr=open(f"{W}/{label}.err", "w"))
        wait_port(base, p)
        load(base, k, n * runs)
        p.send_signal(10)
        p.wait(120)
        # A child which haproxy forks and ends dumps too.
        largest = max(glob.glob(dump + ".*"), key=os.path.getsize)
        os.replace(largest, dump)
        out = subprocess.run(["callgrind_annotate", dump], capture_output=True, text=True).stdout
        totals.append(int(re.search(r"([\d,]+) \(100.0%\)  PROGRAM TOTALS", out).group(1).replace(",", "")))
    print(f"{label}: {(totals[1] - totals[0]) / n:.0f} instructions a request (dumps {A.prof}.{label}.1 and .2)")


def main():
    if A.startup:
        return startup()
    names = [n for n in KINDS if not A.kinds or re.search(A.kinds, n)]
    for n in list(names):
        if KINDS[n]["base"] not in names and not A.prof:
            names.insert(0, KINDS[n]["base"])
    for k in KINDS.values():
        if callable(k["rules"]):
            k["rules"] = None if not any(KINDS[n] is k for n in names) else "\n".join(" " + r for r in k["rules"]())
    origin_port = A.port - 1
    origin = put("origin.cfg", "global\n nbthread 2\n maxconn 1000\ndefaults\n mode http\n timeout client 30s\n"
                 f"frontend o\n bind 127.0.0.1:{origin_port}\n http-request return status 200 content-type text/plain "
                 f"string {'abcdefgh' * 200}\n")
    ref = BINS[0][1]
    op = subprocess.Popen([ref, "-db", "-f", origin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mp = patterns("beg", 1000)[1]
    procs = {}
    try:
        wait_port(origin_port, op)
        for li, (label, binary) in enumerate(BINS):
            base = A.port + li * 200
            cfg = (f"global\n lua-load {LUAFILE}\n nbthread 1\n maxconn 1000\n tune.lua.log.stderr off\n"
                   "defaults\n mode http\n timeout client 30s\n timeout server 30s\n timeout connect 5s\n"
                   f"backend be\n server s 127.0.0.1:{origin_port}\n"
                   "backend us\n"
                   + "".join(f" use-server s if {{ path_beg /q{i}/ }}\n" for i in range(500))
                   + f" server s 127.0.0.1:{origin_port}\n")
            for i, n in enumerate(names):
                k = KINDS[n]
                be = "us" if k["server"] == "us" else "be"
                rules = k["rules"].replace("MAP", mp)
                cfg += f"frontend {n}\n bind 127.0.0.1:{base + i}\n default_backend {be}\n"
                if k["body"]:
                    cfg += " option http-buffer-request\n"
                cfg += f"{rules}\n{k['final']}\n"
            path = put(f"{label}.cfg", cfg if not A.prof else
                       # callgrind writes nothing with a lowered descriptor limit, nor from a chroot without `/`.
                       cfg.replace("global\n", "global\n chroot /\n").replace(" maxconn 1000\n", ""))
            if A.prof:
                profile(KINDS[names[-1]], path, binary, label, base)
                continue
            p = subprocess.Popen([binary, "-db", "-f", path], stdout=subprocess.DEVNULL,
                                 stderr=open(f"{W}/{label}.err", "w"))
            procs[label] = (p, base)
            try:
                wait_port(base, p)
            except SystemExit:
                print(open(f"{W}/{label}.err").read()[-3000:])
                raise
        if A.prof:
            return
        first = BINS[0][0]
        res = {n: {l: [] for l, _ in BINS} for n in names}
        for turn in range(A.turns):
            for i, n in enumerate(names):
                k = KINDS[n]
                reqs = max(A.requests // k["div"], 500)
                order = BINS[turn % len(BINS):] + BINS[:turn % len(BINS)]
                for label, _ in order:
                    p, base = procs[label]
                    before = cpu(p.pid)
                    out, m, codes = load(base + i, k, reqs)
                    res[n][label].append((cpu(p.pid) - before) / reqs)
                    if turn == 0 and (not m or m.group(2) != "0"):
                        print(f"{n} {label}: {codes} {m.group(0) if m else out[-500:]}")
        labels = [l for l, _ in BINS]
        print(f"{'kind':18}" + "".join(f"{l:>8}" for l in labels) + "   added:" + "".join(f"{l:>8}" for l in labels)
              + "   factor of added (total)")
        for n in names:
            med = {l: statistics.median(res[n][l]) for l in labels}
            base = {l: statistics.median(res[KINDS[n]["base"]][l]) for l in labels}
            add = {l: med[l] - base[l] for l in labels}
            fac = " ".join(f"{add[l] / add[first]:5.2f}({med[l] / med[first]:4.2f})" if add[first] > 0.5 else
                           f"    -({med[l] / med[first]:4.2f})" for l in labels[1:])
            print(f"{n:18}" + "".join(f"{med[l]:8.1f}" for l in labels) + "         "
                  + "".join(f"{add[l]:8.1f}" for l in labels) + "   " + fac)
    finally:
        for p, _ in procs.values():
            p.kill()
            p.wait()
        op.kill()
        op.wait()


main()
