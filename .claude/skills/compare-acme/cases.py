"""The cases of run.py: a configuration, faults of the server and what is done."""
import os
import time


def renew(ctx, limit=60):
    ctx.served()
    ctx.cli("acme status")
    once(ctx, limit)


def once(ctx, limit=60):
    ctx.cli(f"acme renew {ctx.dir}/site.pem")
    # Until the first requests are through, so that the order of lines is fixed.
    time.sleep(1.5)
    ctx.cli("acme status")
    ctx.wait(limit)
    ctx.cli("acme status")
    ctx.served()


def twice(ctx):
    renew(ctx)
    once(ctx)


def commands(ctx):
    d = ctx.dir
    for line in ("acme", "acme renew", "acme renew nothing", f"acme renew {d}/other.pem",
                 "acme status extra", "acme challenge_ready", "acme challenge_ready x domain",
                 f"acme challenge_ready {d}/site.pem domain a.example.com", "acme ps",
                 "operator; acme status", "operator; acme renew x", "help acme"):
        ctx.cli(line)
    ctx.cli(f"acme renew {d}/site.pem; acme renew {d}/site.pem")
    ctx.cli(f"acme challenge_ready {d}/site.pem domain a.example.com")
    ctx.wait(30)
    ctx.cli("show ssl cert")


def scheduled(ctx):
    time.sleep(0.5)
    ctx.cli("acme status")
    ctx.wait(40)
    ctx.cli("acme status")
    ctx.served()


def other_pem(d):
    import subprocess
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-keyout", d + "/other.pem.key", "-out",
                    d + "/other.pem", "-subj", "/CN=other", "-days", "30"], capture_output=True)


def account_key(algorithm, option):
    def make(d):
        import subprocess
        options = ["-pkeyopt", option] if option else []
        subprocess.run(["openssl", "genpkey", "-algorithm", algorithm, *options,
                        "-out", d + "/own.key"], capture_output=True, check=True)
    return make


def config(case, d, acme, http, https, srv, ns=0):
    glob = case.get("global", "acme.scheduler off")
    section = case.get("section", "")
    store = case.get("store", 'domains "a.example.com,b.example.com"')
    load = case.get("load") or (f'load crt "{d}/site.pem" acme test {store}')
    directory = case.get("directory", "/directory")
    for name, content in case.get("files", {}).items():
        with open(f"{d}/{name}", "w") as f:
            f.write(content)
    if "setup" in case:
        case["setup"](d)
    scheme = "https" if case.get("tls") else "http"
    url = case.get("url", f"{scheme}://127.0.0.1:{acme}{directory}")
    if case.get("tls"):
        glob += "\n  " + case.get("trust", "httpclient.ssl.ca-file ca.crt")
    serve = case.get("serve", "%[path,field(-1,/)].%[path,field(-1,/),map(virt@acme)]\\n")
    case = dict(case, also=case.get("also", "").replace("$D", d))
    resolvers = ""
    if ns:
        resolvers = f"resolvers default\n  nameserver n 127.0.0.1:{ns}\n" + \
            case.get("resolvers", "  timeout retry 300ms\n  timeout resolve 300ms\n"
                     "  resolve_retries 2\n  hold valid 100ms\n")
    # ACME_TRACE=clean (or simple): `trace acme` beside the log.
    verbosity = os.environ.get("ACME_TRACE")
    level = os.environ.get("ACME_LEVEL", "user")
    traces = f"traces\n  trace acme sink stdout level {level} verbosity {verbosity} start now\n" if verbosity else ""
    return f"""{traces}global
  expose-experimental-directives
  log stdout format raw local0
  stats socket {d}/sock level admin
  {glob}
defaults
  mode http
  timeout connect 5s
  timeout client 30s
  timeout server 30s
{resolvers}acme test
  directory {url}
  {case.get("contact", "contact admin@example.com")}
  map virt@acme
  {section}
crt-store
  {load}
  {case.get("also", "")}
frontend fe
  bind 127.0.0.1:{http}
  bind 127.0.0.1:{https} ssl crt {d}/site.pem
  http-request return status 200 content-type text/plain lf-string "{serve}" if {{ path_beg /.well-known/acme-challenge/ }}
  http-request return status 200
"""


def fault(name, on, do, nth=1, **more):
    rule = {"on": on, "do": do, "nth": nth}
    rule.update(more)
    return {"name": name, "rules": [rule]}


# Errors are retried after a second where the server is to say so.
SOON = [["Retry-After", "1"]]


def status(name, on, code, nth=1, times=1, soon=True, **more):
    more.setdefault("headers", SOON if soon else [])
    return fault(name, on, "status", nth, status=code, times=times, **more)


def patch(name, on, set, nth=1, times=1, **more):
    more.setdefault("add", SOON)
    return fault(name, on, "patch", nth, set=set, times=times, **more)


def with_case(case, **more):
    case.update(more)
    return case


BAD_PROBLEM = {"status": "invalid", "error": {"type": "urn:ietf:params:acme:error:dns",
                                               "detail": "no such name"}}

CASES = [
    {"name": "plain"},
    status("bad-nonce", "new-order", 400, type="badNonce", detail="stale"),
    status("backoff", "directory", 500, times=2, soon=False),
    status("five-times", "new-order", 503, times=9),
    status("retry-after-3", "new-order", 503, headers=[["Retry-After", "3"]]),
    status("retry-after-text", "new-order", 503,
           headers=[["Retry-After", "Wed, 21 Oct 2015 07:28:00 GMT"]]),
    fault("dir-empty", "directory", "body", body="{}"),
    fault("dir-not-json", "directory", "body", body="<html>"),
    fault("dir-close", "directory", "close"),
    fault("dir-cut", "directory", "cut"),
    fault("dir-garbage", "directory", "garbage"),
    fault("late", "directory", "delay", delay=4),
    status("nonce-500", "new-nonce", 500, soon=False),
    fault("nonce-missing", "new-nonce", "delay", nononce=True),
    status("account-403", "new-account", 403, type="unauthorized", detail="not you"),
    status("account-create-500", "new-account", 500, nth=2, body="oops"),
    fault("account-no-location", "new-account", "drop-header", nth=2),
    status("order-500", "new-order", 500, body={"detail": "only detail"}),
    fault("order-close", "new-order", "close"),
    fault("order-no-location", "new-order", "drop-header"),
    patch("order-no-authz", "new-order", {"authorizations": []}),
    patch("order-no-finalize", "new-order", {"finalize": None}),
    patch("order-with-cert", "new-order", {"certificate": "http://127.0.0.1:1/none"}),
    status("authz-404", "authz", 404),
    patch("authz-no-status", "authz", {"status": None}),
    patch("authz-no-identifier", "authz", {"identifier": None}),
    patch("authz-valid", "authz", {"status": "valid"}, times=2),
    patch("authz-no-challenges", "authz", {"challenges": []}, times=2),
    patch("authz-no-token", "authz", {"challenges": [{"type": "http-01", "url": "x"}]}),
    patch("chall-invalid-at-once", "chall", BAD_PROBLEM),
    patch("chall-invalid-later", "chall", BAD_PROBLEM, nth=3),
    patch("chall-invalid-silent", "chall", {"status": "invalid"}, nth=3),
    patch("chall-no-status", "chall", {"status": None}),
    patch("chall-pending", "chall", {"status": "pending"}, nth=3, times=20),
    patch("chall-slow", "chall", {"status": "processing"}, nth=3, times=2),
    with_case({"name": "chall-wrong-answer"}, serve="nothing"),
    status("finalize-403", "finalize", 403, type="orderNotReady", detail="not yet"),
    patch("order-processing", "order", {"status": "processing"}, times=2),
    patch("order-invalid", "order", {"status": "invalid"}, times=9),
    patch("order-no-cert-url", "order", {"certificate": None}),
    status("order-get-500", "order", 500),
    status("cert-404", "cert", 404),
    status("cert-500-bare", "cert", 500, body="no"),
] + [
    fault("cert-" + what, "cert", "cert", cert=what, times=9, add=SOON)
    for what in ("garbage", "empty", "text", "cut", "trailing-garbage")
] + [
    fault("cert-" + what, "cert", "cert", cert=what) for what in ("nochain",)
] + [
    with_case(status("renew-fails-keeps-old", "new-order", 500, nth=2, times=9), script=twice),
    {"name": "renew-twice", "script": twice},
    {"name": "refused", "url": "http://127.0.0.1:1/directory"},
    {"name": "no-such-path", "directory": "/nothing"},
    {"name": "no-contact", "contact": ""},
    {"name": "profile", "section": "profile shortlived"},
    {"name": "p256", "section": "curves P-256"},
    {"name": "rsa", "section": "keytype RSA\n  bits 2048"},
    {"name": "p521", "section": "curves P-521"},
] + [
    # An account key of a kind, which the file holds already.
    {"name": "account-" + name, "setup": account_key(*how), "section": "account-key own.key"}
    for name, how in (("p521", ("EC", "ec_paramgen_curve:P-521")),
                      ("secp256k1", ("EC", "ec_paramgen_curve:secp256k1")),
                      ("brainpool", ("EC", "ec_paramgen_curve:brainpoolP256r1")),
                      ("rsa-1024", ("RSA", "rsa_keygen_bits:1024")),
                      ("rsa-513", ("RSA", "rsa_keygen_bits:513")))
] + [
    # A certificate key on a curve which no account key can be on.
    {"name": name, "setup": account_key("EC", "ec_paramgen_curve:P-256"),
     "section": "account-key own.key\n  curves " + curve}
    for name, curve in (("k256", "secp256k1"), ("bp256", "brainpoolP256r1"),
                        ("bp384", "brainpoolP384r1"))
] + [
    {"name": "reuse-key", "section": "reuse-key on", "script": twice},
    {"name": "ips", "store": 'domains "a.example.com" ips "127.0.0.1,::1"'},
    {"name": "only-ips", "store": 'ips "127.0.0.1"'},
    {"name": "no-names", "store": ""},
    {"name": "long-name", "store": 'domains "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com"'},
    {"name": "no-map", "section": "map virt@nothing"},
    {"name": "eab", "eab_key": b"0123456789abcdef0123456789abcdef",
     "files": {"eab.kid": "kid-1\n",
               "eab.key": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY\n"},
     "section": "eab-key-id eab.kid\n  eab-mac-key eab.key"},
    {"name": "commands", "setup": other_pem, "script": commands,
     "also": "load crt \"$D/other.pem\""},
    {"name": "scheduler", "global": "", "script": scheduled},
    {"name": "short-lived", "global": "", "days": 1, "script": scheduled},
]


def ready(*commands, count=1, what="TXT record"):
    """A script: renew, wait until the task says what it wants, then `commands`."""
    def script(ctx):
        ctx.cli(f"acme renew {ctx.dir}/site.pem")
        ctx.logged(what, count)
        time.sleep(0.5)
        for command in commands:
            ctx.cli(command.replace("$S", f"{ctx.dir}/site.pem"))
            time.sleep(0.3)
        ctx.wait(30)
        ctx.cli("acme status")
        ctx.cli("show events dpapi")
        ctx.served()
    return script


def dns01(name, section="", dns=None, commands=None, count=2, **more):
    more["name"] = name
    more["section"] = "challenge dns-01\n  " + section
    more["dns"] = dns or {}
    if commands is None:
        commands = ["acme challenge_ready $S domain a.example.com",
                    "acme challenge_ready $S domain b.example.com"]
    more["script"] = ready(*commands, count=count)
    return more


def persist(name, section="", dns=None, commands=(), count=2, **more):
    more["name"] = name
    more["section"] = "challenge dns-persist-01\n  " + section
    more["dns"] = dns or {}
    more["script"] = ready(*commands, count=count)
    return more


QUICK = "dns-delay 1\n  dns-timeout 3\n  "

def later(*commands, then=1.0, limit=60):
    """A script: renew, and `commands` while the server delays an answer."""
    def script(ctx):
        ctx.cli(f"acme renew {ctx.dir}/site.pem")
        time.sleep(then)
        for command in commands:
            ctx.cli(command.replace("$S", f"{ctx.dir}/site.pem").replace("$D", ctx.dir))
        ctx.wait(limit, quiet=True)
        ctx.cli("acme status")
        ctx.served()
    return script


def until(what, *commands, then=1.0, limit=20):
    """As `later`, for a task which `acme status` no longer shows."""
    def script(ctx):
        ctx.cli(f"acme renew {ctx.dir}/site.pem")
        time.sleep(then)
        for command in commands:
            ctx.cli(command.replace("$S", f"{ctx.dir}/site.pem").replace("$D", ctx.dir))
        ctx.logged(what, 1, limit)
    return script


def once_only(on, set, **more):
    return dict({"rules": [{"on": on, "do": "patch", "set": set, "add": SOON, "times": 99}]}, **more)


def named(name, case):
    return dict(case, name=name)


# A URL which makes a signed message longer than a buffer.
LONG = "http://127.0.0.1:1/" + "a" * 12100
# The first message of an account carries its public key, and has less room.
LONG_NEW = LONG[:11600]
CHALL = [{"type": "http-01", "url": "x", "token": "t"}]

# URLs no request can be made of, and what else only odd answers bring about.
CASES += [
    named("url-new-nonce", once_only("directory", {"newNonce": "x"})),
    named("url-new-account", once_only("directory", {"newAccount": "x"})),
    named("url-new-order", once_only("directory", {"newOrder": "x"})),
    named("url-authz", once_only("new-order", {"authorizations": ["x"]})),
    named("url-authz-long", once_only("new-order", {"authorizations": [LONG]})),
    named("url-account-long", once_only("directory", {"newAccount": LONG_NEW})),
    named("url-challenge", once_only("authz", {"challenges": CHALL})),
    named("url-challenge-long", once_only("authz", {"challenges": [dict(CHALL[0], url=LONG)]})),
    named("url-finalize", once_only("new-order", {"finalize": "x"})),
    named("url-certificate", once_only("new-order", {"certificate": "x"})),
    named("order-no-status", once_only("order", {"status": None})),
    patch("chall-error-unnamed", "chall", {"status": "invalid", "error": {}}, nth=3),
    # The map takes no token: it is read with another kind of match.
    {"name": "map-refuses-token", "serve": "%[path,map_ip(virt@acme)]"},
    {"name": "ips-bad", "store": 'domains "a.example.com" ips "not-an-address"'},
    {"name": "account-ed25519", "setup": account_key("ED25519", ""), "section":
     "account-key own.key"},
    # `acme renew` without a name keeps the certificates locked for good.
    {"name": "locked-meanwhile", "rules": [{"on": "cert", "do": "delay", "delay": 3}],
     "script": until("retrying", "acme renew")},
    {"name": "deleted-meanwhile", "setup": other_pem,
     "also": 'load crt "$D/other.pem" acme test domains "c.example.com"',
     "rules": [{"on": "cert", "do": "delay", "delay": 3}],
     "script": lambda ctx: (ctx.cli(f"acme renew {ctx.dir}/other.pem"), time.sleep(1.5),
                            ctx.cli(f"del ssl cert {ctx.dir}/other.pem"),
                            ctx.logged("retrying", 1, 20))},
    {"name": "cli-unknown", "setup": other_pem, "also": 'load crt "$D/other.pem"',
     "script": lambda ctx: (ctx.cli("acme renew nothing"),
                            ctx.cli(f"acme renew {ctx.dir}/other.pem"))},
    # Problems without a word about them.
    status("order-bare", "order", 500, body="x"),
    status("finalize-bare", "finalize", 500, body="x"),
    status("authz-bare", "authz", 500, body="x"),
    named("authz-identifier-empty", once_only("authz", {"identifier": {"type": "dns"}})),
    named("authz-chall-no-type", once_only("authz", {"challenges": [{}]})),
    named("authz-chall-no-url", once_only("authz", {"challenges": [{"type": "http-01"}]})),
    named("order-many-authz", once_only("new-order", {"authorizations": ["x"] * 1001})),
] + [
    named(f"dir-{how}-{key}", once_only("directory", {key: value}))
    for how, value in (("empty", ""), ("missing", None))
    for key in ("newNonce", "newAccount", "newOrder")
] + [
    # The first name is the subject, which takes 64 bytes: the long one is second.
    {"name": f"name-{what}", "dns": {}, "section": "challenge dns-01\n  challenge-ready dns",
     "store": f'domains "a.example.com,{name}"', "script": until("Aborting", limit=20)}
    for what, name in (("too-long", ".".join(["a" * 60] * 4) + ".com"),
                       ("bad-label", "a..example.com"))
] + [
    # No `resolvers default` exists where /etc/resolv.conf names no server.
    {"name": "no-default-resolvers", "empty_resolv_conf": True,
     "section": "challenge dns-01\n  challenge-ready dns", "script": until("Aborting")},
    {"name": "no-resolvers", "global": "acme.scheduler off\n  httpclient.resolvers.disabled on",
     "section": "challenge dns-01\n  challenge-ready dns", "script": lambda ctx: once(ctx, 30)},
]

# A directory over HTTPS, with a certificate of the run's own CA.
def https(name, how="ok", **more):
    return dict(more, name="https-" + name, tls=how)


CASES += [
    https("plain"),
    https("no-alpn", "no-alpn"),
    https("twice", script=twice),
    https("verify-none", trust="httpclient.ssl.verify none"),
    https("untrusted", trust="httpclient.ssl.verify required"),
    https("other-name", "other-name"),
    https("ip-only", "ip-only"),
    https("expired", "expired"),
    https("expired-verify-none", "expired", trust="httpclient.ssl.verify none"),
    https("close", "close"),
    https("garbage", "garbage"),
    https("silent", "silent", script=lambda ctx: renew(ctx, 100)),
    https("late", rules=[{"on": "directory", "do": "delay", "delay": 7}]),
    https("cut", rules=[{"on": "directory", "do": "cut"}]),
    https("close-after", rules=[{"on": "new-order", "do": "close"}]),
    https("conn-close", rules=[{"on": "authz", "do": "headers", "times": 9,
                                "headers": [["Connection", "close"]], "close": True}]),
]

DNS_CASES = [
    dns01("dns-cli"),
    dns01("dns-cli-wrong-names", commands=[
        "acme challenge_ready $S domain c.example.com",
        "acme challenge_ready $S domain *.a.example.com",
        "acme challenge_ready nothing domain a.example.com",
        "acme challenge_ready $S domain a.example.com",
        "acme challenge_ready $S domain a.example.com",
        "acme status", "acme renew $S",
        "acme challenge_ready $S anything b.example.com"]),
    dns01("dns-cli-early", commands=["acme challenge_ready $S domain b.example.com",
                                     "acme status"]),
    dns01("dns-wildcard", store='domains "*.a.example.com,a.example.com"', commands=[
        "acme challenge_ready $S domain a.example.com",
        "acme challenge_ready $S domain *.a.example.com"]),
    dns01("dns-provider", section='provider-name "my \\"dns\\""\n  acme-vars "k=v,l=\\"w\\""'),
    dns01("dns-none", section="challenge-ready none", commands=[], count=0),
    dns01("dns-delay-only", section="challenge-ready delay\n  dns-delay 2", commands=[], count=0),
    dns01("dns-check", section=QUICK + "challenge-ready dns", commands=[], count=0),
    dns01("dns-check-two", section=QUICK + "challenge-ready dns", commands=[], count=0,
          dns={"a.example.com": "two"}),
    dns01("dns-check-wrong", section=QUICK + "challenge-ready dns", commands=[], count=0,
          dns={"a.example.com": "wrong", "b.example.com": "wrong"}),
    dns01("dns-check-nx", section=QUICK + "challenge-ready dns", commands=[], count=0,
          dns={"a.example.com": "nx", "b.example.com": "nx"}),
    dns01("dns-check-one-silent", section=QUICK + "challenge-ready dns", commands=[], count=0,
          dns={"b.example.com": "silent"}),
    dns01("dns-check-servfail", section=QUICK + "challenge-ready dns", commands=[], count=0,
          dns={"a.example.com": "servfail", "b.example.com": "empty"}),
    dns01("dns-check-late", section=QUICK + "challenge-ready dns", commands=[], count=0,
          dns={"a.example.com": ("late", 2, "wrong"), "b.example.com": ("late", 2, "wrong")}),
    dns01("dns-all-conditions", section="challenge-ready cli,delay,dns\n  dns-delay 2"),
    dns01("dns-cli-dns", section="challenge-ready cli,dns\n  dns-delay 1"),
    dns01("dns-long-name", section="challenge-ready dns", commands=[], count=0,
          store='domains "' + ".".join(["a" * 60] * 4) + '.com"'),
    dns01("dns-bad-name", section="challenge-ready dns", commands=[], count=0,
          store='domains "a..example.com"'),
    with_case(dns01("dns-no-token"), rules=[{"on": "authz", "do": "patch", "add": SOON, "set": {
        "challenges": [{"type": "dns-01", "url": "x"}]}}]),
    with_case(dns01("dns-authz-valid", commands=["acme status"], count=0),
              rules=[{"on": "authz", "do": "patch", "times": 2, "set": {"status": "valid"}}]),
    persist("persist"),
    persist("persist-wildcard", store='domains "*.a.example.com,b.example.com"'),
    persist("persist-issuers", issuers=["ca.example", "other.example"]),
    persist("persist-no-issuers", issuers=[], count=0),
    persist("persist-eleven", issuers=[f"ca{i}.example" for i in range(11)], count=0),
    persist("persist-ten", issuers=[f"ca{i}.example" for i in range(10)]),
    persist("persist-number", issuers=["ca.example", 7], count=0),
    persist("persist-nx", section=QUICK, dns={"a.example.com": "nx", "b.example.com": "nx"}),
    persist("persist-one-nx", section=QUICK, dns={"b.example.com": "nx"}),
    persist("persist-late", section=QUICK,
            dns={"a.example.com": ("late", 1, "nx"), "b.example.com": ("late", 1, "nx")}),
    persist("persist-cli", section="challenge-ready cli",
            dns={"a.example.com": "nx", "b.example.com": "nx"}, commands=[
                "acme challenge_ready $S domain a.example.com",
                "acme challenge_ready $S domain b.example.com"]),
]

LUA = r"""
local function say(text) core.log(core.info, "lua: " .. text) end
local function try(...)
    local ok, what = pcall(ACME.challenge_ready, ...)
    say(tostring(ok) .. " " .. tostring(what))
end
say(tostring(ACME.challenge_ready) == nil and "?" or "has")
try("a", "b")
try("a")
try("a", "b", "c")
try({}, "b")
try("a", nil)
try(1, 2)
core.event_sub({"ACME"}, function(event, data, sub, when)
    local keys = {}
    for k in pairs(data) do table.insert(keys, k) end
    table.sort(keys)
    say(event .. " " .. tostring(data) .. " " .. table.concat(keys, ","))
    say(data.crtname:match("[^/]*$") .. " " .. tostring(data.domain) .. " " .. tostring(data.wildcard) ..
        " " .. tostring(data.provider) .. " " .. tostring(data.vars) .. " " .. type(when) ..
        " " .. tostring(data.thumbprint and #data.thumbprint) .. " " .. tostring(data.dns_record and #data.dns_record))
    if event == "ACME_DEPLOY" then
        try(data.crtname, "nothing.example.com")
        try(data.crtname, (data.wildcard and "*." or "") .. data.domain)
        try(data.crtname, data.domain)
    end
end)
core.event_sub({"ACME_NEWCERT"}, function(event) say("only " .. event) end)
core.event_sub({"ACME_DEPLOY"}, function(event, data, sub) say("once " .. event) sub:unsub() end)
"""


def lua(name, challenge="dns-01", **more):
    more.update(name=name, files={"ev.lua": LUA}, dns=more.get("dns", {}),
                section=f"challenge {challenge}\n  " + more.get("section", ""),
                script=ready(count=0))
    more["global"] = "acme.scheduler off\n  lua-load ev.lua"
    return more


DNS_CASES += [
    lua("lua-dns"),
    lua("lua-vars", section='provider-name "p"\n  acme-vars "v"', store='domains "*.a.example.com"'),
    lua("lua-http", challenge="http-01", section="map virt@acme"),
]

CASES += DNS_CASES
