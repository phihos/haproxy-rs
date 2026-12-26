"""The `ssl` groups of cli_compare.py: the certificate commands of the runtime
API. Keys and certificates are made anew for each run, so that none is kept."""

import base64
import functools
import subprocess
import tempfile

SSL_CONFIG = """
global
    stats socket {dir}/adm.sock level admin
    stats socket {dir}/op.sock
    stats socket {dir}/usr.sock level user severity-output number
    tune.bufsize {bufsize}
    crt-base {dir}
    ca-base {dir}

defaults
    mode http
    timeout client 3s
    timeout server 3s
    timeout connect 500ms

frontend fe
    bind 127.0.0.1:{fe} ssl crt {dir}/a.pem crt-list {dir}/list ca-file root.crt crl-file empty.crl verify optional
    bind 127.0.0.1:{li} ssl crt {dir}/certdir crt {dir}/b.pem tls-ticket-keys {dir}/keys

backend be
    server s1 127.0.0.1:{s1} ssl crt {dir}/c.pem ca-file {dir}/sca.crt verify required
    server s2 127.0.0.1:{s1} ssl ca-file {dir}/sca2.crt verify required
"""


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)


@functools.cache
def files():
    """The files of one run of the script, the same for both binaries."""
    with tempfile.TemporaryDirectory() as d:
        def read(name):
            with open(f"{d}/{name}") as f:
                return f.read()

        def authority(name):
            openssl(d, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
                    "-out", f"{name}.crt", "-days", "30", "-subj", f"/O=test/CN={name}",
                    "-addext", "basicConstraints=critical,CA:TRUE")

        def leaf(name, key, cn, san):
            kind = ["-newkey", "rsa:2048"] if key == "rsa" else ["-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{key}"]
            openssl(d, "req", "-x509", *kind, "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.crt",
                    "-days", "30", "-CA", "root.crt", "-CAkey", "root.key", "-subj", f"/CN={cn}",
                    "-addext", f"subjectAltName={san}", "-addext", "basicConstraints=CA:FALSE")

        for name in ("root", "other", "sca", "sca2"):
            authority(name)
        leaf("a", "rsa", "a.test", "DNS:a.test,DNS:*.w.test")
        leaf("b", "prime256v1", "b.test", "DNS:b.test")
        leaf("c", "rsa", "c.test", "DNS:c.test")
        leaf("d", "secp384r1", "d.test", "DNS:d.test,IP:10.0.0.1,DNS:a.test")
        leaf("small", "rsa", "small.test", "DNS:small.test")
        openssl(d, "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-keyout", "small.key", "-out", "small.crt",
                "-days", "30", "-subj", "/CN=small.test")
        with open(f"{d}/ca.cnf", "w") as f:
            f.write("[ca]\ndefault_ca=c\n[c]\ndatabase=index\nserial=serial\ndefault_md=sha256\n"
                    "default_crl_days=30\ncrlnumber=number\n")
        for name, content in (("index", ""), ("number", "01\n"), ("serial", "01\n")):
            with open(f"{d}/{name}", "w") as f:
                f.write(content)
        gencrl = ["ca", "-config", "ca.cnf", "-cert", "root.crt", "-keyfile", "root.key"]
        openssl(d, *gencrl, "-gencrl", "-out", "empty.crl")
        openssl(d, *gencrl, "-revoke", "b.crt")
        openssl(d, *gencrl, "-gencrl", "-out", "revoked.crl")
        out = {name: read(name) for name in
               ("root.crt", "other.crt", "sca.crt", "sca2.crt", "empty.crl", "revoked.crl")}
        for name in ("a", "b", "c", "d", "small"):
            out[f"{name}.pem"] = read(f"{name}.crt") + read(f"{name}.key")
            out[f"{name}.cert"] = read(f"{name}.crt")
            out[f"{name}.key"] = read(f"{name}.key")
        # OCSP responses of the root: about `a`, about a serial too long for a
        # key, and one which is about to run out.
        def response(name, about, serial, *times):
            openssl(d, "ocsp", "-issuer", "root.crt", *about, "-no_nonce", "-reqout", f"{name}.req")
            with open(f"{d}/{name}.index", "w") as f:
                f.write(f"V\t400101000000Z\t\t{serial}\tunknown\t/CN={name}\n")
            openssl(d, "ocsp", "-index", f"{name}.index", "-rsigner", "root.crt", "-rkey", "root.key",
                    "-CA", "root.crt", "-reqin", f"{name}.req", "-respout", f"{name}.der", *times)
            with open(f"{d}/{name}.der", "rb") as f:
                out[f"{name}.b64"] = base64.b64encode(f.read()).decode() + "\n"

        openssl(d, "x509", "-in", "a.crt", "-serial", "-noout", "-out", "a.serial")
        serial = read("a.serial").strip().split("=")[1]
        response("good", ["-cert", "a.crt"], serial, "-ndays", "20")
        response("short", ["-cert", "a.crt"], serial, "-nmin", "1")
        response("long", ["-serial", "0x" + "7A" * 100], "7A" * 100, "-ndays", "20")
        out["certdir/e.pem"] = out["d.pem"]
        out["keys"] = "".join(base64.b64encode(bytes([i]) * 48).decode() + "\n" for i in (1, 2, 3))
        out["list"] = ("a.pem [verify optional ca-file root.crt alpn h2,http/1.1 ssl-min-ver TLSv1.2 "
                       "ciphers ALL curves X25519 no-ca-names] x.test *.y.test !n.y.test\n"
                       "b.pem [verify required no-alpn]\n# comment\n\na.pem other.test\n")
        return out


def steps(cli):
    """The groups: name and steps. `{f:name}` is the content of a file."""
    def one(*commands):
        return [cli(c.replace("\n", "\n") + "\n") for c in commands]

    def payload(command, *names):
        return cli(command + " <<\n" + "".join(f"{{f:{n}}}" for n in names) + "\n")

    def text(command, body):
        return cli(f"{command} <<\n{body}\n\n")

    look = one("show ssl cert", "show ssl sni", "show ssl ca-file", "show ssl crl-file")
    cert = [
        *look,
        *one("show ssl cert {dir}/a.pem", "show ssl cert {dir}/b.pem", "show ssl cert {dir}/c.pem",
             "show ssl cert nope", "show ssl cert *{dir}/a.pem", "show ssl providers", "show ssl jwt",
             "show tls-keys", "show tls-keys *", "set ssl tls-key 1 abc", "new ssl cert", "set ssl cert x",
             "commit ssl cert", "abort ssl cert x", "del ssl cert", "commit ssl cert {dir}/a.pem"),
        payload("set ssl cert {dir}/a.pem", "d.pem"),
        *one("show ssl cert", "show ssl cert *{dir}/a.pem", "abort ssl cert {dir}/b.pem",
             "commit ssl cert {dir}/b.pem", "del ssl cert {dir}/a.pem"),
        payload("set ssl cert {dir}/b.pem", "d.pem"),
        text("set ssl cert {dir}/a.pem", "junk"),
        text("set ssl cert {dir}/a.pem.key", "junk"),
        text("set ssl cert {dir}/a.pem.issuer", "junk"),
        text("set ssl cert {dir}/a.pem.sctl", "junk"),
        text("set ssl cert nothing", "junk"),
        payload("set ssl cert {dir}/a.pem.key", "a.key"),
        *one("commit ssl cert {dir}/a.pem", "abort ssl cert {dir}/a.pem"),
        payload("set ssl cert {dir}/a.pem", "d.pem"),
        *one("commit ssl cert {dir}/a.pem", "show ssl sni", "show ssl cert {dir}/a.pem"),
        payload("set ssl cert {dir}/a.pem", "small.pem"),
        *one("commit ssl cert {dir}/a.pem", "show ssl cert {dir}/a.pem"),
        payload("set ssl cert {dir}/c.pem", "d.cert"),
        *one("commit ssl cert {dir}/c.pem"),
        payload("set ssl cert {dir}/a.pem", "d.cert"),
        *one("commit ssl cert {dir}/a.pem", "new ssl cert n.pem", "new ssl cert n.pem", "show ssl cert n.pem",
             "commit ssl cert n.pem"),
        payload("set ssl cert n.pem", "d.cert"),
        *one("commit ssl cert n.pem", "add ssl crt-list {dir}/list n.pem", "show ssl cert n.pem",
             "del ssl cert n.pem", "del ssl cert n.pem", "add ssl jwt {dir}/c.pem", "show ssl jwt",
             "show ssl cert {dir}/c.pem", "del ssl cert {dir}/c.pem", "del ssl jwt {dir}/c.pem",
             "add ssl jwt nope", "dump ssl cert", "dump ssl cert nope", "dump ssl cert {dir}/a.pem",
             "dump ssl cert {dir}/b.pem", "dump ssl cert *{dir}/a.pem", "dump ssl cert \\\\{dir}/a.pem",
             "dump ssl cert n.pem", "new ssl cert empty", "dump ssl cert empty"),
        payload("set ssl cert {dir}/c.pem", "d.pem"),
        *one("dump ssl cert *{dir}/c.pem", "dump ssl cert *{dir}/a.pem", "dump ssl cert {dir}/c.pem",
             "abort ssl cert {dir}/c.pem"),
        ("said",),
    ]
    ca = [
        payload("add ssl ca-file {dir}/root.crt", "other.crt"),
        *one("show ssl ca-file", "show ssl ca-file *{dir}/root.crt", "show ssl ca-file {dir}/root.crt",
             "show ssl ca-file {dir}/root.crt:2", "show ssl ca-file {dir}/root.crt:0",
             "show ssl ca-file \\*{dir}/root.crt:2", "commit ssl ca-file {dir}/sca.crt",
             "commit ssl ca-file {dir}/root.crt", "show ssl ca-file {dir}/root.crt"),
        text("set ssl ca-file {dir}/root.crt", "junk"),
        text("set ssl ca-file nothing", "junk"),
        payload("set ssl ca-file {dir}/sca.crt", "other.crt", "root.crt"),
        *one("commit ssl ca-file {dir}/sca.crt"),
        payload("set ssl ca-file {dir}/sca2.crt", "other.crt"),
        *one("commit ssl ca-file {dir}/sca2.crt", "new ssl ca-file n.crt", "new ssl ca-file n.crt",
             "show ssl ca-file n.crt", "show ssl ca-file", "del ssl ca-file {dir}/root.crt", "del ssl ca-file n.crt",
             "del ssl ca-file {dir}/sca2.crt", "del ssl ca-file @system-ca", "show ssl ca-file @system-ca:3000",
             "abort ssl ca-file x", "del ssl crl-file {dir}/sca.crt", "new ssl crl-file c.crl",
             "show ssl crl-file c.crl"),
        payload("set ssl crl-file c.crl", "empty.crl", "revoked.crl"),
        *one("show ssl crl-file *c.crl", "show ssl crl-file *c.crl:2", "show ssl crl-file c.crl",
             "commit ssl crl-file c.crl", "show ssl crl-file c.crl", "show ssl crl-file c.crl:9",
             "show ssl crl-file", "del ssl crl-file c.crl", "abort ssl crl-file x", "commit ssl crl-file x"),
        ("said",),
    ]
    add = "add ssl crt-list {dir}/list"
    lists = [
        *one("show ssl crt-list", "show ssl crt-list {dir}/list", "show ssl crt-list -n {dir}/list/",
             "show ssl crt-list -n", "show ssl crt-list nope", "add ssl crt-list", f"{add}", f"{add} b.pem",
             f"{add} nope", "add ssl crt-list nope b.pem"),
        *[text(add, line) for line in (
            "{dir}/c.pem [verify required] foo.test !bar.test", "{dir}/c.pem [bogus 1]", "{dir}/c.pem [key x]",
            "{dir}/c.pem [verify maybe]", "{dir}/c.pem [ca-file nope.crt]", "{dir}/c.pem [ssl-min-ver SSLv9]",
            "{dir}/c.pem\n{dir}/c.pem", "{dir}/c.pem !*.foo", "{dir}/c.pem !neg.test", "  ",
            "{dir}/c.pem [ca-file sca.crt verify required ssl-min-ver TLSv1.3 alpn h2] *",
            "{dir}/c.pem [no-alpn] [", "{dir}/c.pem x]")],
        *one("show ssl crt-list -n {dir}/list", "show ssl sni", "show ssl sni -f fe", "show ssl sni -A",
             "show ssl sni -t 1", "show ssl sni -t 0", "show ssl sni -t x", "show ssl sni -f be", "show ssl sni -x"),
        payload("set ssl ca-file {dir}/root.crt", "root.crt"),
        *one("commit ssl ca-file {dir}/root.crt"),
        payload("set ssl cert {dir}/c.pem", "d.pem"),
        *one("commit ssl cert {dir}/c.pem", "show ssl sni", "del ssl crt-list {dir}/list {dir}/a.pem",
             "del ssl crt-list {dir}/list {dir}/a.pem:9", "del ssl crt-list {dir}/list {dir}/a.pem:1x",
             "del ssl crt-list {dir}/list {dir}/a.pem:1", "del ssl crt-list {dir}/list {dir}/a.pem",
             "del ssl crt-list {dir}/list {dir}/nope", "del ssl crt-list nope {dir}/b.pem",
             "del ssl crt-list {dir}/list {dir}/b.pem", "del ssl crt-list {dir}/list",
             "show ssl crt-list -n {dir}/list", "show ssl sni"),
        ("said",),
    ]
    other = "add ssl crt-list {dir}/certdir"
    errors = [
        *[text("set ssl ocsp-response", "{f:%s}" % n) for n in ("good.b64", "short.b64", "long.b64")],
        text("set ssl ocsp-response", "AAAA"),
        *one("set ssl ocsp-response", "set ssl ocsp-response junk", "update ssl ocsp-response",
             "update ssl ocsp-response nope", "update ssl ocsp-response {dir}/a.pem",
             "show ssl ocsp-response", "show ssl ocsp-updates", "show ssl sni -t 99999999999d",
             "show ssl sni -t 144115188075855872d", "add ssl jwt", "show tls-keys", "show tls-keys *",
             "set ssl tls-key nope x", "set ssl tls-key {dir}/keys abc", "set ssl tls-key {dir}/keys",
             "show tls-keys {dir}/keys", "del ssl cert {dir}/a.pem", "del ssl cert {dir}/b.pem"),
        payload("set ssl cert {dir}/a.pem", "d.pem"),
        payload("set ssl cert {dir}/b.pem", "d.pem"),
        payload("set ssl cert {dir}/b.pem.key", "d.key"),
        *one("del ssl cert {dir}/a.pem", "abort ssl cert {dir}/a.pem"),
        text("set ssl cert nothing.pem", "junk"),
        payload("set ssl cert nothing.pem", "a.pem"),
        payload("set ssl ca-file {dir}/root.crt", "root.crt"),
        payload("set ssl ca-file {dir}/sca.crt", "root.crt"),
        *one("del ssl ca-file {dir}/root.crt", "abort ssl ca-file {dir}/sca.crt",
             "abort ssl ca-file {dir}/root.crt", "commit ssl ca-file {dir}/root.crt", "del ssl ca-file nope",
             "new ssl crl-file x.crl", "new ssl crl-file x.crl"),
        payload("set ssl crl-file x.crl", "empty.crl"),
        payload("set ssl crl-file {dir}/sca.crt", "empty.crl"),
        *one("del ssl crl-file x.crl", "commit ssl crl-file {dir}/sca.crt", "abort ssl crl-file {dir}/sca.crt",
             "abort ssl crl-file x.crl", "del ssl crl-file nope", "new ssl crl-file y.crl"),
        payload("set ssl crl-file y.crl", "root.crt"),
        text("set ssl crl-file y.crl", "junk"),
        text("set ssl crl-file nope.crl", "junk"),
        payload("set ssl crl-file nope.crl", "empty.crl"),
        payload("set ssl crl-file y.crl", "empty.crl"),
        *one("commit ssl crl-file y.crl", "show ssl crl-file y.crl:x", "show ssl crl-file y.crl:0",
             "show ssl crl-file y.crl:", "add ssl crt-list {dir}/list \"\"",
             "del ssl crt-list {dir}/list \"\"", "del ssl crt-list {dir}/list nope.pem",
             "add ssl crt-list {dir}/certdir {dir}/a.pem", "add ssl crt-list {dir}/certdir {dir}/certdir/e.pem",
             "add ssl crt-list {dir}/list " + "x" * 4200,
             "del ssl crt-list {dir}/certdir {dir}/certdir/e.pem", "del ssl crt-list {dir}/list {dir}/a.pem:1",
             "del ssl crt-list {dir}/list {dir}/a.pem:4"),
        text(other, "{dir}/c.pem [verify required]"),
        text(other, "{dir}/c.pem foo.test"),
        text(add, "  "),
        text(add, "{dir}/c.pem\n"),
        *one("show ssl crt-list -n {dir}/certdir", "show ssl crt-list -n {dir}/list", "show ssl sni"),
        text("set ssl cert {dir}/a.pem.ocsp", "!!!!"),
        *one("add server be/nocrt 127.0.0.1:1 ssl verify none crt {dir}/nope.pem"),
        *one("set ssl tls-key {dir}/keys AAAA", "new ssl cert @empty", "add ssl crt-list {dir}/list @empty",
             "del ssl crt-list {dir}/list @empty", "del ssl crt-list {dir}/certdir {dir}/b.pem",
             "add ssl crt-list {dir}/certdir {dir}/b.pem", "del ssl crt-list {dir}/certdir {dir}/a.pem",
             "del ssl crl-file {dir}/empty.crl"),
        payload("set ssl crl-file zzz.crl", "empty.crl"),
        payload("set ssl ca-file {dir}/sca.crt", "root.crt"),
        payload("set ssl ca-file {dir}/sca.crt", "other.crt"),
        *one("abort ssl ca-file {dir}/sca.crt"),
        ("said",),
    ]
    # At and over `CRT_LINESIZE`; the group has a buffer which holds it.
    long = [text(add, "{dir}/c.pem " + "x" * n) for n in (65600, 70000)]
    long += [("said",)]
    # With `ssl-load-extra-del-ext`: the name a refusal gives has the `.crt`
    # which was added to look for the certificate.
    noext = [
        payload("set ssl cert {dir}/a.pem", "d.pem"),
        payload("set ssl cert {dir}/b.key", "d.key"),
        payload("set ssl cert {dir}/b.pem.key", "d.key"),
        payload("set ssl cert {dir}/b.pem", "d.pem"),
        *one("abort ssl cert {dir}/a.pem"),
    ]
    levels = [cli(f"{c}\n", who) for who in ("usr", "op") for c in (
        "show ssl cert", "new ssl cert q", "set ssl cert q", "commit ssl cert q", "abort ssl cert q", "del ssl cert q",
        "show ssl ca-file", "new ssl ca-file q", "show ssl crl-file", "new ssl crl-file q", "show ssl sni",
        "show ssl crt-list", "add ssl crt-list", "del ssl crt-list", "show tls-keys", "set ssl tls-key",
        "add ssl jwt q", "show ssl jwt", "show ssl providers", "dump ssl cert q", "dump ssl cert {dir}/a.pem")]
    return {"ssl cert": cert, "ssl ca": ca, "ssl crt-list": lists, "ssl errors": errors, "ssl long line": long,
            "ssl noext": noext, "ssl levels": levels}
