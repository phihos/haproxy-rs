"""A scripted ACME server (RFC 8555) on 127.0.0.1, over HTTP or HTTPS.

It checks every JWS with openssl, issues certificates with a CA of its own,
fetches http-01 challenges from the proxy and prints what it got and sent.
Faults come as rules: {"on": "new-order", "nth": 1, "do": "status", ...}.
"""
import base64
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.request


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def run(args, data=None):
    return subprocess.run(args, input=data, capture_output=True, timeout=30)


def der(tag, body):
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def der_int(data):
    data = data.lstrip(b"\0") or b"\0"
    return der(2, (b"\0" if data[0] & 0x80 else b"") + data)


RSA_OID = bytes.fromhex("06092a864886f70d0101010500")
CURVES = {"P-256": ("06082a8648ce3d030107", 32, "sha256"),
          "P-384": ("06052b81040022", 48, "sha384"),
          "P-521": ("06052b81040023", 66, "sha512"),
          "secp256k1": ("06052b8104000a", 32, "sha256"),
          "brainpoolP256r1": ("06092b2403030208010107", 32, "sha256"),
          "brainpoolP384r1": ("06092b240303020801010b", 48, "sha384")}


def public_key(jwk):
    """The JWK as a DER SubjectPublicKeyInfo."""
    if jwk["kty"] == "RSA":
        body = der(0x30, der_int(unb64(jwk["n"])) + der_int(unb64(jwk["e"])))
        return der(0x30, der(0x30, RSA_OID) + der(3, b"\0" + body))
    oid, size, _ = CURVES[jwk["crv"]]
    x, y = unb64(jwk["x"]), unb64(jwk["y"])
    point = b"\4" + x.rjust(size, b"\0") + y.rjust(size, b"\0")
    algorithm = der(0x30, bytes.fromhex("06072a8648ce3d0201" + oid))
    return der(0x30, algorithm + der(3, b"\0" + point))


def thumbprint(jwk):
    keys = ("e", "kty", "n") if jwk["kty"] == "RSA" else ("crv", "kty", "x", "y")
    text = json.dumps({k: jwk[k] for k in keys}, separators=(",", ":"), sort_keys=True)
    return b64(hashlib.sha256(text.encode()).digest())


def verify(jwk, alg, signed, signature, workdir):
    digest = "sha" + alg[2:]
    if jwk["kty"] == "EC":
        half = len(signature) // 2
        if half != CURVES[jwk["crv"]][1]:
            return False
        signature = der(0x30, der_int(signature[:half]) + der_int(signature[half:]))
    with tempfile.TemporaryDirectory(dir=workdir) as d:
        with open(d + "/pub", "wb") as f:
            f.write(public_key(jwk))
        with open(d + "/sig", "wb") as f:
            f.write(signature)
        done = run(["openssl", "dgst", "-" + digest, "-keyform", "DER", "-verify",
                    d + "/pub", "-signature", d + "/sig"], signed)
    return done.returncode == 0


def make_ca(workdir, name="ca"):
    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", f"{workdir}/{name}.key", "-out", f"{workdir}/{name}.crt",
         "-subj", f"/CN=Test {name}", "-days", "3650"])


def make_tls(workdir, how):
    """A server certificate for 127.0.0.1 signed by the CA of the run (ca.crt)."""
    # haproxy compares the name of a URL with the dNSName entries, as OpenSSL's
    # X509_check_host does, so an address alone does not match.
    name = {"other-name": "DNS:other.example", "ip-only": "IP:127.0.0.1"}.get(
        how, "DNS:127.0.0.1,IP:127.0.0.1")
    with open(workdir + "/tls.ext", "w") as f:
        f.write(f"subjectAltName={name}\n")
    run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", workdir + "/tls.key", "-out", workdir + "/tls.csr",
         "-subj", "/CN=acme server"])
    days = ["-days", "-1" if how == "expired" else "30"]
    done = run(["openssl", "x509", "-req", "-in", workdir + "/tls.csr", "-CA", workdir + "/ca.crt",
                "-CAkey", workdir + "/ca.key", "-set_serial", "7", "-extfile",
                workdir + "/tls.ext", "-out", workdir + "/tls.crt"] + days)
    if done.returncode:
        raise ValueError(done.stderr.decode())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(workdir + "/tls.crt", workdir + "/tls.key")
    if how != "no-alpn":
        context.set_alpn_protocols(["http/1.1"])
    return context


class Server:
    def __init__(self, workdir, port, challenge_port, rules=(), days=90, say=print,
                 eab_key=None, issuers=("ca.example",), tls=None):
        self.workdir, self.port, self.challenge_port = workdir, port, challenge_port
        self.rules, self.days, self.say, self.eab_key = list(rules), days, say, eab_key
        self.issuers = list(issuers)
        self.counts = {}
        self.nonce = 0
        self.nonces = set()
        self.accounts = {}       # kid number -> jwk
        self.orders = []
        self.authz = []
        self.certs = []
        self.lock = threading.Lock()
        self.start = time.monotonic()
        self.last = self.start
        self.connections = 0
        make_ca(workdir)
        # None for plain HTTP, else "ok", "no-alpn", "other-name", "expired",
        # "silent" (no handshake), "close" (at once) or "garbage".
        self.tls = tls
        self.context = None
        if tls:
            self.context = make_tls(workdir, tls)
        self.base = f"{'https' if tls else 'http'}://127.0.0.1:{port}"
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", port))
        self.listener.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(sock, self.connections),
                             daemon=True).start()

    def close(self):
        self.listener.close()

    def serve(self, sock, number):
        data = b""
        sock.settimeout(120)
        try:
            if self.tls:
                sock = self.handshake(sock, number)
            while sock:
                while b"\r\n\r\n" not in data:
                    more = sock.recv(65536)
                    if not more:
                        return
                    data += more
                head, data = data.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1").split("\r\n")
                headers = [tuple(line.split(": ", 1)) for line in lines[1:]]
                length = int(dict((k.lower(), v) for k, v in headers).get("content-length", 0))
                while len(data) < length:
                    more = sock.recv(65536)
                    if not more:
                        return
                    data += more
                body, data = data[:length], data[length:]
                if ("transfer-encoding", "chunked") in headers:
                    body, sizes = b"", []
                    while True:
                        while b"\r\n" not in data:
                            data += sock.recv(65536) or b"0\r\n\r\n"
                        size, data = data.split(b"\r\n", 1)
                        size = int(size, 16)
                        while len(data) < size + 2:
                            more = sock.recv(65536)
                            if not more:
                                return
                            data += more
                        body, data = body + data[:size], data[size + 2:]
                        sizes.append(size)
                        if not size:
                            break
                    headers = headers + [("(chunks)", str(len(sizes) - 1))]
                if not self.answer(sock, number, lines[0], headers, body):
                    return
        except (OSError, ValueError):
            pass
        finally:
            if sock:
                sock.close()

    def handshake(self, sock, number):
        if self.tls == "silent":
            self.say(f"--- connection {number}: silent")
            while sock.recv(65536):
                pass
            self.say(f"--- connection {number}: the client closed")
            sock.close()
            return None
        if self.tls in ("close", "garbage"):
            self.say(f"--- connection {number}: {self.tls}")
            sock.recv(65536)
            if self.tls == "garbage":
                sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            sock.close()
            return None
        try:
            tls = self.context.wrap_socket(sock, server_side=True)
        except (OSError, ssl.SSLError) as e:
            self.say(f"--- connection {number}: handshake failed: {getattr(e, 'reason', None)}")
            sock.close()
            return None
        self.say(f"--- connection {number}: {tls.version()} alpn {tls.selected_alpn_protocol()}")
        return tls

    # What a request is called in rules.
    def kind(self, path):
        return path.strip("/").split("/")[0] or "root"

    def fresh_nonce(self):
        self.nonce += 1
        value = f"nonce-{self.nonce}"
        self.nonces.add(value)
        return value

    def rule(self, kind, count):
        for rule in self.rules:
            if rule["on"] == kind and count >= rule.get("nth", 1) and \
                    count < rule.get("nth", 1) + rule.get("times", 1):
                return rule
        return None

    def answer(self, sock, number, line, headers, body):
        with self.lock:
            now = time.monotonic()
            method, path, _ = line.split(" ", 2)
            kind = self.kind(path)
            count = self.counts[kind] = self.counts.get(kind, 0) + 1
            gap = now - self.last
            self.last = now
            self.say(f"--- {kind} #{count} after {round(gap)}s")
            self.say(f"> {line}")
            for name, value in headers:
                if name.lower() == "content-length":
                    value = "N"
                self.say(f">   {name}: {value}")
            rule = self.rule(kind, count)
            request = None
            if body:
                request = self.check(path, body)
            status, reply, extra = self.route(method, path, kind, request)
            if rule:
                status, reply, extra = self.fault(rule, status, reply, extra)
                if status is None:
                    return self.broken(sock, rule)
        if rule and rule.get("delay"):
            time.sleep(rule["delay"])
        if rule and rule["do"] == "silent":
            # Nothing is said and nothing closed: until the client goes.
            sock.settimeout(None)
            while sock.recv(65536):
                pass
            self.say("< (the client closed)")
            return False
        if isinstance(reply, (dict, list)):
            reply = json.dumps(reply, indent=1).encode()
        elif isinstance(reply, str):
            reply = reply.encode()
        if not any(k.lower() == "replay-nonce" for k, _ in extra) and not (rule and rule.get("nononce")):
            extra = extra + [("Replay-Nonce", self.fresh_nonce())]
        out = [f"HTTP/1.1 {status} X"] + [f"{k}: {v}" for k, v in extra]
        out.append(f"Content-Length: {len(reply)}")
        self.say(f"< {status}")
        for k, v in extra:
            self.say(f"<   {k}: {v}")
        sent = b"" if method == "HEAD" else reply
        sock.sendall(("\r\n".join(out) + "\r\n\r\n").encode() + sent)
        return not (rule and rule.get("close"))

    def broken(self, sock, rule):
        how = rule["do"]
        self.say(f"< ({how})")
        if how == "close":
            return False
        if how == "cut":
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"status\": \"va")
            return False
        if how == "garbage":
            sock.sendall(b"not http at all\r\n\r\n")
            return False
        if how == "raw":
            sock.sendall(rule["bytes"].encode("latin-1"))
            return False
        return False

    def fault(self, rule, status, reply, extra):
        how = rule["do"]
        if how in ("close", "cut", "garbage", "raw"):
            return None, None, None
        if how == "status":
            status = rule["status"]
            reply = rule.get("body")
            if reply is None:
                reply = {"type": "urn:ietf:params:acme:error:" + rule.get("type", "malformed"),
                         "detail": rule.get("detail", "scripted failure")}
            extra = [("Content-Type", "application/problem+json")] + rule.get("headers", [])
            extra = [tuple(x) for x in extra]
        elif how == "body":
            reply = rule["body"].encode() if isinstance(rule["body"], str) else rule["body"]
        elif how == "patch":
            reply = dict(reply)
            for key, value in rule["set"].items():
                if value is None:
                    reply.pop(key, None)
                else:
                    reply[key] = value
        elif how == "headers":
            extra = extra + [tuple(x) for x in rule["headers"]]
        elif how == "drop-header":
            extra = [x for x in extra if x[0] != rule.get("header", "Location")]
        elif how == "cert":
            reply = self.other_cert(rule["cert"], reply)
        elif how not in ("delay", "silent"):
            raise ValueError(how)
        return status, reply, extra + [tuple(x) for x in rule.get("add", [])]

    def other_cert(self, what, good):
        if what == "garbage":
            return b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        if what == "empty":
            return b""
        if what == "text":
            return b"no certificate here\n"
        if what == "nochain":
            return good.split(b"-----END CERTIFICATE-----\n")[0] + b"-----END CERTIFICATE-----\n"
        if what == "cut":
            return good[:200]
        if what == "trailing-garbage":
            return good + b"-----BEGIN CERTIFICATE-----\nAA!!\n-----END CERTIFICATE-----\n"
        raise ValueError(what)

    def check(self, path, body):
        """Decodes and verifies a JWS; prints it."""
        try:
            jws = json.loads(body)
            protected = json.loads(unb64(jws["protected"]))
            payload = unb64(jws["payload"])
            signature = unb64(jws["signature"])
        except Exception as e:  # the request is shown as it came
            self.say(f">   bad JWS: {e!r}: {body[:40]!r}")
            return None
        raw_protected = unb64(jws["protected"]).decode()
        shape = list(protected)
        shown = dict(protected)
        jwk = protected.get("jwk")
        if jwk is None:
            account = protected.get("kid", "").rsplit("/", 1)[-1]
            jwk = self.accounts.get(account)
        else:
            shown["jwk"] = {k: (v if k in ("kty", "crv", "e") else f"<{len(unb64(v))} bytes>")
                            for k, v in jwk.items()}
        signed = (jws["protected"] + "." + jws["payload"]).encode()
        good = jwk is not None and verify(jwk, protected.get("alg", "??000"), signed,
                                          signature, self.workdir)
        nonce = protected.get("nonce")
        fresh = nonce in self.nonces
        self.nonces.discard(nonce)
        self.say(f">   jws members {list(jws)} protected {shape} signature "
                 f"{'ok' if good else 'BAD'} ({len(signature)}) nonce {'fresh' if fresh else 'STALE'}")
        # The text as sent, with what varies from run to run taken out.
        text = raw_protected
        if "jwk" in protected:
            for k, v in protected["jwk"].items():
                if k in ("x", "y", "n"):
                    text = text.replace(v, f"<{k}>")
        self.say(f">   protected: {text}")
        decoded = None
        if payload:
            text = payload.decode("latin-1")
            try:
                decoded = json.loads(text)
            except ValueError as e:
                self.say(f">   payload is not JSON: {e}")
            if isinstance(decoded, dict) and "csr" in decoded:
                self.say(f">   payload: {text.replace(decoded['csr'], '<csr>')}")
                self.show_csr(unb64(decoded["csr"]))
            elif isinstance(decoded, dict) and "externalAccountBinding" in decoded:
                self.show_eab(decoded["externalAccountBinding"], protected)
                eab = json.dumps(decoded["externalAccountBinding"])
                self.say(f">   payload: {text.replace(decoded['externalAccountBinding']['signature'], '<sig>')[:40]}... "
                         f"keys {list(decoded)}")
            else:
                self.say(f">   payload: {text}")
        else:
            self.say(">   payload: empty")
        if not good:
            return {"bad": True}
        return {"protected": protected, "payload": decoded, "jwk": jwk, "fresh": fresh}

    def show_eab(self, eab, outer):
        protected = unb64(eab["protected"]).decode()
        inner = json.loads(unb64(eab["payload"]))
        same = inner == outer.get("jwk")
        good = False
        if self.eab_key:
            alg = json.loads(protected)["alg"]
            mac = hmac.new(self.eab_key, (eab["protected"] + "." + eab["payload"]).encode(),
                           "sha" + alg[2:]).digest()
            good = hmac.compare_digest(mac, unb64(eab["signature"]))
        self.say(f">   eab protected: {protected} key is the account's: {same} mac: {good}")

    def show_csr(self, csr):
        text = run(["openssl", "req", "-inform", "DER", "-noout", "-text", "-verify"], csr)
        out = text.stdout.decode()
        self.say(f">   csr verify: {text.stderr.decode().strip().splitlines()[-1:]}")
        keep = False
        for line in out.splitlines():
            line = line.strip()
            if line.startswith(("Version", "Subject:", "Public Key Algorithm", "Public-Key",
                                "Signature Algorithm", "ASN1 OID", "Requested", "Attributes",
                                "X509v3")) or keep:
                self.say(f">     {line}")
            keep = line.startswith("X509v3")
        self.csr = csr

    def url(self, *parts):
        return "/".join([self.base] + [str(p) for p in parts])

    def route(self, method, path, kind, request):
        json_type = [("Content-Type", "application/json")]
        if request and request.get("bad"):
            return 400, {"type": "urn:ietf:params:acme:error:malformed",
                         "detail": "bad signature"}, []
        if request and not request["fresh"]:
            return 400, {"type": "urn:ietf:params:acme:error:badNonce",
                         "detail": "stale nonce"}, []
        if kind == "directory":
            return 200, {"newNonce": self.url("new-nonce"), "newAccount": self.url("new-account"),
                         "newOrder": self.url("new-order"), "meta": {}}, json_type
        if kind == "new-nonce":
            return 200, b"", []
        if request is None:
            return 400, {"type": "urn:ietf:params:acme:error:malformed", "detail": "no JWS"}, []
        payload = request["payload"]
        if kind == "new-account":
            jwk = request["jwk"]
            key = thumbprint(jwk)
            found = [n for n, j in self.accounts.items() if thumbprint(j) == key]
            if payload.get("onlyReturnExisting") and not found:
                return 400, {"type": "urn:ietf:params:acme:error:accountDoesNotExist",
                             "detail": "no account for this key"}, []
            status = 200 if found else 201
            number = found[0] if found else str(len(self.accounts) + 1)
            self.accounts[number] = jwk
            return status, {"status": "valid"}, json_type + [("Location", self.url("account", number))]
        account = request["protected"].get("kid", "").rsplit("/", 1)[-1]
        jwk = self.accounts.get(account)
        number = path.rsplit("/", 1)[-1]
        if kind == "new-order":
            order = {"names": [i["value"] for i in payload["identifiers"]],
                     "types": [i["type"] for i in payload["identifiers"]],
                     "authz": [], "cert": None, "account": account, "polls": 0}
            for kind_, name in zip(order["types"], order["names"]):
                wildcard = name.startswith("*.")
                token = b64(hashlib.sha256(f"token{len(self.authz)}".encode()).digest())
                self.authz.append({"name": name[2:] if wildcard else name, "type": kind_,
                                   "wildcard": wildcard, "token": token, "status": "pending",
                                   "error": None, "polls": 0, "account": account})
                order["authz"].append(len(self.authz) - 1)
            self.orders.append(order)
            n = len(self.orders) - 1
            return 201, self.order(n), json_type + [("Location", self.url("order", n))]
        n = int(number)
        if kind == "authz":
            return 200, self.authorization(n), json_type
        if kind == "chall":
            a = self.authz[n]
            parts = path.strip("/").split("/")
            a["asked"] = parts[1] if len(parts) > 2 else "http-01"
            if payload is not None and a["status"] == "pending":
                a["status"] = "processing"
                threading.Thread(target=self.validate, args=(a, jwk), daemon=True).start()
            elif a["status"] == "processing":
                a["polls"] += 1
            return 200, self.challenge(n), json_type
        if kind == "finalize":
            order = self.orders[n]
            if any(self.authz[i]["status"] != "valid" for i in order["authz"]):
                return 403, {"type": "urn:ietf:params:acme:error:orderNotReady",
                             "detail": "authorizations are not valid"}, []
            order["cert"] = self.sign(self.csr)
            return 200, self.order(n), json_type + [("Location", self.url("order", n))]
        if kind == "order":
            return 200, self.order(n), json_type
        if kind == "cert":
            return 200, self.orders[n]["cert"], [("Content-Type", "application/pem-certificate-chain")]
        return 404, {"type": "about:blank", "detail": "no such resource"}, []

    def order(self, n):
        o = self.orders[n]
        out = {"status": "valid" if o["cert"] else "pending",
               "identifiers": [{"type": t, "value": v} for t, v in zip(o["types"], o["names"])],
               "authorizations": [self.url("authz", i) for i in o["authz"]],
               "finalize": self.url("finalize", n)}
        if o["cert"]:
            out["certificate"] = self.url("cert", n)
        return out

    def authorization(self, n):
        a = self.authz[n]
        out = {"status": a["status"] if a["status"] != "processing" else "pending",
               "identifier": {"type": a["type"], "value": a["name"]},
               "challenges": [{"type": "tls-alpn-01", "url": self.url("other", n), "token": "x"},
                              self.challenge(n, "http-01"),
                              self.challenge(n, "dns-01"),
                              self.challenge(n, "dns-persist-01")]}
        if a["wildcard"]:
            out["wildcard"] = True
        return out

    def challenge(self, n, kind=None):
        a = self.authz[n]
        kind = kind or a.get("asked", "http-01")
        # The URL says which kind is put to the server.
        url = self.url("chall", n) if kind == "http-01" else self.url("chall", kind, n)
        out = {"type": kind, "url": url, "status": a["status"], "token": a["token"]}
        if kind == "dns-persist-01":
            del out["token"]
            out["issuer-domain-names"] = self.issuers
        if a["error"]:
            out["error"] = {"type": "urn:ietf:params:acme:error:unauthorized",
                            "detail": a["error"]}
        return out

    def validate(self, a, jwk):
        time.sleep(0.3)
        if a.get("asked", "http-01") != "http-01":
            with self.lock:
                a["status"] = "valid"
                self.say(f"--- validation of {a['name']}: {a['asked']} taken")
            return
        want = a["token"] + "." + (thumbprint(jwk) if jwk else "")
        url = f"http://127.0.0.1:{self.challenge_port}/.well-known/acme-challenge/{a['token']}"
        try:
            got = urllib.request.urlopen(url, timeout=5).read().decode().strip()
        except Exception as e:  # reported as the reason
            got = f"error {e}"
        with self.lock:
            if got == want:
                a["status"] = "valid"
            else:
                a["status"], a["error"] = "invalid", "wrong key authorization"
            self.say(f"--- validation of {a['name']}: {'valid' if got == want else 'INVALID ' + got!r}")

    def records(self, name):
        """The texts the `_acme-challenge` records of `name` are to hold."""
        out = []
        for a in self.authz:
            jwk = self.accounts.get(a["account"])
            if a["name"] == name and jwk:
                text = f"{a['token']}.{thumbprint(jwk)}".encode()
                out.append(b64(hashlib.sha256(text).digest()))
        return out

    def sign(self, csr):
        d = self.workdir
        with open(d + "/order.csr", "wb") as f:
            f.write(csr)
        done = run(["openssl", "x509", "-req", "-inform", "DER", "-in", d + "/order.csr",
                    "-CA", d + "/ca.crt", "-CAkey", d + "/ca.key", "-days", str(self.days),
                    "-copy_extensions", "copy", "-set_serial", str(1000 + len(self.certs))])
        if done.returncode:
            raise ValueError(done.stderr.decode())
        with open(d + "/ca.crt", "rb") as f:
            chain = done.stdout + f.read()
        self.certs.append(chain)
        return chain
