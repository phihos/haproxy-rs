#!/usr/bin/env python3
"""A client which shuts its side right behind the request of an answer the proxy makes itself (cache hit, statistics
page, Lua service, Prometheus exporter), in the clear and over TLS, on a new connection:

    halfown.py BINARY [OPTION..]         run it for the reference and ours and diff; an OPTION is a `defaults` line

HOW is `fin` (the TCP side only), `notify` (close_notify only, over TLS) or `both`. The end goes in the same packet as
the request (`TCP_CORK`), or DELAY=ms behind it: sent just behind, which of the two is read first is chance. Each line says how much of the
answer came (all, part, none), how the connection ended and what was logged. Which of the two the proxy learns of first
can differ from run to run: run the reference against itself. Over HTTP/1.1; `hitsizes.py h2s` shows frames."""
import os, shutil, socket, ssl, subprocess, sys, tempfile, time

REF = os.environ.get("UPSTREAM", "/home/user/upstream/ref") + "/haproxy"


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


binary = os.path.abspath(sys.argv[1])
extra = "".join(f" {o}\n" for o in sys.argv[2:])
sizes = [100, 16200, 100000, 1000000]
d = tempfile.mkdtemp(prefix="halfown-")
for n in sizes:
    open(f"{d}/b{n}", "wb").write(b"x" * n)
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-days", "3", "-subj", "/CN=a", "-keyout", f"{d}/key", "-out", f"{d}/crt"], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
open(f"{d}/pem", "w").write(open(f"{d}/crt").read() + open(f"{d}/key").read())
open(f"{d}/s.lua", "w").write("""core.register_service("big", "http", function(applet)
  local n = tonumber(applet.path:match("/lua/(%d+)"))
  applet:set_status(200)
  applet:add_header("content-length", tostring(n))
  applet:start_response()
  applet:send(string.rep("x", n))
end)
""")
origin_port, plain, tls = port(), port(), port()
rules = "".join(f" http-request return status 200 hdr cache-control max-age=600 content-type text/plain file {d}/b{n}"
                f" if {{ path /{n} }}\n" for n in sizes)
open(f"{d}/origin.cfg", "w").write(
    f"global\n tune.bufsize 1100000\ndefaults\n mode http\n timeout client 10s\nfrontend o\n"
    f" bind 127.0.0.1:{origin_port}\n{rules}")
backends = "".join(f"backend some_backend_number_{i}\n server s1 127.0.0.1:1\n" for i in range(20))
open(f"{d}/cfg", "w").write(
    f"global\n log stdout format raw local0\n nbthread 1\n lua-load {d}/s.lua\ndefaults\n log global\n mode http\n"
    f" timeout client 10s\n timeout server 10s\n timeout connect 2s\n{extra}frontend f\n bind 127.0.0.1:{plain}\n"
    f" bind 127.0.0.1:{tls} ssl crt {d}/pem alpn http/1.1\n log-format \"%ST %ts %[capture.req.uri] %B\"\n"
    " declare capture request len 64\n http-request capture url id 0\n"
    " http-request use-service lua.big if { path_beg /lua/ }\n"
    " http-request use-service prometheus-exporter if { path /metrics }\n"
    " stats enable\n stats uri /stats\n default_backend be\nbackend be\n http-request cache-use c\n"
    f" http-response cache-store c\n server s 127.0.0.1:{origin_port}\n"
    f"cache c\n total-max-size 64\n max-object-size 1100000\n max-age 600\n{backends}")
origin = subprocess.Popen([REF, "-db", "-f", f"{d}/origin.cfg"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
proxy = subprocess.Popen([binary, "-db", "-f", f"{d}/cfg"], stdout=open(f"{d}/log", "w"), stderr=subprocess.DEVNULL)


def exchange(path, secure, how):
    """What came of the answer to a request behind which the client says no more."""
    s = socket.create_connection(("127.0.0.1", tls if secure else plain))
    s.settimeout(3)
    request = f"GET {path} HTTP/1.1\r\nhost: a\r\n\r\n".encode()
    got, end = bytearray(), "eof"
    try:
        if secure:
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            inward, outward = ssl.MemoryBIO(), ssl.MemoryBIO()
            engine = context.wrap_bio(inward, outward)
            while True:
                try:
                    engine.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    s.sendall(outward.read())
                    inward.write(s.recv(65536))
            # The end of the handshake goes by itself.
            s.sendall(outward.read())
            time.sleep(0.05)
            engine.write(request)
            if how in ("notify", "both"):
                try:
                    engine.unwrap()
                except ssl.SSLError:
                    pass
            request = outward.read()
        delay = float(os.environ.get("DELAY", 0)) / 1000
        if not delay:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
        s.sendall(request)
        time.sleep(delay)
        if how in ("fin", "both"):
            s.shutdown(socket.SHUT_WR)
        elif not delay:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
        notified = False
        while True:
            data = s.recv(65536)
            if not data:
                break
            if not secure:
                got += data
                continue
            inward.write(data)
            while not notified:
                try:
                    plaintext = engine.read(65536)
                except ssl.SSLWantReadError:
                    break
                except ssl.SSLZeroReturnError:
                    plaintext = b""
                except ssl.SSLError as e:
                    got += b""
                    end = "tls error"
                    plaintext = b""
                if not plaintext:
                    notified = True
                    break
                got += plaintext
        if secure:
            end += " after close_notify" if notified else " without close_notify"
    except socket.timeout:
        end = "open"
    except ConnectionResetError:
        end = "rst"
    finally:
        s.close()
    head, sep, body = bytes(got).partition(b"\r\n\r\n")
    if not sep:
        return f"none {end}"
    lower = head.lower()
    if b"transfer-encoding: chunked" in lower:
        whole = body.endswith(b"0\r\n\r\n")
    elif b"content-length:" in lower:
        whole = len(body) == int(lower.split(b"content-length:")[1].split(b"\r\n")[0])
    else:
        whole = True
    return f"{'all' if whole else 'part'} {head.split(b' ', 2)[1].decode()} {end}"


try:
    for t in (origin_port, plain, tls):
        for _ in range(500):
            try:
                socket.create_connection(("127.0.0.1", t)).close()
                break
            except OSError:
                time.sleep(0.02)
    for n in sizes:
        for _ in range(2):
            subprocess.run(["curl", "-s", "-o", "/dev/null", f"http://127.0.0.1:{plain}/{n}"], timeout=10)
    paths = [f"/{n}" for n in sizes] + [f"/lua/{n}" for n in sizes] + ["/stats", "/metrics"]
    seen = len(open(f"{d}/log").read().splitlines())
    for path in paths:
        for secure, how in ((False, "fin"), (True, "fin"), (True, "notify"), (True, "both")):
            answer = exchange(path, secure, how)
            time.sleep(0.1)
            lines = open(f"{d}/log").read().splitlines()
            logged = []
            for line in lines[seen:]:
                words = line.split()
                if len(words) == 4 and words[2].startswith("/"):
                    if path in ("/stats", "/metrics"):
                        words[3] = "some" if int(words[3]) else "0"
                    logged.append(f"{words[0]} {words[1]} B={words[3]}")
                else:
                    logged.append(" ".join(words[-4:]))
            seen = len(lines)
            print(f"{path:13} {'tls' if secure else 'tcp'} {how:6} {answer:45} log: {'; '.join(logged)}", flush=True)
finally:
    proxy.kill()
    origin.kill()
    proxy.wait()
    origin.wait()
    shutil.rmtree(d, ignore_errors=True)
