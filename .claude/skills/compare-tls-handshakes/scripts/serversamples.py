#!/usr/bin/env python3
"""What `ssl_bc_*`, `ssl_s_*` and `bc_err` say: the same requests through both proxies to scripted
servers, and the log lines of all of them compared.

    serversamples.py REFERENCE OURS [name-part ...]

Cases: connections refused, stalled, closed or garbled at each stage of the handshake, verification
and name failures, alerts, retries and redispatches onto another server, reused and resumed
connections, `mode tcp`, rules of the response. Lengths of random values differ (`%[..,length]`
stops at a zero byte) and are masked; session identifiers are compared by which are equal.
`SHOW=1` prints every case. Needs `openssl`.
"""
import os, re, signal, socket, ssl, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REF, OURS = (os.path.abspath(a) for a in sys.argv[1:3])
WANT = sys.argv[3:]
SHOW = bool(os.environ.get('SHOW'))
WORK = tempfile.mkdtemp(prefix='serversamples-')
P = WORK + '/pki'
os.mkdir(P)
subprocess.run(['sh', HERE + '/pki.sh', P], check=True)

NAMES = ['bc_err', 'bc_err_name', 'ssl_bc', 'ssl_bc_alg_keysize', 'ssl_bc_use_keysize', 'ssl_bc_alpn', 'ssl_bc_cipher',
         'ssl_bc_curve', 'ssl_bc_err', 'ssl_bc_err_str', 'ssl_bc_is_resumed', 'ssl_bc_npn', 'ssl_bc_protocol', 'ssl_bc_sni',
         'ssl_s_i_dn', 'ssl_s_key_alg', 'ssl_s_notafter', 'ssl_s_s_dn(CN)', 'ssl_s_sig_alg', 'ssl_s_version']
SIZES = ['ssl_s_der', 'ssl_s_chain_der', 'ssl_s_serial', 'ssl_s_sha1', 'ssl_bc_session_id', 'ssl_bc_client_random',
         'ssl_bc_server_random', 'ssl_bc_server_handshake_traffic_secret', 'ssl_bc_client_traffic_secret_0']
FORMAT = '%ST %tsc rc=%rc %b/%s ' + ' '.join(['%s=%%[%s]' % (n, n) for n in NAMES] + ['%s=%%[%s,length]' % (n, n) for n in SIZES]) \
    + ' sid=%[ssl_bc_session_id,sha1,hex]'


def free():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Server:
    """An HTTP server with TLS; `status` other than 200 is answered with `connection: close`."""

    def __init__(self, cert='default', version=None, alpn=('http/1.1',), client_ca=None, close=False, status=200):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain('%s/%s.pem' % (P, cert) if os.path.exists('%s/%s.pem' % (P, cert)) else '%s/%s.crt' % (P, cert),
                                 None if os.path.exists('%s/%s.pem' % (P, cert)) else '%s/%s.key' % (P, cert))
        if version:
            v = {'1.2': ssl.TLSVersion.TLSv1_2, '1.3': ssl.TLSVersion.TLSv1_3}[version]
            self.ctx.minimum_version = self.ctx.maximum_version = v
        if alpn:
            self.ctx.set_alpn_protocols(list(alpn))
        if client_ca:
            self.ctx.load_verify_locations('%s/%s' % (P, client_ca))
            self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.close, self.status = close or status != 200, status
        self.listen()

    def listen(self):
        self.s = socket.create_server(('127.0.0.1', 0), backlog=50)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            c, _ = self.s.accept()
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            t = self.ctx.wrap_socket(c, server_side=True)
            data = b''
            while True:
                while b'\r\n\r\n' not in data:
                    part = t.recv(65536)
                    if not part:
                        return
                    data += part
                data = data.split(b'\r\n\r\n', 1)[1]
                t.sendall(b'HTTP/1.1 %d X\r\ncontent-length: 0\r\n%s\r\n' % (self.status, b'connection: close\r\n' if self.close else b''))
                if self.close:
                    t.unwrap().close()
                    return
        except (OSError, ssl.SSLError):
            pass
        finally:
            c.close()


class Raw(Server):
    """A server which spoils the handshake in one way."""

    def __init__(self, kind):
        self.kind = kind
        self.listen()

    def one(self, c):
        if self.kind == 'stall':
            time.sleep(10)
            return
        hello = c.recv(10000)
        answer = {'plain': b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n', 'garbage': b'\x16\x03\x03\xff\xff' + b'x' * 100,
                  'alert': b'\x15\x03\x03\x00\x02\x02\x70', 'short': b'\x16\x03\x03\x00\x04\x02\x00\x00\x00'}.get(self.kind)
        if answer:
            c.sendall(answer)
            time.sleep(1)
        elif self.kind == 'midhello':
            # The server's flight without its end.
            context = Server().ctx
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            t = context.wrap_bio(incoming, outgoing, server_side=True)
            incoming.write(hello)
            try:
                t.do_handshake()
            except ssl.SSLWantReadError:
                pass
            out = outgoing.read()
            c.sendall(out[:-100])
            time.sleep(0.3)
        elif self.kind == 'reset':
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b'\x01\x00\x00\x00\x00\x00\x00\x00')
        c.close()


class Reset(Server):
    """A server which resets an established connection: after the request's head (`read`), with
    nothing of its body taken (`write`), or after part of a response (`answer`)."""

    def __init__(self, when, tls=True):
        self.when, self.tls = when, tls
        self.ctx = Server().ctx
        self.listen()

    def one(self, c):
        try:
            t = self.ctx.wrap_socket(c, server_side=True) if self.tls else c
            t.recv(100)
            time.sleep(0.2)
            if self.when == 'answer':
                t.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nxx')
                time.sleep(0.2)
            linger = b'\x01\x00\x00\x00\x00\x00\x00\x00'
            t.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            t.detach() if self.tls else None
        except (OSError, ssl.SSLError):
            pass
        finally:
            c.close()


def run(binary, servers, body=0, be='', fe='', reqs=1, clients=1, mode='http', glob='', abort=None, defaults='retries 0'):
    port = free()
    config = '%s/%d.cfg' % (WORK, port)
    open(config, 'w').write('''global
    log stdout format raw local0
    tune.ssl.keylog on
    nbthread 1
%s
defaults
    mode %s
    timeout client 5s
    timeout server 5s
    timeout connect 1s
    %s
    log global
frontend fe
    bind 127.0.0.1:%d
    log-format "L %s"
%s
    default_backend be
backend be
%s
''' % (glob, mode, defaults, port, FORMAT, fe, be) + ''.join('    server s%d 127.0.0.1:%d %s\n' % (i + 1, s, o) for i, (s, o) in enumerate(servers)))
    out = open(config + '.log', 'wb')
    p = subprocess.Popen([binary, '-db', '-f', config], stdout=out, stderr=out)
    time.sleep(0.4)
    answers = []
    try:
        for _ in range(clients):
            c = socket.create_connection(('127.0.0.1', port), 8)
            if abort:
                c.sendall(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n')
                time.sleep(abort)
            elif body:
                c.sendall(b'POST / HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n' % (body * 1000) + b'x' * 1000)
                for _ in range(body - 1):
                    time.sleep(0.05)
                    c.sendall(b'x' * 1000)
                c.settimeout(3)
                answers.append(c.recv(1000)[:12])
            elif mode == 'tcp':
                c.sendall(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n')
                c.settimeout(3)
                answers.append(c.recv(1000)[:200])
            else:
                for _ in range(reqs):
                    c.sendall(b'GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n')
                    answers.append(re.sub(rb'(?i)date:[^\r]*', b'', c.recv(65536)))
                    time.sleep(0.05)
            c.close()
            time.sleep(0.1)
    except OSError as e:
        answers.append(type(e).__name__)
    time.sleep(1.5 if abort else 0.3)
    p.send_signal(signal.SIGUSR1)
    try:
        p.wait(3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    text = open(config + '.log', 'rb').read().decode('latin1').split('\n')
    ids = {}
    lines = [re.sub(r'(client_random|server_random|session_id)=\d+', r'\1=R', line) for line in text if line.startswith('L ')]
    lines = [re.sub(r'sid=(\w+)', lambda m: 'sid=#%d' % ids.setdefault(m[1], len(ids)), line) for line in lines]
    return lines, answers, [line[:300] for line in text if 'ALERT' in line]


different = []


def case(name, servers, **options):
    if WANT and not any(w in name for w in WANT):
        return
    results = [run(binary, servers(), **options) for binary in (REF, OURS)]
    same = results[0] == results[1]
    if not same:
        different.append(name)
    print('ok' if same else '!!', name, flush=True)
    if SHOW or not same:
        for tag, (lines, answers, alerts) in zip(('C', 'ours'), results):
            print('  ', tag)
            for line in lines + alerts:
                print('     ', line)
            if results[0][1] != results[1][1]:
                print('     ', str(answers)[:1000])


dead = free()
V = 'ssl verify none sni str(www.example.com)'
UNTRUSTED = 'ssl verify required ca-file %s/other.crt sni str(www.example.com)' % P
NAMED = 'ssl verify required ca-file %s/ca.crt sni str(%%s)' % P
main = Server()


def one(server, options=V):
    return lambda: [(server.port if server else dead, options)]


case('refused', one(None))
case('refused-retry', one(None), defaults='retries 1')
for kind in ('stall', 'close', 'midhello', 'plain', 'garbage', 'alert', 'short', 'reset'):
    case(kind, one(Raw(kind)))
case('tcp-stall', one(Raw('stall')), mode='tcp')
case('abort-stall', one(Raw('stall')), abort=0.3, be='    option abortonclose')
case('verify-fail', one(main, UNTRUSTED))
case('verify-fail-12', one(Server(version='1.2'), UNTRUSTED))
case('wrong-sni', one(main, NAMED % 'nope.test'), defaults='retries 2')
case('wrong-verifyhost', one(main, 'ssl verify required ca-file %s/ca.crt verifyhost nope.test no-sni-auto' % P))
case('verified', one(Server(cert='www'), NAMED % 'www.example.com'))
case('client-cert-given', one(Server(client_ca='ca.crt'), V + ' crt %s/client.pem' % P))
case('client-cert-missing-12', one(Server(client_ca='ca.crt', version='1.2')))
case('alert-version', one(Server(version='1.2'), V + ' ssl-min-ver TLSv1.3'))
case('alpn-mismatch', one(Server(alpn=('foo',)), V + ' alpn bar'))
case('no-sni', one(main, 'ssl verify none no-sni-auto'))
case('maxsslconn', one(main), glob='    maxsslconn 1')
case('send-proxy', one(main, V + ' send-proxy'))
REDISPATCH = '    balance roundrobin\n    option redispatch 1'
case('retry-to-good', lambda: [(main.port, UNTRUSTED), (main.port, V)], be=REDISPATCH, defaults='retries 2')
case('retry-to-refused', lambda: [(main.port, UNTRUSTED), (dead, V)], be=REDISPATCH, defaults='retries 1')
case('retry-to-plain', lambda: [(main.port, UNTRUSTED), (Server().port, '')], be=REDISPATCH, defaults='retries 1')
case('retry-refused-to-good', lambda: [(dead, V), (main.port, V)], be=REDISPATCH, defaults='retries 1')
for name, second in (('good', lambda: (Server().port, V)), ('refused', lambda: (dead, V)), ('plain', lambda: (Server(close=True).port, ''))):
    case('l7-503-to-' + name, lambda: [(Server(status=503).port, V), second()], be=REDISPATCH + '\n    retry-on 503', defaults='retries 1')
case('return', one(main), be='    http-request return status 200 if TRUE')
case('plain-server', lambda: [(Server().port, '')], reqs=2)
case('plain-tcp', lambda: [(Server().port, '')], mode='tcp')
for mode, when in (('http', 'read'), ('http', 'answer'), ('tcp', 'read'), ('tcp', 'answer')):
    for tls in (True, False):
        name = '%s-reset-%s%s' % (mode, when, '-tls' if tls else '')
        case(name, lambda: [(Reset(when, tls).port, V if tls else '')], mode=mode)
for mode in ('http', 'tcp'):
    case(mode + '-reset-upload', lambda: [(Reset('read').port, V)], mode=mode, body=12)
    case(mode + '-reset-upload-plain', lambda: [(Reset('read', False).port, '')], mode=mode, body=12)
case('response-rules', one(main), be='    http-response set-header x-bc "%[ssl_bc]/%[ssl_bc_sni]/%[bc_err]/%[ssl_s_s_dn]"', reqs=3)
case('after-response-503', one(None), be='    http-after-response set-header x-bc "%[ssl_bc]/%[ssl_bc_sni]/%[bc_err]"')
case('keylog-off', one(main), glob='    tune.ssl.keylog off')
case('reuse-always', one(main), be='    http-reuse always', reqs=2, clients=3)
for version in ('1.2', '1.3'):
    case('reuse-never-' + version, one(Server(version=version)), be='    http-reuse never', reqs=3)
    case('resume-' + version, one(Server(version=version, close=True)), reqs=4)
case('resume-12-no-tickets', one(Server(version='1.2', close=True), V + ' no-tls-tickets'), reqs=4)
case('resume-12-no-reuse', one(Server(version='1.2', close=True), V + ' no-ssl-reuse'), reqs=3)
case('logasap', one(main), fe='    option logasap')
case('tcp', one(main), mode='tcp')
case('tcp-verify-fail', one(main, UNTRUSTED), mode='tcp')
case('tcp-refused', one(None), mode='tcp', defaults='retries 1')
print('different:', different)
