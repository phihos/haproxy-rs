#!/usr/bin/env python3
"""TLS to servers: the same requests through both proxies to scripted TLS servers.

    servers.py REFERENCE OURS [name-part ...]

The server answers with what it saw of the connection: its number, the server name, ALPN, the
client certificate, whether the session was resumed, and how many requests it has carried. Each case
is run on both and printed with "!!" where the answers, the statistics lines asked for or the log
lines differ. Needs `openssl`.
"""
import os, random, re, shutil, socket, ssl, subprocess, sys, tempfile, threading, time

D = tempfile.mkdtemp(prefix='tls-servers.') + '/'


def run(*args):
    subprocess.run(args, check=True, capture_output=True)


def pki():
    ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes']
    run('openssl', 'req', '-x509', *ec, '-keyout', D + 'ca.key', '-out', D + 'ca.crt', '-days', '30', '-subj', '/CN=Root')
    for name, san in (('server', 'DNS:a.example,DNS:b.example,DNS:*.w.example,DNS:127.0.0.1'), ('other', 'DNS:other.example'), ('client', 'DNS:client'), ('client2', 'DNS:client2')):
        open(D + name + '.ext', 'w').write('subjectAltName=%s\n' % san)
        run('openssl', 'req', *ec, '-keyout', D + name + '.key', '-out', D + name + '.csr', '-subj', '/CN=' + name)
        run('openssl', 'x509', '-req', '-in', D + name + '.csr', '-CA', D + 'ca.crt', '-CAkey', D + 'ca.key', '-CAcreateserial', '-days', '30', '-extfile', D + name + '.ext', '-out', D + name + '.crt')
        open(D + name + '.pem', 'wb').write(open(D + name + '.crt', 'rb').read() + open(D + name + '.key', 'rb').read())
    # Keys of other kinds, for the server and for the client.
    for name, key in (('rsa', ['rsa:2048']), ('rsa1024', ['rsa:1024']), ('p384', ['ec', '-pkeyopt', 'ec_paramgen_curve:P-384']), ('p521', ['ec', '-pkeyopt', 'ec_paramgen_curve:P-521']), ('ed25519', ['ed25519'])):
        open(D + name + '.ext', 'w').write('subjectAltName=DNS:a.example,DNS:%s\n' % name)
        run('openssl', 'req', '-newkey', *key, '-nodes', '-keyout', D + name + '.key', '-out', D + name + '.csr', '-subj', '/CN=' + name)
        run('openssl', 'x509', '-req', '-in', D + name + '.csr', '-CA', D + 'ca.crt', '-CAkey', D + 'ca.key', '-CAcreateserial', '-days', '30', '-extfile', D + name + '.ext', '-out', D + name + '.crt')
        open(D + name + '.pem', 'wb').write(open(D + name + '.crt', 'rb').read() + open(D + name + '.key', 'rb').read())


class Server:
    """kind: 'ok', 'other' (another name), 'ask' (wants a client certificate), 'need' (refuses without),
    'stall' (never answers the ClientHello), 'close' (closes), 'plain' (speaks HTTP), 'ticket' (sends
    more tickets while idle), '12' (TLS 1.2 only), '13' (1.3 only), '503' (answers that), 'drop'
    (closes on a request), 'stale' (answers one request of a connection, closes on the next), 'slow'
    (waits a second before the handshake). ':key' after it picks another certificate."""

    def __init__(self, kind='ok', alpn=None):
        self.kind, self.alpn, self.count, self.lock = kind, alpn, 0, threading.Lock()
        self.socket = socket.create_server(('127.0.0.1', 0), backlog=256)
        self.port = self.socket.getsockname()[1]
        self.context = self.make()
        threading.Thread(target=self.loop, daemon=True).start()

    def make(self):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        kind, _, key = self.kind.partition(':')
        c.set_ciphers('DEFAULT:@SECLEVEL=0')
        c.load_cert_chain(D + (key or ('other' if kind == 'other' else 'server')) + '.pem')
        if self.kind in ('ask', 'need'):
            c.verify_mode = ssl.CERT_REQUIRED if self.kind == 'need' else ssl.CERT_OPTIONAL
            c.load_verify_locations(D + 'ca.crt')
        if kind == '12':
            c.maximum_version = ssl.TLSVersion.TLSv1_2
        if kind == '13':
            c.minimum_version = ssl.TLSVersion.TLSv1_3
        if self.alpn:
            c.set_alpn_protocols(self.alpn)
        c.sni_callback = lambda s, name, _: setattr(s, 'sni', name)
        return c

    def loop(self):
        while True:
            conn, _ = self.socket.accept()
            with self.lock:
                self.count += 1
                number = self.count
            threading.Thread(target=self.serve, args=(conn, number), daemon=True).start()

    def serve(self, conn, number):
        conn.settimeout(20)
        kind = self.kind.partition(':')[0]
        try:
            if kind == 'stall':
                time.sleep(10)
                return
            if kind == 'close':
                conn.recv(100)
                return
            if kind == 'plain':
                conn.recv(100)
                conn.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n')
                return
            if kind == 'slow':
                time.sleep(1)
            proxy = b''
            if kind == 'proxy':
                proxy = conn.recv(16, socket.MSG_WAITALL)
                proxy += conn.recv(int.from_bytes(proxy[14:16], 'big'), socket.MSG_WAITALL)
            with self.context.wrap_socket(conn, server_side=True) as s:
                cert = s.getpeercert()
                who = dict(x[0] for x in cert['subject'])['commonName'] if cert else '-'
                seen = 'sni=%s alpn=%s cert=%s resumed=%d proxy=%d' % (getattr(s, 'sni', None), s.selected_alpn_protocol(), who, s.session_reused, len(proxy) > 0)
                requests, data = 0, b''
                while True:
                    while b'\r\n\r\n' not in data:
                        part = s.recv(4096)
                        if not part:
                            return
                        data += part
                    head, data = data.split(b'\r\n\r\n', 1)
                    requests += 1
                    if kind == 'drop' or kind == 'stale' and requests > 1:
                        return
                    if kind == '503':
                        s.sendall(b'HTTP/1.1 503 No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n')
                        return
                    close = b'/close' in head.split(b'\r\n')[0]
                    body = ('c%dr%d %s' % (number, requests, seen)).encode()
                    s.sendall(b'HTTP/1.1 200 OK\r\ncontent-length: %d\r\n%s\r\n%s' % (len(body), b'connection: close\r\n' if close else b'', body))
                    if close:
                        return
        except (ssl.SSLError, OSError) as e:
            pass


def free_port():
    while True:
        port = random.randrange(10000, 32000)
        with socket.socket() as h:
            try:
                h.bind(('127.0.0.1', port))
                return port
            except OSError:
                continue


def request(port, path='/', host='a.example', more=b'', expect=1, sock=None, timeout=8):
    s = sock or socket.create_connection(('127.0.0.1', port), timeout)
    s.sendall(b'GET %s HTTP/1.1\r\n%s%s\r\n' % (path.encode(), b'host: %s\r\n' % host.encode() if host else b'', more))
    data = b''
    try:
        while True:
            head, sep, body = data.partition(b'\r\n\r\n')
            if sep:
                length = re.search(rb'content-length: (\d+)', head, re.I)
                if length and len(body) >= int(length[1]):
                    break
            part = s.recv(4096)
            if not part:
                break
            data += part
    except OSError as e:
        data += type(e).__name__.encode()
    head, _, body = data.partition(b'\r\n\r\n')
    status = head.split(b' ')[1] if b' ' in head else head
    if not sock:
        s.close()
    return status.decode() + ('' if status != b'200' else ' ' + body.decode(errors='replace'))


def cli(path, command):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    s.sendall(command.encode() + b'\n')
    out = b''
    while True:
        part = s.recv(65536)
        if not part:
            return out.decode()
        out += part


HEAD = '''global
  nbthread 1
  stats socket {D}{tag}.sock level admin
  log stdout format raw local0
defaults
  mode http
  log global
  log-format "%f %b/%s %ST %tsc rc=%rc"
  timeout connect 1500ms
  timeout client 8s
  timeout server 8s
'''


CASES = []
CA = 'ssl verify required ca-file %sca.crt' % D


def define():
    def simple(name, opts, kind='ok', alpn=None, extra='', steps=None, mode='http'):
        CASES.append((name, kind, alpn, opts, extra, steps or [('/', 'a.example')], mode))

    simple('verify-none', 'ssl verify none')
    simple('verified', CA)
    simple('verified-12', CA, '12')
    simple('verified-13', CA, '13')
    simple('other-name', CA, 'other')
    simple('other-name-no-sni', CA + ' no-sni-auto verifyhost a.example', 'other')
    simple('verifyhost', CA + ' no-sni-auto verifyhost b.example')
    simple('verifyhost-wrong', CA + ' no-sni-auto verifyhost c.example')
    simple('sni-str', CA + ' sni str(x.w.example)')
    simple('sni-str-wrong', CA + ' sni str(c.example)')
    simple('sni-str-wrong-retries', CA + ' sni str(c.example)', extra='  retries 2\n')
    simple('sni-header', CA + ' sni req.hdr(x-name)', steps=[('/', 'a.example', b'x-name: b.example\r\n'), ('/', 'a.example', b'x-name: c.example\r\n'), ('/', 'a.example')])
    simple('sni-auto', CA, steps=[('/', 'a.example'), ('/', 'b.example:1234'), ('/', 'c.example'), ('/', ''), ('/', 'A.EXAMPLE')])
    simple('no-sni-auto', CA + ' no-sni-auto', steps=[('/', 'c.example')])
    simple('no-ca-in-store', 'ssl verify required ca-file %sother.crt' % D)
    simple('alpn-http11', CA + ' alpn http/1.1', alpn=['http/1.1'])
    simple('alpn-both', CA + ' alpn h2,http/1.1', alpn=['http/1.1'])
    simple('alpn-unknown', CA + ' alpn foo', alpn=['foo'])
    simple('alpn-mismatch', CA + ' alpn foo', alpn=['bar'])
    simple('no-alpn', CA, alpn=['http/1.1'])
    simple('client-cert', CA + ' crt %sclient.pem' % D, 'need')
    simple('client-cert-missing', CA, 'need')
    simple('client-cert-asked', CA, 'ask')
    simple('client-cert-offered', CA + ' crt %sclient.pem' % D, 'ask')
    simple('client-cert-not-asked', CA + ' crt %sclient.pem' % D)
    simple('stalled', CA, 'stall', extra='  retries 0\n')
    simple('stalled-retry', CA, 'stall', extra='  retries 1\n')
    simple('closed', CA, 'close', extra='  retries 1\n')
    simple('plain-server', CA, 'plain', extra='  retries 0\n')
    simple('send-proxy', CA + ' send-proxy-v2', 'proxy')
    simple('min-ver', CA + ' ssl-min-ver TLSv1.3', '12', extra='  retries 0\n')
    simple('max-ver', CA + ' ssl-max-ver TLSv1.2', '13', extra='  retries 0\n')
    simple('ciphers', CA + ' ciphers ECDHE-ECDSA-AES128-GCM-SHA256 ssl-max-ver TLSv1.2')
    simple('ciphersuites', CA + ' ciphersuites TLS_CHACHA20_POLY1305_SHA256', '13')
    simple('curves', CA + ' curves P-384')
    simple('level', CA + ' ciphers DEFAULT:@SECLEVEL=4', extra='  retries 0\n')
    simple('resume-12', CA + ' sni req.hdr(host)', '12', extra='  http-reuse never\n', steps=[('/', 'a.example')] * 3 + [('/', 'b.example'), ('/', 'a.example')])
    simple('resume-13', CA + ' sni req.hdr(host)', '13', extra='  http-reuse never\n', steps=[('/', 'a.example')] * 3 + [('/', 'b.example'), ('/', 'a.example')])
    simple('no-resume', CA + ' no-ssl-reuse', extra='  http-reuse never\n', steps=[('/', 'a.example')] * 2)
    simple('reuse-always', CA + ' sni req.hdr(host)', extra='  http-reuse always\n', steps=[('/', h) for h in ('a.example', 'a.example', 'b.example', 'a.example', 'b.example', 'x.w.example', 'a.example')])
    simple('reuse-safe', CA, extra='  http-reuse safe\n', steps=[('/', 'a.example'), ('/', 'a.example'), ('/', 'b.example'), ('/', 'a.example')])
    simple('reuse-pool-name', CA + ' sni req.hdr(host) pool-conn-name str(one)', extra='  http-reuse always\n', steps=[('/', 'a.example'), ('/', 'b.example')])
    simple('keep-alive', CA, steps=[('keep', [('/', 'a.example'), ('/', 'a.example'), ('/', 'b.example'), ('/', 'a.example')])])
    simple('close', CA, extra='  http-reuse always\n', steps=[('/close', 'a.example'), ('/', 'a.example')])
    for key in ('rsa', 'rsa1024', 'p384', 'p521', 'ed25519'):
        for version in ('12', '13'):
            simple('key-%s-%s' % (key, version), CA, version + ':' + key, extra='  retries 0\n')
            simple('key-%s-%s-none' % (key, version), 'ssl verify none', version + ':' + key, extra='  retries 0\n')
        simple('client-key-' + key, CA + ' crt %s%s.pem' % (D, key), 'need', extra='  retries 0\n')
    simple('sigalgs-rsa-only', CA + ' sigalgs rsa_pss_rsae_sha256', '13:rsa')
    simple('sigalgs-wrong', CA + ' sigalgs rsa_pss_rsae_sha256', extra='  retries 0\n')
    simple('client-sigalgs', CA + ' crt %srsa.pem client-sigalgs RSA+SHA256' % D, 'need')
    simple('curves-not-of-key', CA + ' curves X25519', '12', extra='  retries 0\n')
    simple('curves-not-of-key-13', CA + ' curves X25519', '13')
    simple('directory', 'ssl verify required ca-file %scadir' % D)
    simple('system-ca', 'ssl verify required ca-file @system-ca', extra='  retries 0\n')
    simple('crl', CA + ' crl-file %sca.crl' % D)
    simple('tcp', CA + ' sni str(a.example) alpn foo,h2', alpn=['h2'], mode='tcp')
    simple('tcp-no-sni', CA + ' verifyhost b.example', mode='tcp')
    simple('tcp-wrong', CA + ' sni str(c.example)', mode='tcp', extra='  retries 1\n')


def main():
    pki()
    os.mkdir(D + 'cadir')
    shutil.copy(D + 'ca.crt', D + 'cadir/ca.crt')
    open(D + 'index', 'w').close()
    open(D + 'ca.cnf', 'w').write('[ca]\ndefault_ca=d\n[d]\ndatabase=%sindex\ndefault_md=sha256\ndefault_crl_days=30\n' % D)
    run('openssl', 'ca', '-config', D + 'ca.cnf', '-gencrl', '-keyfile', D + 'ca.key', '-cert', D + 'ca.crt', '-out', D + 'ca.crl')
    define()
    reference, ours = sys.argv[1:3]
    wanted = sys.argv[3:]
    different = 0
    for name, kind, alpn, opts, extra, steps, mode in CASES:
        if wanted and not any(w in name for w in wanted):
            continue
        answers = {}
        for tag, binary in (('C', reference), ('ours', ours)):
            server = Server(kind, alpn)
            port = free_port()
            config = HEAD.format(D=D, tag=tag)
            config += 'listen p\n  bind 127.0.0.1:%d\n  mode %s\n%s  server s 127.0.0.1:%d %s\n' % (port, mode, extra, server.port, opts)
            open(D + tag + '.cfg', 'w').write(config)
            out = open(D + tag + '.log', 'w')
            h = subprocess.Popen([binary, '-db', '-f', D + tag + '.cfg'], stdout=out, stderr=subprocess.STDOUT)
            began = time.time()
            while time.time() - began < 20 and h.poll() is None and not os.path.exists(D + tag + '.sock'):
                time.sleep(0.05)
            time.sleep(0.3)
            got = []
            if h.poll() is None:
                for step in steps:
                    if step[0] == 'keep':
                        with socket.create_connection(('127.0.0.1', port), 8) as s:
                            got += [request(port, *x, sock=s) for x in step[1]]
                    else:
                        began = time.time()
                        r = request(port, *step)
                        took = time.time() - began
                        got.append(r + (' after %ds' % round(took) if took > 0.7 else ''))
                    time.sleep(0.15)
                time.sleep(0.2)
                got += stats(cli(D + tag + '.sock', 'show stat'))
                info = dict(l.split(': ', 1) for l in cli(D + tag + '.sock', 'show info').splitlines() if ': ' in l)
                got.append('info ' + ' '.join('%s=%s' % (k, info.get(k)) for k in ('CumSslConns', 'CurrSslConns')))
                h.terminate()
                h.wait()
            os.unlink(D + tag + '.sock') if os.path.exists(D + tag + '.sock') else None
            text = open(D + tag + '.log').read()
            got += ['log ' + l for l in text.splitlines() if l.startswith('p ')]
            if not got or 'ALERT' in text:
                got.append(re.sub(re.escape(D) + r'\S+', 'FILE', text)[-600:])
            answers[tag] = got
        same = answers['C'] == answers['ours']
        different += not same
        print(('ok ' if same else '!! ') + name)
        if not same or os.environ.get('SHOW'):
            for tag in answers:
                print('  ', tag)
                for line in answers[tag]:
                    print('     ', line)
        sys.stdout.flush()
    shutil.rmtree(D, ignore_errors=True)
    sys.exit(different > 0)


def stats(csv):
    rows = [l.split(',') for l in csv.splitlines() if l]
    head = rows[0]
    out = []
    for row in rows[1:]:
        r = dict(zip(head, row))
        if r.get('svname') in ('s', 'BACKEND'):
            out.append('stat %s ' % r['svname'] + ' '.join('%s=%s' % (k, r.get(k)) for k in ('stot', 'econ', 'wretr', 'connect', 'reuse', 'idle_conn_cur', 'safe_conn_cur')))
    return out


main()
