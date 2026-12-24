#!/usr/bin/env python3
"""Records what the reference haproxy says about fetches that need a body, a
server's response or the bytes of a TCP connection, for tests/exchange.rs.

    python3 -I exchange.py [--ref BINARY] [--out DIR]

Without options it rewrites exchange.tsv next to this script. A row is the kind
(req, res, tcp), the number of the message, the expression or the words of an
ACL (after `acl `), and the value. The messages are rows of their own.
"""
import argparse, os, socket, ssl, subprocess, tempfile, threading, time

F = '\x1e'

# request headers and body
REQUESTS = [
    (['Host: h.example', 'Cookie: $v=1; a = x ; b="y;z",a=2;c', 'Cookie: a=3; num=-12x; e=',
      'cookie: z=1, q="a,b" ; =v; n=1', 'Authorization: Basic dXNlcjpwYXNz', 'X-Empty:'],
     b'p=1&q=two&p=3&P=4&r=%20x+y&empty=&s&t=a;b'),
    (['Host: h.example', 'Cookie:', 'Cookie: a', 'Cookie: a=', 'Cookie:   sp =  v v  ;x="un;closed'], b''),
    (['Host: h', 'Cookie: num=99999999999; a="q\\"u;o"; a=last'], b'=1&=2&p&p=&p=5 6&q=\x01\x02'),
]
# response headers and body
RESPONSES = [
    (['Set-Cookie: a=1; Path=/; Expires=Thu, 01 Jan 2030 00:00:00 GMT', 'Set-Cookie: b="x,y"; c=2',
      'Set-Cookie: a=3, d=4', 'Set-Cookie:  num = 42 ; e=', 'X-Two: 1, 2'], b'resp body p=1'),
    (['Set-Cookie: $x=1; a=2', 'Set-Cookie: flag', 'Set-Cookie: =nameless', 'Set-Cookie: last=9'], b''),
]

NAMES = ['', 'a', 'b', 'c', 'num', 'z', 'q', 'e', 'n', 'sp', 'x', '$v', 'A', 'no', 'd', 'last', 'flag']


def request_cases():
    out = []
    for fetch in ['cook', 'req.cook', 'cookie', 'cook_val', 'req.cook_val', 'cook_cnt', 'req.cook_cnt']:
        for name in NAMES:
            out.append(f'{fetch}({name})' if name else fetch)
    out += ['req.cook_names', 'req.cook_names(;)', 'req.cook(a),length', 'cookie()']
    out += ['req.body,hex', 'req.body_len', 'req.body_size', 'req.body,length', 'req.hdrs,hex', 'req.hdrs_bin,hex']
    for args in ['', '(p)', '(P)', '(p,i)', '(P,I)', '(q)', '(r)', '(empty)', '(s)', '(t)', '(b)', '(no)']:
        out.append(f'req.body_param{args},hex')
    out += ['url32', 'base32', 'http_auth_type', 'http_auth_user', 'capture.req.method', 'capture.req.uri',
            'capture.req.ver', 'capture.req.hdr(0)', 'capture.req.hdr(1)', 'capture.req.hdr(7)',
            'str(abcdefghij),capture-req(1)', 'str(x),capture-req(9)', 'h2_enabled', 'quic_enabled',
            'master_id', 'unique-id']
    acls = ['cook(a) x', 'cook(a) 2', 'cook(a) 3', 'cook_beg(b) "y', 'cook_end(a) 3', 'cook_sub(z) 1',
            'cook_len(a) 1', 'cook_reg(a) ^x$', 'cook_dir(q) a', 'cook_dom(q) a', 'req.body_param(p) -m str 3',
            'req.body -m sub two', 'req.body_len gt 10', 'req.body_size eq 0', 'req.cook_cnt(a) gt 2']
    return out, acls


def response_cases():
    # first, before `set-header` adds to what they show
    out = ['res.hdrs,length']
    for fetch in ['res.cook', 'scook', 'cookie', 'res.cook_val', 'scook_val', 'res.cook_cnt', 'scook_cnt']:
        for name in NAMES:
            out.append(f'{fetch}({name})' if name else fetch)
    out += ['res.cook_names', 'res.cook_names(|)', 'res.body,hex', 'res.body_len', 'res.body_size', 'status', 'txn.status', 'server_status', 'res.ver',
            'capture.res.ver', 'capture.res.hdr(0)', 'str(abcdefghij),capture-res(0)', 'req.ver',
            'capture.req.ver', 'method', 'capture.req.method']
    acls = ['scook(a) 1', 'scook(a) 3', 'scook_beg(b) "x', 'scook_end(num) 2', 'scook_sub(d) 4', 'scook_cnt(a) 2',
            'res.body -m sub body', 'status 200', 'status 300:']
    return out, acls


def client_hello(name, alpn):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if alpn:
        context.set_alpn_protocols(alpn)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def distcc(tokens):
    out = b''
    for name, value, body in tokens:
        out += name + b'%08x' % value + body
    return out


RDP = b'\x03\x00\x00\x2a\x25\xe0\x00\x00\x00\x00\x00Cookie: mstshash=user1\r\n\x01\x00\x08\x00\x00\x00\x00\x00'


def tcp_messages():
    hello = client_hello('www.Example.org', ['h2', 'http/1.1'])
    plain = client_hello(None, None)
    return [
        hello, plain, RDP, hello[:60], hello[:3], b'\x80\x2e\x01\x03\x01\x00\x15\x00\x00\x00\x10' + bytes(37),
        distcc([(b'DIST', 1, b''), (b'ARGC', 2, b''), (b'ARGV', 2, b'cc'), (b'ARGV', 3, b'-c ')]),
        distcc([(b'DOTI', 100, b'short')]), b'\x00\x05hello\x00\x02world', b'ab', b'\x16\x03\x03\x00\x04\x02\x00\x00\x00',
        b'Cookie: not at the right place\r\n', b'\x03\x00\x00\x2a\x25\xe0\x00\x00\x00\x00\x00Cookie:  Msts=a b\r\n\r\n',
    ]


def tcp_cases():
    out = ['req.len', 'req_len', 'req.payload(0,0),length', 'req.payload(0,4),hex', 'req.payload(2,3),hex',
           'req.payload(100000,1),hex', 'req.payload(0,100000),hex', 'payload(1,2),hex', 'req.payload_lv(0,2),hex',
           'req.payload_lv(0,2,+0),hex', 'req.payload_lv(0,2,2),hex', 'req.payload_lv(0,2,+1),hex',
           'req.payload_lv(0,2,-1),hex', 'payload_lv(3,2),hex', 'req.rdp_cookie', 'rdp_cookie(mstshash)',
           'req.rdp_cookie(MSTSHASH)', 'req.rdp_cookie(msts)', 'req.rdp_cookie_cnt', 'rdp_cookie_cnt(no)',
           'req.ssl_hello_type', 'req_ssl_hello_type', 'req.ssl_sni', 'req_ssl_sni', 'req.ssl_ver', 'req_ssl_ver',
           'req.ssl_st_ext', 'req.ssl_ec_ext', 'req.ssl_cipherlist,hex', 'req.ssl_supported_groups,hex',
           'req.ssl_sigalgs,hex', 'req.ssl_keyshare_groups,hex', 'req.ssl_alpn', 'distcc_param(ARGV)',
           'distcc_param(ARGV,2)', 'distcc_body(ARGV),hex', 'distcc_body(ARGV,2),hex', 'distcc_param(DIST,1)',
           'distcc_body(DOTI),hex', 'distcc_param(NONE)']
    acls = ['payload(0,2) -m bin 1603', 'payload_lv(0,2) -m bin 68656c6c6f', 'req_rdp_cookie(mstshash) user1',
            'req_rdp_cookie_cnt(mstshash) 1', 'req_ssl_sni -i www.example.org', 'req_ssl_ver 3.3',
            'req_ssl_ver 3:3.1', 'req_ssl_ver 3.1:', 'req.ssl_ver :3.2', 'req.ssl_ver 3.3 3.4', 'req_len gt 10',
            'req.ssl_alpn http/1.1']
    out += ['acl(RDP_COOKIE)', 'acl(REQ_CONTENT)', 'acl(WAIT_END)']
    return out, acls


def quote(word):
    return "'" + word.replace("'", "'\\''") + "'"


def port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    number = s.getsockname()[1]
    s.close()
    return number


def serve(listener, answer):
    while True:
        conn, _ = listener.accept()
        data = b''
        while b'\r\n\r\n' not in data:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        conn.sendall(answer[0])
        conn.close()


class Reference:
    def __init__(self, binary, work):
        self.binary, self.work = binary, work
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(64)
        self.answer = [b'']
        threading.Thread(target=serve, args=(self.listener, self.answer), daemon=True).start()

    def run(self, config, talk):
        path = os.path.join(self.work, 'run.cfg')
        with open(path, 'w') as f:
            f.write(config)
        front = int(config.split('bind 127.0.0.1:')[1].split()[0])
        log = open(os.path.join(self.work, 'log'), 'w+b')
        p = subprocess.Popen([self.binary, '-db', '-f', path], stdout=log, stderr=subprocess.PIPE,
                             env={'PATH': '/usr/bin:/bin', 'TZ': 'UTC'})
        try:
            for _ in range(300):
                try:
                    s = socket.create_connection(('127.0.0.1', front), timeout=5)
                    break
                except OSError:
                    if p.poll() is not None:
                        raise SystemExit(p.stderr.read().decode('utf8', 'replace')[:3000])
                    time.sleep(0.02)
            return talk(s, log)
        finally:
            p.kill()
            p.wait()
            log.close()


def receive(s):
    data = b''
    while True:
        chunk = s.recv(65536)
        if not chunk:
            return data
        data += chunk


def rows_of(expressions, acls, start):
    """The `acl` lines of a batch and the formats whose values are wanted."""
    lines, formats = [], []
    for i, case in enumerate(expressions + ['acl ' + a for a in acls]):
        if case.startswith('acl '):
            words = case[4:].split(' ')
            words = [w if '"' not in w else "'" + w + "'" for w in words]
            lines.append(f' acl x{start + i} ' + ' '.join(words))
            formats.append((case, f'%[acl(x{start + i})]'))
        else:
            formats.append((case, f'%[{case}]'))
    return lines, formats


def chunks(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


def http_rows(ref, kind, number, cases):
    headers, body = REQUESTS[number] if kind == 'req' else REQUESTS[0]
    expressions, acls = cases
    lines, formats = rows_of(expressions, acls, 0)
    acl_lines = {f'x{i}': line for line in lines for i in [int(line.split()[1][1:])]}
    rows = []
    for batch in chunks(formats, 40):
        front = port()
        needed = [acl_lines[f[6:-2]] for _, f in batch if f.startswith('%[acl(x')]
        config = ['global', ' nbthread 1', 'defaults', ' mode http', ' timeout client 5s', ' timeout server 5s',
                  ' timeout connect 5s', 'frontend fe', f' bind 127.0.0.1:{front}', ' option http-buffer-request',
                  ' unique-id-format uid', ' declare capture request len 4', ' declare capture request len 6',
                  ' declare capture response len 5', ' http-request capture req.hdr(host) id 0'] + needed
        response_headers, response_body = RESPONSES[number] if kind == 'res' else ([], b'')
        ref.answer[0] = ('HTTP/1.1 200 OK\r\n' + ''.join(h + '\r\n' for h in response_headers) +
                         f'Content-Length: {len(response_body)}\r\nConnection: close\r\n\r\n').encode() + response_body
        if kind == 'req':
            # values are taken while the request is there and shown with the response
            config += [f' http-request set-var-fmt(txn.r{i}) {quote(fmt)}' for i, (_, fmt) in enumerate(batch)]
            config += [f' http-response set-header r{i} "%[var(txn.r{i})]"' for i in range(len(batch))]
        else:
            config.append(' http-response wait-for-body time 1s')
            config += [f' http-response set-header r{i} {quote(fmt)}' for i, (_, fmt) in enumerate(batch)]
        config += [' default_backend be', 'backend be', f' server s 127.0.0.1:{ref.listener.getsockname()[1]}']

        def talk(s, log):
            message = (f'POST /p/a?x=1 HTTP/1.1\r\n' + ''.join(h + '\r\n' for h in headers) +
                       f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode('latin1') + body
            s.sendall(message)
            return receive(s)

        answer = ref.run('\n'.join(config) + '\n', talk)
        head = answer.split(b'\r\n\r\n')[0].decode('latin1').split('\r\n')
        if ' 200 ' not in head[0]:
            raise SystemExit(f'bad answer {head} for {config}')
        got = dict(line.split(':', 1) for line in head[1:] if ':' in line)
        for i, (case, _) in enumerate(batch):
            rows.append((kind, str(number), case, got.get(f'r{i}', '').strip()))
    return rows


def tcp_rows(ref, number, message, cases):
    expressions, acls = cases
    lines, formats = rows_of(expressions, acls, 0)
    acl_lines = {f'x{i}': line for line in lines for i in [int(line.split()[1][1:])]}
    rows = []
    for batch in chunks(formats, 20):
        front = port()
        needed = [acl_lines[f[6:-2]] for _, f in batch if f.startswith('%[acl(x')]
        config = ['global', ' nbthread 1', ' log stdout len 65535 format raw local0', 'defaults', ' mode tcp',
                  ' timeout client 5s', ' timeout server 5s', ' timeout connect 5s', 'frontend fe',
                  f' bind 127.0.0.1:{front}', ' log global', ' tcp-request inspect-delay 100ms'] + needed
        config += [f' tcp-request content set-var-fmt(sess.r{i}) {quote(fmt)} if WAIT_END'
                   for i, (_, fmt) in enumerate(batch)]
        config.append(' log-format ' + quote('|'.join(f'%[var(sess.r{i}),hex]' for i in range(len(batch))) + '|E'))
        config.append(' tcp-request content reject')

        def talk(s, log):
            s.sendall(message)
            try:
                receive(s)
            except OSError:
                pass
            for _ in range(200):
                log.seek(0)
                text = log.read()
                if b'|E\n' in text:
                    return text.split(b'|E\n')[-2].split(b'\n')[-1].decode()
                time.sleep(0.02)
            raise SystemExit(f'no log for {config}')

        values = ref.run('\n'.join(config) + '\n', talk).split('|')
        for (case, _), value in zip(batch, values):
            rows.append(('tcp', str(number), case, bytes.fromhex(value.replace('-', '')).decode('latin1')))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ref', default='/home/user/upstream/ref/haproxy')
    parser.add_argument('--out', default=os.path.dirname(os.path.abspath(__file__)))
    args = parser.parse_args()
    rows = []
    with tempfile.TemporaryDirectory() as work:
        ref = Reference(args.ref, work)
        for number, (headers, body) in enumerate(REQUESTS):
            rows.append(('message', 'req', str(number), '\x1f'.join(headers), body.hex()))
            rows += http_rows(ref, 'req', number, request_cases())
        for number, (headers, body) in enumerate(RESPONSES):
            rows.append(('message', 'res', str(number), '\x1f'.join(headers), body.hex()))
            rows += http_rows(ref, 'res', number, response_cases())
        for number, message in enumerate(tcp_messages()):
            rows.append(('message', 'tcp', str(number), '', message.hex()))
            rows += tcp_rows(ref, number, message, tcp_cases())
    with open(os.path.join(args.out, 'exchange.tsv'), 'w', encoding='utf8') as f:
        for row in rows:
            f.write(F.join(row) + '\n')


if __name__ == '__main__':
    main()
