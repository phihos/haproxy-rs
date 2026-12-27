#!/usr/bin/env python3
"""tlsns.py <reference haproxy> <our haproxy> [-v]

A name server reached over TLS (`nameserver ... tcp@ ssl`), and what becomes of
the server which is resolved through it: what each side saw of the handshake
(SNI, ALPN, version, client certificate), whether the queries arrived, the
address, and what `-c` and a start say. Needs openssl. Prints what differs."""
import atexit, os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns
from run import Proxy

BINARIES = [os.path.abspath(a) for a in sys.argv[1:3]]
WORK = tempfile.mkdtemp(prefix='tlsns.')
atexit.register(shutil.rmtree, WORK, True)


def certificate(name, subject):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                    '-keyout', f'{WORK}/{name}.key', '-out', f'{WORK}/{name}.crt', '-subj',
                    f'/CN={subject}', '-addext', f'subjectAltName=DNS:{subject}'],
                   check=True, capture_output=True)
    pem = open(f'{WORK}/{name}.crt').read() + open(f'{WORK}/{name}.key').read()
    open(f'{WORK}/{name}.pem', 'w').write(pem)


certificate('ns', 'dns.example')
certificate('client', 'client.example')


class NameServer:
    def __init__(self, ask):
        self.seen = set()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(f'{WORK}/ns.pem')
        self.context.set_alpn_protocols(['dot', 'h2'])
        self.context.sni_callback = lambda s, name, c: self.seen.add(f'sni={name}')
        if ask:
            self.context.verify_mode = ssl.CERT_OPTIONAL
            self.context.load_verify_locations(f'{WORK}/client.crt')
        self.listen = socket.socket()
        self.listen.bind(('127.0.0.1', 0))
        self.listen.listen(64)
        self.port = self.listen.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection = self.listen.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.serve, args=(connection,), daemon=True).start()

    def serve(self, plain):
        try:
            plain.settimeout(5)
            self.seen.add(f'from={plain.getpeername()[0]}')
            first = plain.recv(1, socket.MSG_PEEK)
            if first == b'\x04':
                self.seen.add(f'socks4={plain.recv(64)[:8].hex()}'.replace(f'{self.port:04x}', 'PORT'))
                plain.sendall(b'\x00\x5a' + bytes(6))
                first = plain.recv(1, socket.MSG_PEEK)
            # A PROXY header comes before the hello.
            if first in (b'P', b'\r'):
                head = plain.recv(64, socket.MSG_PEEK)
                length = head.index(b'\n') + 1 if first == b'P' else 16 + struct.unpack('>H', head[14:16])[0]
                self.seen.add(f'header={plain.recv(length).hex()}')
                first = plain.recv(1, socket.MSG_PEEK)
            if first and first != b'\x16':
                self.seen.add('not TLS')
                self.answer(plain)
                return
            s = self.context.wrap_socket(plain, server_side=True)
            self.seen.add(f'alpn={s.selected_alpn_protocol()} {s.version()} '
                          f'cert={bool(s.getpeercert())}')
            self.answer(s)
        except (OSError, ssl.SSLError) as e:
            self.seen.add('handshake failed' if isinstance(e, ssl.SSLError) else 'closed')

    def answer(self, s):
        try:
            held = b''
            while chunk := s.recv(4096):
                held += chunk
                while len(held) >= 2 and len(held) >= 2 + struct.unpack('>H', held[:2])[0]:
                    n = struct.unpack('>H', held[:2])[0]
                    query = dns.Query(held[2:2 + n])
                    held = held[2 + n:]
                    self.seen.add('query')
                    answers = [dns.a(query.name, '10.1.2.3')] if query.kind == dns.A else []
                    out = dns.reply(query, answers)
                    s.sendall(struct.pack('>H', len(out)) + out)
        except OSError:
            self.seen.add('closed')


def clean(text):
    text = text.replace(WORK, 'DIR')
    text = re.sub(r' *\(\d+\) :', ' :', text)
    return ''.join(l + '\n' for l in text.splitlines()
                   if 'NOTICE' not in l and 'root user' not in l)


def run(binary, line, ask, glob, count):
    ns = NameServer(ask)
    config = (f'global\n stats socket @cli@ level admin\n{glob}defaults\n timeout connect 1s\n'
              ' timeout client 1s\n timeout server 1s\nresolvers r\n'
              f' nameserver n tcp@127.0.0.1:{ns.port} {line.replace("@port@", str(ns.port))}\n'
              ' timeout resolve 100ms\n timeout retry 100ms\n hold valid 100ms\n'
              'backend b\n server s x.example:80 resolvers r init-addr none resolve-prefer ipv4\n')
    config = config.replace('@dir@', WORK)
    directory = f'{WORK}/{count}-{BINARIES.index(binary)}'
    proxy = Proxy(binary, directory, config)
    time.sleep(1.5)
    state = proxy.cli('show servers state b')
    address = ' '.join(w for w in state.split() if w == '10.1.2.3')
    proxy.stop()
    check = subprocess.run([binary, '-c', '-f', directory + '/haproxy.cfg'], capture_output=True,
                           timeout=10)
    # The closing of a session is a matter of time.
    seen = sorted(ns.seen - {'closed'})
    ns.listen.close()
    start = clean(proxy.errors())
    return (f'seen {seen}\naddress {address}\nexit {proxy.process.returncode}\n'
            f'start:\n{start}-c {check.returncode}:\n{clean(check.stdout.decode() + check.stderr.decode())}')


CASES = [
    ('none', 'ssl verify none'),
    ('ca', 'ssl verify required ca-file @dir@/ns.crt'),
    ('wrong-ca', 'ssl verify required ca-file @dir@/client.crt'),
    ('sni', 'ssl verify required ca-file @dir@/ns.crt sni str(dns.example)'),
    ('wrong-sni', 'ssl verify required ca-file @dir@/ns.crt sni str(other.example)'),
    ('verifyhost', 'ssl verify required ca-file @dir@/ns.crt verifyhost other.example'),
    ('alpn', 'ssl verify none alpn dot'),
    ('crt', 'ssl verify none crt @dir@/client.pem'),
    ('max-ver', 'ssl verify none ssl-max-ver TLSv1.2'),
    ('plain', ''),
    ('send-proxy', 'send-proxy'),
    ('send-proxy-v2', 'send-proxy-v2'),
    ('send-proxy-v2-ssl', 'send-proxy-v2-ssl-cn ssl verify none'),
    ('source', 'source 127.0.0.2'),
    ('source-ssl', 'source 127.0.0.3 ssl verify none'),
    ('socks4', 'socks4 127.0.0.1:@port@'),
    ('socks4-ssl', 'socks4 127.0.0.1:@port@ ssl verify none'),
    # What stops a start and `-c` does not see.
    ('no-ca', 'ssl'),
    ('no-ca-required', 'ssl verify required'),
    ('ciphers', 'ssl verify none ciphers zzz'),
    ('suites', 'ssl verify none ciphersuites zzz'),
    ('curves', 'ssl verify none curves zzz'),
    ('sigalgs', 'ssl verify none sigalgs zzz'),
    ('client-sigalgs', 'ssl verify none client-sigalgs zzz'),
    ('crt-missing', 'ssl verify none crt @dir@/nowhere'),
    ('versions', 'ssl verify none no-tlsv12 no-tlsv13 no-tlsv11 no-tlsv10 no-sslv3'),
    ('two-servers', 'ssl\n nameserver m tcp@127.0.0.1:1 ssl ciphers zzz verify none'),
]

failed = 0
for count, (name, line) in enumerate(CASES):
    results = [run(b, line, name == 'crt', '', count) for b in BINARIES]
    same = results[0] == results[1]
    failed += not same
    print('same' if same else 'DIFFERS', name)
    if not same or '-v' in sys.argv:
        for side, result in zip(('ref', 'ours'), results):
            print(f'--- {side}\n{result}')
print(f'{failed} of {len(CASES)} differ')
