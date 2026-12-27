#!/usr/bin/env python3
"""nsline.py <reference haproxy> <our haproxy> [case-name ...] [-v] [--add 'words']

What each server keyword of a `nameserver tcp@` line does: the bytes a name
server sees first (PROXY header, ClientHello), the sessions it resumes, and the
system calls made on the connecting socket (strace). A side whose start refuses
the line by name counts as `refused`, not as a difference. --add runs one case
of the given words; --random N --seed S runs N lines of several keywords."""
import atexit, os, re, shutil, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns

args = sys.argv[1:]
VERBOSE = '-v' in args
args = [a for a in args if a != '-v']
ADD = None


def number(name):
    if name not in args:
        return 0
    at = args.index(name)
    value = int(args[at + 1])
    del args[at:at + 2]
    return value


RANDOM, SEED = number('--random'), number('--seed')
if '--add' in args:
    at = args.index('--add')
    ADD = args[at + 1]
    del args[at:at + 2]
BINARIES = [os.path.abspath(a) for a in args[:2]]
ONLY = args[2:]
WORK = tempfile.mkdtemp(prefix='nsline.')
atexit.register(shutil.rmtree, WORK, True)


def certificate(name, subject):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                    '-keyout', f'{WORK}/{name}.key', '-out', f'{WORK}/{name}.crt', '-subj',
                    f'/CN={subject}', '-addext', f'subjectAltName=DNS:{subject}'],
                   check=True, capture_output=True)
    pem = open(f'{WORK}/{name}.crt').read() + open(f'{WORK}/{name}.key').read()
    open(f'{WORK}/{name}.pem', 'w').write(pem)


certificate('ns', 'dns.example')


def revoked():
    """A CA with two certificates of the name server's name, one revoked, and
    its list."""
    def openssl(*words):
        subprocess.run(['openssl', *words], check=True, capture_output=True, cwd=WORK)
    open(f'{WORK}/ca.cnf', 'w').write(
        '[ca]\ndefault_ca=c\n[c]\ndatabase=index\nserial=serial\nnew_certs_dir=.\n'
        'default_md=sha256\ndefault_days=2\ndefault_crl_days=2\npolicy=p\n'
        'copy_extensions=copy\nunique_subject=no\n[p]\ncommonName=supplied\n')
    open(f'{WORK}/index', 'w').close()
    open(f'{WORK}/serial', 'w').write('1000\n')
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-keyout', 'ca.key',
            '-out', 'ca.crt', '-subj', '/CN=test ca', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    for name in ('good', 'bad'):
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'{name}.key', '-out',
                f'{name}.csr', '-subj', '/CN=dns.example', '-addext',
                'subjectAltName=DNS:dns.example')
        openssl('ca', '-batch', '-notext', '-config', 'ca.cnf', '-cert', 'ca.crt', '-keyfile',
                'ca.key', '-in', f'{name}.csr', '-out', f'{name}.crt')
        pem = open(f'{WORK}/{name}.crt').read() + open(f'{WORK}/{name}.key').read()
        open(f'{WORK}/{name}.pem', 'w').write(pem)
    openssl('ca', '-config', 'ca.cnf', '-cert', 'ca.crt', '-keyfile', 'ca.key', '-revoke',
            'bad.crt')
    openssl('ca', '-config', 'ca.cnf', '-cert', 'ca.crt', '-keyfile', 'ca.key', '-gencrl', '-out',
            'crl.pem')


revoked()
certificate('client', 'client.example')


def proxy_header(data):
    """The header's length and a readable form of it."""
    if data.startswith(b'PROXY '):
        end = data.index(b'\r\n') + 2
        return end, re.sub(rb' \d+ \d+\r', b' S D\r', data[:end]).decode('latin1').strip()
    command, family, length = data[12], data[13], struct.unpack('>H', data[14:16])[0]
    body = data[16:16 + length]
    skip = {0x11: 12, 0x21: 36, 0x31: 216}.get(family, 0)
    ends = f' {socket.inet_ntoa(body[0:4])}>{socket.inet_ntoa(body[4:8])}' if family == 0x11 else ""
    tlvs, at = [], skip
    while at + 3 <= len(body):
        kind, n = body[at], struct.unpack('>H', body[at + 1:at + 3])[0]
        value = body[at + 3:at + 3 + n]
        if kind == 3:
            value = b'crc'
        tlvs.append(f'{kind:02x}={value.hex()}')
        at += 3 + n
    return 16 + length, f'v2 cmd={command:02x} family={family:02x}{ends} {" ".join(tlvs)}'


def masked(header):
    """The ports and addresses of a header as S and D."""
    return re.sub(r'(family=(?:11|12) )', r'\1addresses ', header)


def client_hello(data):
    """What a ClientHello asks for, without what every library does its way."""
    at = 5 + 4 + 2 + 32
    at += 1 + data[at]
    at += 2 + struct.unpack('>H', data[at:at + 2])[0]
    at += 1 + data[at]
    end = at + 2 + struct.unpack('>H', data[at:at + 2])[0]
    at += 2
    out = []
    while at < end:
        kind, n = struct.unpack('>HH', data[at:at + 4])
        value = data[at + 4:at + 4 + n]
        at += 4 + n
        if kind == 0:
            out.append(f'sni={value[5:].decode("latin1")}')
        elif kind == 16:
            out.append(f'alpn={value[2:]!r}')
        elif kind == 43:
            # OpenSSL sends none where the newest it offers is TLS 1.2.
            if value[1:] != bytes((3, 3)):
                out.append(f'versions={value[1:].hex()}')
        elif kind == 42:
            out.append('early_data')
    return ' '.join(sorted(out))


class NameServer:
    def __init__(self, ask, early, certificate):
        self.seen, self.order, self.connections = [], [], 0
        self.lock = threading.Lock()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(f'{WORK}/{certificate}.pem')
        self.context.set_alpn_protocols(['dot', 'h2', 'http/1.1'])
        if ask:
            self.context.verify_mode = ssl.CERT_OPTIONAL
            self.context.load_verify_locations(f'{WORK}/client.crt')
        self.listen = socket.socket()
        self.listen.bind(('127.0.0.1', 0))
        self.listen.listen(64)
        self.port = self.listen.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def note(self, *what):
        with self.lock:
            for w in what:
                if w not in self.seen:
                    self.seen.append(w)

    def accept(self):
        while True:
            try:
                connection = self.listen.accept()[0]
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.serve, args=(connection, self.connections), daemon=True).start()

    def serve(self, plain, number):
        try:
            plain.settimeout(4)
            self.note(f'from={plain.getpeername()[0]}')
            first = plain.recv(1, socket.MSG_PEEK)
            if first == b'\x04':
                self.note('socks4')
                plain.recv(64)
                plain.sendall(b'\x00\x5a' + bytes(6))
                first = plain.recv(1, socket.MSG_PEEK)
            if first in (b'P', b'\r'):
                length, shown = proxy_header(plain.recv(1024, socket.MSG_PEEK))
                plain.recv(length)
                self.note(f'header {shown}')
                first = plain.recv(1, socket.MSG_PEEK)
            if first != b'\x16':
                if first:
                    self.note('plain')
                    self.answer(plain, number)
                return
            self.note('hello ' + client_hello(plain.recv(4096, socket.MSG_PEEK)))
            s = self.context.wrap_socket(plain, server_side=True)
            self.note(f'tls {s.version()} cert={bool(s.getpeercert())}')
            if number > 1:
                self.note(f'reused={s.session_reused}')
            self.answer(s, number)
        except ssl.SSLError:
            self.note('handshake failed')
        except (OSError, IndexError):
            self.note('closed early')
        finally:
            try:
                plain.close()
            except OSError:
                pass

    def answer(self, s, number):
        held, answered = b'', 0
        while chunk := s.recv(4096):
            held += chunk
            while len(held) >= 2 and len(held) >= 2 + struct.unpack('>H', held[:2])[0]:
                n = struct.unpack('>H', held[:2])[0]
                query = dns.Query(held[2:2 + n])
                held = held[2 + n:]
                self.note('query')
                answers = [dns.a(query.name, '10.1.2.3')] if query.kind == dns.A else []
                out = dns.reply(query, answers)
                s.sendall(struct.pack('>H', len(out)) + out)
                answered += 1
            # The first session ends, so that there is a second one.
            if number == 1 and answered >= 3:
                time.sleep(0.05)
                return


def clean(text):
    text = re.sub(re.escape(WORK) + r'/\d+-\d+', 'DIR/case', text).replace(WORK, 'DIR')
    text = re.sub(r' *\(\d+\) :', ' :', text)
    return ''.join(l + '\n' for l in text.splitlines()
                   if 'NOTICE' not in l and 'root user' not in l)


def calls(trace, port):
    """The calls on the socket of the first connection to the name server."""
    lines = [l for l in open(trace, errors='replace').read().splitlines()]
    want = f'sin_port=htons({port})'
    for i, line in enumerate(lines):
        m = re.match(r'(\d+) +(connect|sendto)\((\d+),', line)
        if m and want in line:
            thread, fd = m.group(1), m.group(3)
            break
    else:
        return []
    out = []
    j = i
    while j >= 0:
        m = re.match(rf'{thread} +(\w+)\((.*)', lines[j])
        if m and m.group(1) == 'socket' and lines[j].rstrip().endswith(f'= {fd}'):
            break
        j -= 1
    for line in lines[max(j, 0):i + 1]:
        m = re.match(rf'{thread} +(setsockopt|bind|connect|sendto)\({fd}, (.*)', line)
        if m:
            text = re.sub(r'htons\(\d+\)', 'htons(N)', m.group(2))
            text = re.sub(r'TCP_MD5SIG, "[^"]*"', 'TCP_MD5SIG, "key"', text)
            if m.group(1) == 'sendto':
                text = 'MSG_FASTOPEN' if 'FASTOPEN' in text else 'data'
                if text == 'data':
                    continue
            if m.group(1) == 'connect':
                text = ''
            out.append(f'{m.group(1)} {text.split(") = ")[0]}')
        elif re.match(rf'{thread} +setns\(', line):
            out.append('setns')
    out = sorted(out)
    if j >= 0 and 'socket(' in lines[j]:
        family = lines[j].split('socket(')[1].split(',')[0]
        out.insert(0, f'socket {family}')
    return out


def run(binary, case, count, side):
    name, line, glob = case
    served = name.split('@')[1] if '@' in name else 'ns'
    ns = NameServer(name == 'crt' or 'client.pem' in line, 'allow-0rtt' in line, served)
    directory = f"{WORK}/{count}-{side}"
    os.makedirs(directory)
    line = line.replace('@port@', str(ns.port)).replace('@dir@', WORK)
    config = (f'global\n stats socket {directory}/cli.sock level admin\n expose-experimental-directives\n'
              f' presetenv NSNAME dns.example\n set-var proc.name str(dns.example)\n{glob}'
              'defaults\n timeout connect 1s\n timeout client 1s\n timeout server 1s\nresolvers r\n'
              f' nameserver n tcp@127.0.0.1:{ns.port} {line}\n'
              ' timeout resolve 100ms\n timeout retry 100ms\n hold valid 100ms\n'
              'backend b\n server s x.example:80 resolvers r init-addr none resolve-prefer ipv4\n')
    path = f'{directory}/haproxy.cfg'
    open(path, 'w').write(config)
    check = subprocess.run(['timeout', '10', binary, '-c', '-f', path], capture_output=True)
    said = f'-c {check.returncode}:\n{clean(check.stdout.decode("latin1") + check.stderr.decode("latin1"))}'
    trace = f'{directory}/trace'
    errors = open(f'{directory}/stderr', 'w')
    tracer = subprocess.Popen(['strace', '-f', '-e', 'trace=socket,setsockopt,bind,connect,sendto,setns',
                               '-o', trace, binary, '-db', '-f', path],
                              stdout=errors, stderr=errors, start_new_session=True)
    deadline = time.time() + 1.6
    while time.time() < deadline and tracer.poll() is None:
        time.sleep(0.02)
    exit = tracer.poll()
    if exit is None:
        os.killpg(tracer.pid, signal.SIGTERM)
        try:
            tracer.wait(5)
        except subprocess.TimeoutExpired:
            os.killpg(tracer.pid, signal.SIGKILL)
            tracer.wait()
    ns.listen.close()
    start = clean(open(f'{directory}/stderr', errors='replace').read())
    refused = 'is not served yet by this implementation' in start or 'cannot serve server' in start
    return refused, (f'start exit={exit}:\n{start}{said}seen {sorted(ns.seen)}\n'
                     f'calls {calls(trace, ns.port)}\n')


V = 'ssl verify none'
CA = 'ssl verify required ca-file @dir@/ns.crt'
CASES = [(n, l, '') for n, l in [
    ('plain', ''), ('tls', V), ('check', 'check'), ('check-inter', f'check inter 100 {V}'),
    ('agent', 'agent-check agent-port @port@ agent-inter 100'), ('disabled', 'disabled'),
    ('backup', 'backup weight 3'), ('track', 'track b/s'), ('cookie', 'cookie abc redir /x id 7 guid g1'),
    ('observe', 'observe layer4 on-error mark-down error-limit 1'), ('marked', 'on-marked-down shutdown-sessions on-marked-up shutdown-backup-sessions'),
    ('slowstart', 'slowstart 1s minconn 1 maxqueue 5'), ('maxconn', 'maxconn 1'), ('strict', 'maxconn 2 strict-maxconn'),
    ('pool', 'pool-max-conn 3 pool-purge-delay 1s pool-low-conn 1 max-reuse 2 idle-ping 1s'),
    ('pool-name', 'pool-conn-name str(x)'), ('init-addr', 'init-addr none'), ('init-state', 'init-state down'),
    ('resolvers', 'resolvers r resolve-prefer ipv6 resolve-opts allow-dup-ip resolve-net 10.0.0.0/8'),
    ('stick', 'stick non-stick shard 2 hash-key addr'), ('log', 'log-proto octet-count log-bufsize 100'),
    ('ws', 'ws h2'), ('proto-h1', 'proto h1'), ('proto-h2', 'proto h2'), ('proto-none', 'proto none'),
    ('proto-fcgi', 'proto fcgi'), ('hardening', 'http-hardening off'),
    ('tfo', 'tfo'), ('tfo-ssl', f'tfo {V}'), ('no-tfo', 'tfo no-tfo'), ('tcp-ut', 'tcp-ut 3s'), ('cc', 'cc reno'),
    ('md5', 'tcp-md5sig secret'), ('namespace', 'namespace nsline-none'), ('namespace-star', 'namespace *'),
    ('source', 'source 127.0.0.2'), ('source-port', 'source 127.0.0.2:40000-40010'),
    ('source-if', 'source 127.0.0.2 interface lo'), ('usesrc', 'source 127.0.0.2 usesrc 127.0.0.3'),
    ('usesrc-client', 'source 127.0.0.2 usesrc client'), ('usesrc-clientip', 'source 0.0.0.0 usesrc clientip'),
    ('usesrc-hdr', 'source 127.0.0.2 usesrc hdr_ip(x-forwarded-for)'), ('usesrc-alone', 'usesrc 127.0.0.3'),
    ('send-proxy', 'send-proxy'), ('send-proxy-v2', 'send-proxy-v2'), ('crc', 'send-proxy-v2 proxy-v2-options crc32c'),
    ('unique-id', 'send-proxy-v2 proxy-v2-options unique-id'), ('authority', f'send-proxy-v2 proxy-v2-options authority sni str(dns.example) {V}'),
    ('authority-plain', 'send-proxy-v2 proxy-v2-options authority'),
    ('v2-ssl-plain', 'send-proxy-v2-ssl'), ('v2-ssl', f'send-proxy-v2-ssl {V}'), ('v2-ssl-cn', f'send-proxy-v2-ssl-cn {V}'),
    ('v2-all', f'send-proxy-v2 proxy-v2-options ssl,cert-cn,ssl-cipher,cert-sig,cert-key {V}'),
    ('no-send-proxy', 'send-proxy no-send-proxy'), ('no-v2-ssl', 'send-proxy-v2-ssl no-send-proxy-v2-ssl'),
    ('tlv', 'send-proxy-v2 set-proxy-v2-tlv-fmt(0xe1) hello'),
    ('tlv-sample', 'send-proxy-v2 set-proxy-v2-tlv-fmt(0xe1) %[be_name]/%[srv_name]/%ci:%cp/%[str(x)]'),
    ('tlv-plain', 'set-proxy-v2-tlv-fmt(0xe1) hello'), ('v1-tlv', 'send-proxy set-proxy-v2-tlv-fmt(0xe1) hello'),
    ('socks4', 'socks4 127.0.0.1:@port@'), ('check-only', f'check-ssl check-sni x check-alpn h2 check-send-proxy check-via-socks4 check-proto h1 addr 127.0.0.1 port 1 check-reuse-pool'),
    ('ca', CA), ('wrong-ca', 'ssl verify required ca-file @dir@/client.crt'), ('ca-default', 'ssl verify required ca-file @system-ca'),
    ('crl', f'{CA} crl-file @dir@/crl.pem'), ('verifyhost', f'{CA} verifyhost other.example'),
    ('verifyhost-ok', f'{CA} verifyhost dns.example'), ('verifyhost-none', f'{V} verifyhost other.example'),
    ('sni', f'{CA} sni str(dns.example)'), ('sni-wrong', f'{CA} sni str(other.example)'),
    ('sni-empty', f'{CA} sni req.hdr(host)'), ('sni-srv', f'{V} sni srv_name'), ('sni-be', f'{V} sni be_name'),
    ('sni-ssl-fc', f'{V} sni ssl_fc_sni'), ('sni-var', f'{V} sni var(txn.x)'), ('sni-src', f'{V} sni src'),
    ('sni-nossl', 'sni str(dns.example)'), ('sni-auto', f'{CA} sni-auto'), ('no-sni-auto', f'{CA} no-sni-auto'),
    ('alpn', f'{V} alpn dot'), ('npn', f'{V} npn h2'), ('crt', f'{V} crt @dir@/client.pem'),
    ('max-ver', f'{V} ssl-max-ver TLSv1.2'), ('min-ver', f'{V} ssl-min-ver TLSv1.3'), ('force12', f'{V} force-tlsv12'),
    ('no13', f'{V} no-tlsv13'), ('no-ssl', 'ssl no-ssl'), ('no-reuse', f'{V} no-ssl-reuse'), ('reuse', f'{V} no-ssl-reuse ssl-reuse'),
    ('tickets', f'{V} no-tls-tickets'), ('tickets12', f'{V} ssl-max-ver TLSv1.2 no-tls-tickets'),
    ('tickets-on', f'{V} ssl-max-ver TLSv1.2 tls-tickets'), ('0rtt', f'{V} allow-0rtt'), ('ktls', f'{V} ktls on'),
    ('renegotiate', f'{V} renegotiate no-pha'), ('pha', f'{V} pha no-renegotiate'),
    ('ciphers', f'{V} ssl-max-ver TLSv1.2 ciphers ECDHE-RSA-AES128-GCM-SHA256'),
    ('suites', f'{V} ciphersuites TLS_AES_128_GCM_SHA256'), ('curves', f'{V} curves X25519'),
    ('sigalgs', f'{V} sigalgs rsa_pss_rsae_sha256'), ('client-sigalgs', f'{V} client-sigalgs rsa_pss_rsae_sha256'),
    ('healthcheck', 'healthcheck nope'), ('from', 'from x'), ('unknown', 'bogus'), ('port', 'port 1 addr 127.0.0.9 fall 1 rise 1 fastinter 1 downinter 1'),
    ('quic-cc', 'quic-cc-algo cubic'), ('agent-send', 'agent-send hi agent-addr 127.0.0.1 no-agent-check no-check'),
    ('proto-qmux', 'proto qmux'), ('quic-addr', ''),
]]
CRL = 'ssl verify required ca-file @dir@/ca.crt crl-file @dir@/crl.pem sni str(dns.example)'
CASES += [(n, l, '') for n, l in [
    ('crl-good@good', CRL), ('crl-revoked@bad', CRL), ('no-crl@bad', CRL.replace(' crl-file @dir@/crl.pem', '')),
    ('tfo-proxy', 'tfo send-proxy'), ('proxy-ssl', f'send-proxy {V}'),
    ('sni-var-proc', f'{CA} sni var(proc.name)'), ('sni-var-unset', f'{CA} sni var(proc.none)'),
    ('sni-srv-ca', f'{CA} sni srv_name'), ('sni-lower', f'{CA} sni str(DNS.Example),lower'),
    ('sni-concat', f'{CA} sni str(dns),concat(.example)'), ('sni-int-ca', f'{CA} sni int(10)'),
    ('sni-dst', f'{V} sni dst'), ('sni-ip-ca', f'{CA} sni str(127.0.0.1)'),
    ('sni-env', f'{CA} sni env(NSNAME)'), ('verifyhost-sni', f'{CA} sni srv_name verifyhost dns.example'),
]]
ALIASES = ('ac fc bc sc rc sq bq Tw Tr ST B U H HM HU HQ HV CC CS hr hs hrl hsl sslc sslv fi fp Ta Th Ti TR Tc Tu '
           'Tq tsc r Td o b s si ci cp fe f ft lc ts ID rt hr').split()
FETCHED = ('be_name be_id srv_name srv_id dst src str(a),lower int(5),add(2) env(NSNAME) var(proc.name) '
           'var(txn.x) ssl_fc_sni req.hdr(host) hdr(host) bool(1) bin(0a)').split()


def formats(items):
    return 'send-proxy-v2 ' + ' '.join(f'set-proxy-v2-tlv-fmt(0x{0x20 + i:02x}) {e}' for i, e in enumerate(items))


for at in range(0, len(ALIASES), 8):
    CASES.append((f'alias-{at}', formats(['%' + a for a in ALIASES[at:at + 8]]), ''))
for at in range(0, len(FETCHED), 4):
    CASES.append((f'fetch-{at}', formats(['%[' + f + ']' for f in FETCHED[at:at + 4]]), ''))
CASES += [
    ('g-pp2local', 'send-proxy-v2', ' pp2-never-send-local\n'),
    ('g-pp2local-v1', 'send-proxy', ' pp2-never-send-local\n'),
    ('g-verify', 'ssl', ' ssl-server-verify none\n'),
    ('g-options', V, ' ssl-default-server-options no-tlsv13\n'),
    ('g-ciphers', f'{V} ssl-max-ver TLSv1.2', ' ssl-default-server-ciphers ECDHE-RSA-AES128-GCM-SHA256\n'),
    ('g-curves', V, ' ssl-default-server-curves X25519\n'),
]
# Random lines of the keywords one at a time: `--random N --seed S`.
if RANDOM:
    import random
    chosen = random.Random(SEED)
    # Those with a crash or a refusal of their own are left to their cases.
    words = [l for n, l, g in CASES if not g and l and '@' not in n
             and not n.startswith(('proto', 'from', 'unknown', 'npn', 'sni-int', 'sni-ip', 'alias', 'fetch'))]
    pieces = [V, CA, 'ssl', 'alpn dot', 'send-proxy', 'send-proxy-v2', 'proxy-v2-options ssl,unique-id',
              'set-proxy-v2-tlv-fmt(0xe1) %[srv_name]', 'sni srv_name', 'sni str(dns.example)',
              'verifyhost dns.example', 'source 127.0.0.2', 'usesrc 127.0.0.3', 'tfo', 'tcp-ut 2s',
              'check', 'maxconn 2', 'no-ssl-reuse', 'ssl-max-ver TLSv1.2', 'disabled', 'no-send-proxy']
    CASES = [(f'random-{i}', ' '.join(chosen.sample(words + pieces * 3, chosen.randrange(2, 5))), '')
             for i in range(RANDOM)]
if ADD is not None:
    CASES = [('added', ADD, '')]
if ONLY:
    CASES = [c for c in CASES if c[0] in ONLY]


def compare(numbered):
    count, case = numbered
    return case, [run(b, case, count, side) for side, b in enumerate(BINARIES)]


differ = refused = 0
with ThreadPoolExecutor(6) as pool:
    for case, results in pool.map(compare, enumerate(CASES)):
        (_, ref), (refuses, ours) = results
        verdict = 'same' if ref == ours else 'refused' if refuses else 'DIFFERS'
        differ += verdict == 'DIFFERS'
        refused += verdict == 'refused'
        print(verdict, case[0], '|', case[1], flush=True)
        if VERBOSE or verdict == 'DIFFERS':
            print(f'--- ref\n{ref}--- ours\n{ours}')
print(f'{differ} of {len(CASES)} differ, {refused} refused')
