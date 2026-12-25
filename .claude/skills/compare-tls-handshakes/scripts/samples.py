#!/usr/bin/env python3
"""What the fetches say of TLS connections, in the reference and in ours: header values,
`option httpslog` lines and those of an `error-log-format` for failed handshakes.

    samples.py <reference dir> [our binary] [matrix | split]

`matrix`: client certificates (good, chained, foreign, expired, self-signed, weak...) against
verify, ignore-err and crl settings, TLS 1.2 and 1.3, each resumed. `split`: ClientHellos in
two records and in pieces on the wire, hello retries, small capture buffers.
`certfuzz.py` takes what certificates are made of.
"""
import difflib, os, re, signal, socket, ssl, struct, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "../../../.."))
REF = os.path.join(sys.argv[1], "haproxy")
OURS = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "target/debug/haproxy")
WORK = tempfile.mkdtemp(prefix="tls-samples-")
P = WORK + "/pki"
BIN = ""
os.mkdir(P)
subprocess.run(["sh", HERE + "/pki.sh", P], check=True)

NAMES = ['ssl_fc','ssl_fc_alg_keysize','ssl_fc_alpn','ssl_fc_cipher','ssl_fc_crtname','ssl_fc_curve','ssl_fc_early_rcvd',
 'ssl_fc_err','ssl_fc_err_str','ssl_fc_has_crt','ssl_fc_has_early','ssl_fc_has_sni','ssl_fc_is_resumed','ssl_fc_npn','ssl_fc_protocol',
 'ssl_fc_protocol_hello_id','ssl_fc_sni','ssl_fc_use_keysize','ssl_c_ca_err','ssl_c_ca_err_depth','ssl_c_err','ssl_c_verify','ssl_c_used',
 'ssl_c_i_dn','ssl_c_key_alg','ssl_c_notafter','ssl_c_notbefore','ssl_c_policies','ssl_c_r_dn','ssl_c_s_dn','ssl_c_san','ssl_c_sig_alg',
 'ssl_c_version','ssl_f_i_dn','ssl_f_key_alg','ssl_f_notafter','ssl_f_s_dn','ssl_f_sig_alg','ssl_f_version','fc_err','fc_err_str']
BINS = ['ssl_c_chain_der','ssl_c_der','ssl_c_serial','ssl_c_sha1','ssl_f_sha1','ssl_f_serial','ssl_fc_cipherlist_bin','ssl_fc_cipherlist_hex',
 'ssl_fc_cipherlist_str','ssl_fc_cipherlist_xxh','ssl_fc_ecformats_bin','ssl_fc_eclist_bin','ssl_fc_extlist_bin','ssl_fc_sigalgs_bin',
 'ssl_fc_supported_versions_bin','ssl_fc_session_id','ssl_fc_client_random','ssl_fc_server_random',
 'ssl_fc_exporter_secret']
EXTRA = os.environ.get('NAMES')
if EXTRA: NAMES, BINS = EXTRA.split(), []
body = ''
for n in NAMES: body += '%s=%%[%s] %%[%s,length]\\n' % (n, n, n)
for n in BINS: body += '%s=%%[%s,%s] %%[%s,length]\\n' % (n, n, 'hex' if n not in ('ssl_fc_cipherlist_xxh','ssl_fc_cipherlist_str') else 'length', n)

FAILED = ['ssl_fc','ssl_fc_err','ssl_fc_err_str','fc_err','fc_err_str','fc_err_name','ssl_c_err','ssl_c_ca_err','ssl_c_ca_err_depth','ssl_c_verify','ssl_c_used','ssl_fc_has_crt',
 'ssl_c_s_dn','ssl_c_i_dn','ssl_c_r_dn','ssl_c_serial,hex','ssl_c_chain_der,length','ssl_fc_sni','ssl_fc_has_sni','ssl_fc_is_resumed','ssl_fc_protocol','ssl_fc_cipher','ssl_fc_alpn','ssl_fc_curve','ssl_f_s_dn',
 'ssl_fc_alg_keysize','ssl_fc_crtname','ssl_fc_protocol_hello_id','ssl_fc_client_random,length','ssl_fc_server_random,length','ssl_fc_session_id,length','ssl_fc_eclist_bin,hex','ssl_fc_early_rcvd']
ERR = ' '.join('%s=%%[%s]' % (n.split(',')[0], n) for n in FAILED)
def config(port, bindopts, glob=''):
    return f'''global
    tune.ssl.capture-buffer-size 2048
    tune.ssl.keylog on
    log stdout format raw local0
{glob}
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
    log global
    option httpslog
    error-log-format "ERR {ERR}"
frontend fe
    bind 127.0.0.1:{port} ssl crt {P}/default.pem alpn http/1.1 {bindopts}
    http-request return status 200 content-type text/plain lf-string "{body}"
'''

def free():
    s = socket.socket(); s.bind(('127.0.0.1',0)); p = s.getsockname()[1]; s.close(); return p

class Proxy:
    def __init__(self, bindopts, glob=''):
        self.port = free()
        self.cfg = f'{WORK}/cfg{self.port}'
        open(self.cfg,'w').write(config(self.port, bindopts, glob))
        self.log = open(self.cfg+'.log','wb')
        self.p = subprocess.Popen([BIN,'-db','-f',self.cfg], stdout=self.log, stderr=self.log)
        for i in range(100):
            if self.p.poll() is not None: break
            try:
                socket.create_connection(('127.0.0.1', self.port), 0.2).close(); break
            except OSError: time.sleep(0.05)
    def stop(self):
        time.sleep(0.2)
        self.p.send_signal(signal.SIGTERM); self.p.wait()
        return open(self.cfg+'.log','rb').read().decode('latin1')

def connect(port, ctx, sni='www.example.com', session=None):
    raw = socket.create_connection(('127.0.0.1', port), 5)
    try:
        s = ctx.wrap_socket(raw, server_hostname=sni, session=session)
        s.sendall(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
        data = b''
        while True:
            d = s.recv(65536)
            if not d: break
            data += d
        sess = s.session
        s.close()
        return data.split(b'\r\n\r\n',1)[-1].decode('latin1'), sess
    except (ssl.SSLError, OSError) as e:
        return 'ERROR %s' % getattr(e,'reason',e), None

def client(cert=None, ver=None, alpn=('http/1.1',)):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
    if ver:
        v = {'1.2': ssl.TLSVersion.TLSv1_2, '1.3': ssl.TLSVersion.TLSv1_3}[ver]
        ctx.minimum_version = v; ctx.maximum_version = v
    if alpn: ctx.set_alpn_protocols(list(alpn))
    if cert:
        ctx.load_cert_chain(f'{P}/{cert}.chain' if os.path.exists(f'{P}/{cert}.chain') else f'{P}/{cert}.crt', f'{P}/{cert}.key')
    return ctx

SKIP = re.compile(r'^ssl_fc_extlist_bin=')
RANDOM = re.compile(r"^(ssl_fc_(client_random|session_id),length|ssl_fc_(unique_id|client_random|server_random|session_id|session_key|exporter_secret|cipherlist_xxh_)|ssl_fc_[a-z_]*traffic_secret[a-z_0]*)=")
def norm(out):
    res=[]
    for l in out.split('\n'):
        if RANDOM.match(l):
            n,v=l.split('=',1); l=n+'=<random>' if n.endswith(',length') else '%s=<%d>'%(n,len(v.split(' ')[0]))
        if not (SKIP.match(l) and SKIP_EXT) and l != 'ERROR SSLV3_ALERT_HANDSHAKE_FAILURE' and l != 'ERROR TLSV13_ALERT_CERTIFICATE_REQUIRED':
            res.append(l)
    return res
SKIP_EXT=False
def run(binary, bindopts, scenario, glob=''):
    global BIN
    BIN=binary
    p=Proxy(bindopts, glob)
    res=scenario(p)
    log=p.stop()
    if p.p.returncode not in (0,-15,143) and not res: res=[('start',log)]
    lines=[re.sub(r'127\.0\.0\.1:\d+ \[[^]]*\]','PEER',l) for l in log.split('\n') if l.startswith('127.') or l.startswith('ERR ')]
    lines=[re.sub(r' \S+/\S+/\S+/\S+/\S+ ',' T ',l,count=1) for l in lines]
    lines=[re.sub(r' \d+/\d+/\d+/\d+/\d+ \d+/\d+ ',' C ',l) for l in lines]
    lines=[re.sub(r'(_random)=\d+', r'\1=N', l) for l in lines]
    lines=sorted(re.sub(r'(/[0-9A-F]{16})/\d+/',r'\1/e/',l) for l in lines)
    return res, lines
def compare(name, bindopts, scenario, glob='', quiet=False):
    a,al=run(REF,bindopts,scenario,glob); b,bl=run(OURS,bindopts,scenario,glob)
    bad=0
    bd=dict(b)
    for la,oa in a:
        if la not in bd: print('only ref',name,la); continue
        ob=bd[la]
        x,y=norm(oa),norm(ob)
        if x!=y:
            bad+=1
            if not quiet:
                print('--',name,la)
                import difflib
                for d in difflib.unified_diff(x,y,'ref','ours',n=0,lineterm=''): print(d[:300])
    if al!=bl:
        bad+=1
        if not quiet:
            import difflib
            print('-- log',name)
            for d in difflib.unified_diff(al,bl,'ref','ours',n=0,lineterm=''): print(d[:2000])
    for lb,_ in b:
        if lb not in dict(a): print('only ours',name,lb)
    return bad
def matrix(certs, vers=('1.2','1.3'), resume=True):
    def scenario(p):
        out=[]
        for ver in vers:
            for cert in certs:
                ctx=client(cert,ver)
                o,sess=connect(p.port,ctx); out.append(('%s %s'%(ver,cert),o))
                if resume and sess:
                    o,_=connect(p.port,ctx,session=sess); out.append(('%s %s resumed'%(ver,cert),o))
        return out
    return scenario


def run_matrix():
    global SKIP_EXT
    SKIP_EXT = True
    CERTS=[None,'client','clienti','clientother','clientexp','clientfuture','self','clientserver','clientrev','clientsmall']
    CA=f'ca-file {P}/ca.crt'
    tot=0
    for opts in ['verify none', f'verify none {CA}', f'{CA} verify optional', f'{CA} verify required',
                 f'{CA} verify required crt-ignore-err 10', f'{CA} verify optional ca-ignore-err 2,18,19,20,21 crt-ignore-err 9,10,18',
                 f'{CA} verify required crt-ignore-err all', f'{CA} verify required ca-ignore-err all',
                 f'{CA} verify required crl-file {P}/root.crl', f'{CA} verify optional crl-file {P}/root.crl crt-ignore-err 23 ca-ignore-err 3']:
        k=opts.split(); 
        n=compare(opts, opts, matrix(CERTS), quiet=False)
        print('##',opts.replace(P,''),n); tot+=n
    print('total',tot)


FETCH=['ssl_fc_sni','ssl_fc_has_sni','ssl_fc_protocol','ssl_fc_cipher','ssl_fc_curve','ssl_fc_alpn','ssl_fc_protocol_hello_id','ssl_fc_cipherlist_str(1)','ssl_fc_extlist_bin,hex','ssl_fc_extlist_bin(1),hex',
 'ssl_fc_eclist_bin,hex','ssl_fc_eclist_bin(1),hex','ssl_fc_ecformats_bin,hex','ssl_fc_sigalgs_bin,hex','ssl_fc_supported_versions_bin,hex','ssl_fc_cipherlist_bin(1),hex','ssl_fc_cipherlist_hex','ssl_fc_cipherlist_xxh','ssl_fc_is_resumed','ssl_fc_client_random,length','ssl_fc_session_id,length','ssl_fc_alg_keysize','ssl_fc_sni,length']
split_body=''.join('%s=%%[%s]\\n'%(f,f) for f in FETCH)
def split_config(port, bindopts, glob=''):
    return f'''global
    log stdout format raw local0
{glob}
defaults
    mode http
    timeout client 5s
    timeout server 5s
    timeout connect 5s
frontend fe
    bind 127.0.0.1:{port} ssl crt {P}/default.pem {bindopts}
    http-request return status 200 content-type text/plain lf-string "{split_body}"
'''
def handshake(port, ctx, refragment=None, chunk=None, sni='www.Example.com'):
    """A handshake by hand: the hello in two records at `refragment`, all sent in pieces of `chunk` bytes."""
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    o = ctx.wrap_bio(inc, out, server_hostname=sni)
    s = socket.create_connection(('127.0.0.1', port), 5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    first = [True]
    def flush():
        data = out.read()
        if not data: return
        if first[0] and refragment:
            body = data[5:]; a, b = body[:refragment], body[refragment:]
            data = b''.join(data[:3] + struct.pack('>H', len(x)) + x for x in (a, b) if x)
        first[0] = False
        step = chunk or len(data)
        for i in range(0, len(data), step):
            s.sendall(data[i:i+step])
            if chunk and i < 600: time.sleep(0.0005)
    def pump(f, *a):
        while True:
            try:
                r = f(*a); flush(); return r
            except ssl.SSLWantReadError:
                flush()
                d = s.recv(65536)
                if not d: raise OSError('eof')
                inc.write(d)
    try:
        pump(o.do_handshake)
        pump(o.write, b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
        data = b''
        while True:
            try: d = pump(o.read, 65536)
            except (OSError, ssl.SSLError): break
            if not d: break
            data += d
        return data.split(b'\r\n\r\n',1)[-1].decode('latin1')
    except (ssl.SSLError, OSError) as e:
        return 'ERROR'
    finally:
        s.close()
def scenario(p):
    res=[]
    for ver in ('1.2','1.3'):
        res.append((ver+' plain', handshake(p.port, client(ver=ver))))
        for at in [1,2,3,4,5,6,10,38,39,40,60,100,200]:
            res.append((ver+' rec%d'%at, handshake(p.port, client(ver=ver), refragment=at)))
        for c in [1,3,7,100]:
            res.append((ver+' chunk%d'%c, handshake(p.port, client(ver=ver), chunk=c)))
    res.append(('nosni', handshake(p.port, client(), sni=None)))
    res.append(('noalpn', handshake(p.port, client(alpn=None))))
    return res
def run_split():
    global config
    config = split_config
    total=0
    for opts, glob in [('alpn http/1.1','    tune.ssl.capture-buffer-size 2048'), ('curves secp384r1','    tune.ssl.capture-buffer-size 2048'),
        ('curves secp256r1 ciphers ECDHE-RSA-AES128-GCM-SHA256','    tune.ssl.capture-buffer-size 40'), ('','    tune.ssl.capture-buffer-size 1'), ('',''), ('no-tls-tickets','    tune.ssl.capture-buffer-size 70')]:
        n=compare(opts+glob, opts, scenario, glob, quiet=False); print('##', opts, glob, n); total+=n
    print(total)


if __name__ == "__main__":
    for part, run_part in (("matrix", run_matrix), ("split", run_split)):
        if len(sys.argv) <= 3 or sys.argv[3] == part:
            run_part()
