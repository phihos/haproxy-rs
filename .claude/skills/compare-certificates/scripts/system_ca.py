#!/usr/bin/env python3
"""system_ca.py REFERENCE OURS [preload]

Every line that takes a CA file, with `@system-ca`, under setenv, unsetenv, presetenv and resetenv of SSL_CERT_DIR,
with -c and starting. A directory which does not exist is what shows that it was asked. The CA is cached by the name
`@system-ca`, and the built-in HTTP client loads it first: it is off (`httpclient.ssl.verify none`) unless `preload`.
About three minutes."""
import os, sys, subprocess, tempfile, concurrent.futures as cf, re
BINARIES = [os.path.abspath(b) for b in sys.argv[1:3]]
D = tempfile.mkdtemp(prefix='system-ca-')
os.chdir(D)
subprocess.run('openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 30 -subj /CN=localhost 2>/dev/null; cat c.pem k.pem > both.pem; mkdir empty; mkdir good; cp c.pem good/c.pem', shell=True, check=True)
LINES = {
 'bind-ca-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt both.pem ca-file @system-ca verify required\n'),
 'bind-ca-verify-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt both.pem ca-file c.pem ca-verify-file @system-ca verify required\n'),
 'bind-crl-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt both.pem ca-file c.pem crl-file @system-ca verify required\n'),
 'bind-ca-sign-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt both.pem generate-certificates ca-sign-file @system-ca\n'),
 'crtlist-ca-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt-list list\n', 'both.pem [ca-file @system-ca verify required] a\n'),
 'crtlist-ca-verify-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt-list list\n', 'both.pem [ca-file c.pem ca-verify-file @system-ca verify required] a\n'),
 'crtlist-crl-file': ('', 'frontend f\n bind 127.0.0.1:@P ssl crt-list list\n', 'both.pem [ca-file c.pem crl-file @system-ca verify required] a\n'),
 'server-ca-file': ('', 'backend b\n server s 127.0.0.1:1 ssl ca-file @system-ca\n'),
 'server-crl-file': ('', 'backend b\n server s 127.0.0.1:1 ssl ca-file c.pem crl-file @system-ca\n'),
 'server-verify-none': ('', 'backend b\n server s 127.0.0.1:1 ssl ca-file @system-ca verify none\n'),
 'server-no-ssl': ('', 'backend b\n server s 127.0.0.1:1 ca-file @system-ca\n'),
 'server-disabled-backend': ('', 'backend b\n disabled\n server s 127.0.0.1:1 ssl ca-file @system-ca\n'),
 'default-server': ('', 'backend b\n default-server ssl ca-file @system-ca\n server s 127.0.0.1:1\n'),
 'default-server-unused': ('', 'backend b\n default-server ssl ca-file @system-ca\n'),
 'defaults-default-server': ('', 'defaults d\n mode http\n default-server ssl ca-file @system-ca\nbackend b from d\n server s 127.0.0.1:1\n'),
 'server-template': ('', 'backend b\n server-template s 2 127.0.0.1:1 ssl ca-file @system-ca\n'),
 'peers-server': ('', 'peers p\n bind 127.0.0.1:@P\n server local\n server other 127.0.0.1:1 ssl ca-file @system-ca\nbackend b\n stick-table type ip size 1k peers p\n'),
 'peers-default-server': ('', 'peers p\n bind 127.0.0.1:@P\n default-server ssl ca-file @system-ca\n server local\n server other 127.0.0.1:1\nbackend b\n stick-table type ip size 1k peers p\n'),
 'peers-local-server': ('', 'peers p\n server local 127.0.0.1:@P ssl crt both.pem ca-file @system-ca verify required\n server other 127.0.0.1:1 ssl verify none\nbackend b\n stick-table type ip size 1k peers p\n'),
 'peers-bind': ('', 'peers p\n bind 127.0.0.1:@P ssl crt both.pem ca-file @system-ca verify required\n server local\nbackend b\n stick-table type ip size 1k peers p\n'),
 'peers-unused': ('', 'peers p\n bind 127.0.0.1:@P\n server local\n server other 127.0.0.1:1 ssl ca-file @system-ca\n'),
 'ring-server': ('', 'ring r\n server s 127.0.0.1:1 ssl ca-file @system-ca\n'),
 'log-forward-bind': ('', 'log-forward lf\n bind 127.0.0.1:@P ssl crt both.pem ca-file @system-ca verify required\n'),
 'cli-bind': (' stats socket 127.0.0.1:@Q ssl crt both.pem ca-file @system-ca verify required\n', ''),
 'httpclient-default': ('', ''),
 'httpclient-ca-file-verify-none': (' httpclient.ssl.verify none\n httpclient.ssl.ca-file @system-ca\n', ''),
}
# name: (the process's SSL_CERT_DIR, line of global before, global section after everything)
ENV = {
 'plain': (None, '', ''), 'preset-bad': ('/nonexistent', '', ''), 'preset-empty': ('empty', '', ''),
 'setenv-bad': (None, ' setenv SSL_CERT_DIR /nonexistent\n', ''),
 'setenv-good-over-bad': ('/nonexistent', ' setenv SSL_CERT_DIR good\n', ''),
 'presetenv-bad': (None, ' presetenv SSL_CERT_DIR /nonexistent\n', ''),
 'presetenv-kept': ('/nonexistent', ' presetenv SSL_CERT_DIR good\n', ''),
 'unsetenv': ('/nonexistent', ' unsetenv SSL_CERT_DIR\n', ''),
 'resetenv': ('/nonexistent', ' resetenv PATH\n', ''),
 'resetenv-keep': ('/nonexistent', ' resetenv SSL_CERT_DIR\n', ''),
 'setenv-late': (None, '', 'global\n setenv SSL_CERT_DIR /nonexistent\n'),
 'unsetenv-late': ('/nonexistent', '', 'global\n unsetenv SSL_CERT_DIR\n'),
}
def one(case):
    (line, env, mode), port = case
    parts = LINES[line]
    preset, before, after = ENV[env]
    name = '%s.%s.%s' % (line, env, mode)
    g, body = parts[0], parts[1]
    if not line.startswith('httpclient') and sys.argv[3:] != ['preload']:
        g += ' httpclient.ssl.verify none\n'
    cfg = 'global\n' + before + g + 'defaults\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n' + body + 'frontend z\n bind 127.0.0.1:@Z\n' + after
    cfg = cfg.replace('@P', str(port)).replace('@Q', str(port + 1)).replace('@Z', str(port + 2))
    if len(parts) > 2:
        lst = 'list.%s.%s' % (line, env)
        cfg = cfg.replace('crt-list list', 'crt-list ' + lst)
        open(lst, 'w').write(parts[2])
    open(name, 'w').write(cfg)
    out = []
    for binary in BINARIES:
        e = {'PATH': '/usr/bin:/bin'}
        if preset: e['SSL_CERT_DIR'] = preset
        p = subprocess.run(['timeout', '-s', 'INT', '1.2' if mode == 'run' else '20', binary, '-f', name] + (['-c'] if mode == 'c' else []), capture_output=True, env=e, cwd=D)
        t = (p.stdout + p.stderr).decode('latin1')
        t = re.sub(r'\(\d+\)', '(N)', t.replace(binary, 'HAPROXY'))
        t = re.sub(r'\[\S*haproxy\.main\(\)\]', '[H]', t)
        t = re.sub(r'(?m)^.*(maxconn to|Automatically|haproxy version|path to executable).*\n', '', t)
        out.append('rc=%s\n%s' % (p.returncode, t))
    return name, out
cases = [((l, e, m), 20000 + 3 * i) for i, (l, e, m) in enumerate((l, e, m) for l in LINES for e in ENV for m in ('c', 'run'))]
differ = []
loud = {}
with cf.ThreadPoolExecutor(2) as ex:
    for name, (a, b) in ex.map(one, cases):
        if 'ALERT' in a or 'WARNING' in a and 'ca' in a.lower(): loud[name] = 1
        if a != b: differ.append((name, a, b))
print('cases', len(cases), 'differ', len(differ), 'C alerts in', sum(1 for n in loud))
byline = {}
for n, a, b in differ:
    byline.setdefault(n.split('.')[0], []).append(n)
for l, ns in byline.items():
    print(l, len(ns), ns[0])
    n, a, b = next(d for d in differ if d[0] == ns[0])
    print(' C:', a[:600].replace('\n', '\n    '))
    print(' R:', b[:600].replace('\n', '\n    '))
print('directory decides in C for:', sorted({n.split('.')[0] for n in loud}))
import shutil; os.chdir('/'); shutil.rmtree(D)
