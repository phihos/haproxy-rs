#!/usr/bin/env python3
"""Classify reg-tests. Usage: vtc_inventory.py <haproxy-src> [--json]
Prints one line per .vtc: tier-relevant needs, size, type, features. No haproxy binary needed."""
import re, sys, glob, os, json
S = sys.argv[1]; rows = []
CONFKW = json.load(open(os.path.join(os.path.dirname(__file__), '..', 'keywords.json')))
for f in sorted(glob.glob(S + '/reg-tests/**/*.vtc', recursive=True)):
    t = open(f, errors='replace').read()
    c = '\n'.join(l for l in t.splitlines() if not l.lstrip().startswith('#'))
    ty = re.search(r'^#REGTEST_TYPE=(\w+)', t, re.M)
    gates = [g for g in re.findall(r'feature cmd "(.*)"', c) if 'version_atleast(' not in g or 'feature(' in g]
    n = []
    def has(p): return re.search(p, c, re.M)
    if has(r'feature\((OPENSSL|QUIC)') or has(r'\bssl (crt|verify|crt-list)'): n.append('ssl')
    if has(r'feature\(QUIC|quic\+|quic4@|VTC_SOCK_TYPE') : n.append('quic?' if not has(r'feature\(QUIC|quic\+|quic4@') else 'quic')
    if has(r'feature\(LUA|lua-load'): n.append('lua')
    if has(r'^\s*stream \d|proto h2|\balpn h2|rxsettings|txpri|h2c'): n.append('h2')
    if has(r'\bsyslog S'): n.append('syslog')
    if has(r'-cli \{|\$\{h\d_cli|stats\.sock'): n.append('cli')
    if has(r'-mcli|haproxy h\d \S*\s*-W|-W -S|-Ws'): n.append('mworker')
    if has(r'proto fcgi|fcgi-app'): n.append('fcgi')
    if has(r'filter spoe|spop'): n.append('spoe')
    if has(r'\bcache-use|\bcache-store'): n.append('cache')
    if has(r'\bfilter comp|\bcompression algo'): n.append('compression')
    if has(r'stick-table|\bstick on|track-sc'): n.append('stick-table')
    if has(r'^\s*peers '): n.append('peers')
    if has(r'^\s*resolvers |do-resolve'): n.append('resolvers')
    if has(r'\bcheck\b.*inter|option \w+chk|tcp-check|http-check|server .* check\b'): n.append('checks')
    if has(r'send-proxy|accept-proxy'): n.append('proxy-proto')
    if has(r'python3'): n.append('python')
    if has(r'\bsocat\b'): n.append('socat')
    if has(r'\bcurl\b'): n.append('curl')
    if has(r'-conf-OK|-conf-BAD'): n.append('conf-check')
    if has(r'\btrace |traces'): n.append('traces')
    if has(r'expose-experimental'): n.append('experimental')
    rows.append(dict(path=os.path.relpath(f, S), type=ty.group(1) if ty else 'default', needs=n, gates=gates, lines=len(c.splitlines()), title=(re.search(r'^(?:varnish|v)test "(.*)"', t, re.M) or ['',''])[1]))
if '--json' in sys.argv: print(json.dumps(rows, indent=0))
else:
    for r in rows: print('%-62s %-8s %4d %s | %s' % (r['path'][10:], r['type'], r['lines'], ','.join(r['needs']) or '-', r['title'][:70]))
