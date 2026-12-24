#!/usr/bin/env python3
"""Order reg-tests by incremental feature cost.
Usage: order_tests.py <haproxy-src> <keywords.json> <vtest.log> <count>
A test's features are the config keywords, options, bind/server keywords, rule actions,
fetches and converters appearing in its haproxy blocks. Greedy: always take the passing
test that adds the fewest unseen features. Heuristic: tokens are matched by name only."""
import sys, re, json
src, kwf, log, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
kw = json.load(open(kwf))
first = {}
for r in kw['config_keywords']: first.setdefault(r['keyword'].split()[0], r['keyword'])
g = lambda k, f='keyword': {r[f] for r in kw[k]}
opts, bindk, srvk, act, smp, conv = g('proxy_options'), g('bind_keywords'), g('server_keywords'), g('actions'), g('sample_fetches') | g('acl_keywords'), g('converters')
passed = set(re.findall(r'TEST reg-tests/(\S+) passed', open(log, errors='replace').read()))
EXCL = re.compile(r'\bcompression\b|decompression|\bfilter\b|httpclient|\bssl\b|quic|\blua|socat|python|proto h2|-W|-Ws|fcgi|spoe|\bh2\b|rxsettings|traces?\b|experimental', re.I)
def feats(t):
    s = set()
    for m in re.finditer(r'^haproxy\s+\w+.*?\{(.*?)^\}', t, re.S | re.M):
        h = m.group(0).split('\n')[0]
        if '-conf-' in h: s.add('mode:conf-check')
        for l in m.group(1).split('\n'):
            l = re.sub(r'#.*', '', l).strip()
            if not l: continue
            w = l.split(); k = w[0]
            if k in ('no', 'default') and len(w) > 1: w = w[1:]; k = w[0]
            if k == 'option' and len(w) > 1: s.add('option ' + w[1])
            elif k in ('http-request','http-response','http-after-response','tcp-request','tcp-response'):
                r = w[2:] if k.startswith('tcp') else w[1:]
                s.add(k + (' ' + w[1] if k.startswith('tcp') and len(w) > 1 else ''))
                if r: s.add('act:' + re.sub(r'\(.*', '', r[0]))
            elif k in ('timeout','stats','balance','errorfile','mode','stick','hash-type') and len(w) > 1: s.add(k + ' ' + (w[1] if k != 'errorfile' else ''))
            elif k in ('global','defaults','frontend','backend','listen') : s.add(k + (' from' if 'from' in w else ''))
            elif k == 'bind': s |= {'bind:' + x for x in w[2:] if x in bindk}
            elif k in ('server','default-server'): s |= {k} | {'srv:' + x for x in w[2 if k=='server' else 1:] if x in srvk}
            else: s.add(k)
            if re.search(r'%\[|\bif\b|\bunless\b|\bacl\b', l) or k in ('acl','use_backend','balance','unique-id-format','log-format','http-request','http-response','tcp-request','http-after-response'):
                for x in re.findall(r'[a-z][\w.\-]*', l.split(None,1)[1] if ' ' in l else ''):
                    if x in smp and ('.' in x or '_' in x or x+'(' in l or re.search(r'(%\[|acl \S+ |\{ )'+re.escape(x), l)): s.add('smp:' + x)
                for x in re.findall(r',\s*([a-z][\w.\-]*)', l):
                    if x in conv: s.add('conv:' + x)
    s -= {'expect', 'send', '}', '.if', '.endif', '.else', '.elif'}
    for m in re.finditer(r'^haproxy\s+\w+\s+-m?cli\s*\{(.*?)^\}', t, re.S | re.M):
        s.add('CLI')
        for c in re.findall(r'send\s+"([^"]*)"', m.group(1)):
            for one in c.split(';'):
                w = re.findall(r'[a-z][a-z-]+', one)[:2]
                if w: s.add('cli:' + ' '.join(w))
    if re.search(r'^syslog ', t, re.M): s.add('syslog')
    return s
tests = {}
for t in passed:
    x = open(src + '/reg-tests/' + t, errors='replace').read()
    if EXCL.search(re.sub(r'^\s*#.*$', '', re.sub(r'^feature.*$', '', x, flags=re.M), flags=re.M)): continue
    tests[t] = (feats(x), x.count('\n'))
seen = set()
for i in range(count):
    pool = [t for t in tests if tests[t][0]]
    if i == 0:  pool = [t for t in pool if 'mode:conf-check' not in tests[t][0] and 'server' in tests[t][0]]
    t = min(pool, key=lambda t: (len(tests[t][0] - seen), tests[t][1], t))
    f = tests.pop(t)[0]
    new = sorted(f - seen); seen |= f
    print('| %d | %s | %s |' % (i + 1, t[:-4], ', '.join(new) or '(nothing new)'))
