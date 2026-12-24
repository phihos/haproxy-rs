#!/usr/bin/env python3
"""Cross-check keywords.json against `haproxy -dKall -q -c -f <empty>` output (argv: keywords.json dump.txt)."""
import json, sys, re
d = json.load(open(sys.argv[1])); sec = None; got = {}; sub = None
for l in open(sys.argv[2], errors='replace').read().split('\n'):
    m = re.match(r'# List of (?:registered|supported) (.*?):?$', l)
    if m: sec = m.group(1); got[sec] = set(); continue
    if not l.strip() or l.startswith('#') or sec is None: continue
    if sec == 'configuration keywords':
        if not l[0].isspace(): sub = l.strip(); got[sec].add((sub, '')); continue
        got[sec].add((sub, l.strip()))
    elif sec == 'CLI keywords': got[sec].add(re.sub(r' \[.*\] ?$', '', l).strip())
    elif sec == 'ACL keywords': got[sec].add(l.split(' = ')[0].strip())
    elif sec == 'sample converter functions': got[sec].add(re.split(r'[(:]', l)[0].strip())
    elif sec == 'filter names': got[sec].add(l.split(' [')[0].strip())
    elif sec == 'sample fetch functions':
        m = re.match(r'\[.*?\] ([^(: ]+)', l); got[sec].add(m.group(1) if m else l)
def cmp(name, a, b):
    print('%-28s binary=%4d json=%4d  missing_from_json=%s\n%80s json_only=%s' % (name, len(a), len(b), sorted(a - b), '', sorted(b - a)))
k = lambda t, f='keyword': {r[f] for r in d[t]}
core = lambda t, f='keyword': {r[f] for r in d[t] if r['file'].startswith('src/')}
cmp('acl', got['ACL keywords'], core('acl_keywords') )
cmp('cnv', got['sample converter functions'], core('converters'))
cmp('flt', got['filter names'], core('filters'))
cmp('smp', got['sample fetch functions'], core('sample_fetches'))
cmp('cli', got['CLI keywords'], core('cli_commands', 'command'))
allcfg = {re.sub(r'\s*\+\d+$', '', x[1]) for x in got['configuration keywords']}
mine = core('config_keywords')
heads = {}
for x in got['configuration keywords']:
    w = x[1].split()
    if w: heads.setdefault(w[0], set()).add(x[1])
cmp('cfg-first-word', set(heads), {m.split()[0] for m in mine} | {s['section'] for s in d['sections']})
bind = {re.sub(r'^bind <addr> ', '', x).split()[0] for x in allcfg if x.startswith('bind <addr> ')}
cmp('bind', bind, core('bind_keywords')); 
srv = {re.sub(r'^server <name> <addr> ', '', x).split()[0] for x in allcfg if x.startswith('server <name> <addr> ')}
cmp('server', srv, core('server_keywords'))
opt = {x.split()[1] for x in allcfg if x.startswith('option ')}
cmp('option', opt, core('proxy_options'))
for rs in ('http-request', 'http-response', 'http-after-response'):
    a = {x.split()[1].rstrip('*') for x in allcfg if x.startswith(rs + ' ') and len(x.split()) > 1}
    cmp(rs, a, {r['keyword'] for r in d['actions'] if rs in r['rulesets'] and r['file'].startswith('src/')})
for rs, p in (('tcp-request connection',)*2, ('tcp-request session',)*2, ('tcp-request content',)*2, ('tcp-response content',)*2):
    a = {x.split()[2].rstrip('*') for x in allcfg if x.startswith(p + ' ') and len(x.split()) > 2}
    cmp(rs, a, {r['keyword'] for r in d['actions'] if rs in r['rulesets'] and r['file'].startswith('src/')})
