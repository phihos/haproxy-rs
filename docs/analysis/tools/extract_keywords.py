#!/usr/bin/env python3
"""Extract HAProxy keyword registrations from C tables -> keywords.json.
Usage: extract_keywords.py <haproxy-src> <out.json>
Every record has file, line, var (table) and `ifdef` (enclosing non-include-guard #if conditions)."""
import re, sys, glob, json, os, collections
SRC, OUT = sys.argv[1], sys.argv[2]

def strip_comments(t):
    def r(m):
        s = m.group(0)
        return s if s[0] in '"\'' else re.sub(r'[^\n]', ' ', s)
    return re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'', r, t, flags=re.S)

def if_map(t):
    """line number -> list of active preprocessor conditions; blanks directives out"""
    out, stack, lines, cont = [], [], t.split('\n'), False
    for i, l in enumerate(lines):
        m = re.match(r'\s*#\s*(\w+)\s*(.*)', l)
        if cont or m:
            if m and not cont:
                d, a = m.group(1), m.group(2).rstrip('\\').strip()
                if d == 'if': stack.append(a)
                elif d == 'ifdef': stack.append('defined(%s)' % a)
                elif d == 'ifndef': stack.append('!defined(%s)' % a)
                elif d == 'elif' and stack: stack[-1] = '!(%s) && (%s)' % (stack[-1], a)
                elif d == 'else' and stack: stack[-1] = '!(%s)' % stack[-1]
                elif d == 'endif' and stack: stack.pop()
            cont = l.endswith('\\'); lines[i] = ''
        out.append([c for c in stack])
    return '\n'.join(lines), out

def match(t, i, o='{', c='}'):
    d, n = 0, len(t)
    while i < n:
        ch = t[i]
        if ch == '"':
            i += 1
            while t[i] != '"': i += 2 if t[i] == '\\' else 1
        elif ch == "'":
            i += 1
            while t[i] != "'": i += 2 if t[i] == '\\' else 1
        elif ch == o: d += 1
        elif ch == c:
            d -= 1
            if d == 0: return i
        i += 1
    return -1

def split(t, a, b):
    """top-level comma split of t[a:b] -> [(start, text)]"""
    r, d, s, i = [], 0, a, a
    while i < b:
        ch = t[i]
        if ch == '"':
            i += 1
            while t[i] != '"': i += 2 if t[i] == '\\' else 1
        elif ch == "'":
            i += 1
            while t[i] != "'": i += 2 if t[i] == '\\' else 1
        elif ch in '{(': d += 1
        elif ch in '})': d -= 1
        elif ch == ',' and d == 0:
            r.append((s, t[s:i])); s = i + 1
        i += 1
    if t[s:b].strip(): r.append((s, t[s:b]))
    return [(p + len(x) - len(x.lstrip()), re.sub(r'\s+', ' ', x.strip()) if not x.strip().startswith('{') else x.strip()) for p, x in r]

STR = re.compile(r'^"((?:\\.|[^"\\])*)"$')
def lit(x):
    parts = re.findall(r'"((?:\\.|[^"\\])*)"', x)
    return ''.join(parts).replace('\\"', '"').replace('\\n', '\n') if x.lstrip().startswith('"') else None

TYPES = {
 'cfg_kw_list': 'config_keywords', 'cli_kw_list': 'cli_commands',
 'sample_fetch_kw_list': 'sample_fetches', 'sample_conv_kw_list': 'converters',
 'acl_kw_list': 'acl_keywords', 'action_kw_list': 'actions', 'srv_kw_list': 'server_keywords',
 'bind_kw_list': 'bind_keywords', 'flt_kw_list': 'filters', 'ssl_crtlist_kw': 'crtlist_keywords',
 'cfg_opt': 'proxy_options', 'cond_pred_kw': 'condition_predicates',
}
RULESET = {'http_req_keywords_register':'http-request','http_res_keywords_register':'http-response',
 'http_after_res_keywords_register':'http-after-response','tcp_req_conn_keywords_register':'tcp-request connection',
 'tcp_req_sess_keywords_register':'tcp-request session','tcp_req_cont_keywords_register':'tcp-request content',
 'tcp_res_cont_keywords_register':'tcp-response content','tcp_check_keywords_register':'tcp-check/http-check',
 'service_keywords_register':'service','quic_init_actions_register':'quic-initial'}
out = collections.defaultdict(list)
warn = []

def groups(t, a, b):
    """direct child brace groups of t[a:b]"""
    for p, x in split(t, a, b):
        x0 = re.match(r'(?:\[[^\]]*\]\s*=\s*|\.\w+\s*=\s*)', x)
        off = x0.end() if x0 else 0
        if x[off:off+1] == '{': yield p + off, match(t, p + off)

def handle(kind, f, var, t, a, b, line, conds, regs):
    el = split(t, a + 1, b)
    if not el: return
    base = dict(file=f, line=line(a), var=var)
    c = [x for x in conds[line(a) - 1]]
    if c: base['ifdef'] = c
    x = [e[1] for e in el]
    if kind == 'config_keywords':
        if x[0].startswith('CFG_') and len(x) > 1 and lit(x[1]) is not None:
            out[kind].append(dict(keyword=lit(x[1]), section=x[0], parser=x[2] if len(x) > 2 else None,
                                  flags=x[3] if len(x) > 3 else None, **base)); return
    elif kind == 'cli_commands':
        if re.match(r'\{\s*"', x[0]):
            words = re.findall(r'"((?:\\.|[^"\\])*)"', x[0])
            u = lit(x[1]) if len(x) > 1 else None
            out[kind].append(dict(command=' '.join(words), usage=u, parse=x[2] if len(x) > 2 else None,
                                  io_handler=x[3] if len(x) > 3 else None, extra=x[4:] or None, **base)); return
    elif kind in ('proxy_options',):
        if lit(x[0]) is not None:
            out[kind].append(dict(keyword=lit(x[0]), capability=x[2], checks=x[3], mode=x[4], table=var, file=f, line=line(a), **({'ifdef': c} if c else {}))); return
    elif lit(x[0]) is not None and not any(e.startswith('{') for e in x[1:]):
        r = dict(keyword=lit(x[0]))
        g = lambda i: x[i] if len(x) > i else None
        if kind == 'sample_fetches': r.update(args=g(2), check=g(3), out_type=g(4), use=g(5))
        elif kind == 'converters': r.update(args=g(2), check=g(3), in_type=g(4), out_type=g(5))
        elif kind == 'acl_keywords': r.update(fetch=lit(x[1]) if len(x) > 1 and lit(x[1]) is not None else None, match=g(2))
        elif kind == 'actions': r.update(rulesets=regs.get(var, []), parser=g(1), flags=g(2))
        elif kind == 'server_keywords': r.update(parser=g(1), skip_args=g(2), default_server_ok=g(3), dynamic_ok=g(4))
        elif kind == 'bind_keywords': r.update(parser=g(1), skip_args=g(2))
        elif kind == 'crtlist_keywords': r.update(parser=g(1), skip_args=g(2))
        elif kind == 'condition_predicates': r.update(args=g(2))
        elif kind == 'filters': r.update(parser=g(1))
        r.update(base); out[kind].append(r); return
    for p, q in groups(t, a + 1, b): handle(kind, f, var, t, p, q, line, conds, regs)

files = sorted(glob.glob(SRC + '/src/*.c') + glob.glob(SRC + '/addons/*/*.c'))
sections = {}; postparse = []
bodies = {}
for path in files:
    f = os.path.relpath(path, SRC)
    raw = strip_comments(open(path, errors='replace').read())
    t, conds = if_map(raw)
    nl = [m.start() for m in re.finditer('\n', t)]
    import bisect
    line = lambda p: bisect.bisect_left(nl, p) + 1
    regs = collections.defaultdict(list)
    for m in re.finditer(r'(\w+_register|\w+_register_\w+)\s*[,(]\s*&(\w+)', t):
        if m.group(1) in RULESET and RULESET[m.group(1)] not in regs[m.group(2)]:
            regs[m.group(2)].append(RULESET[m.group(1)])
    for m in re.finditer(r'struct\s+(\w+)\s+(\w+)\s*(?:\[[^\]]*\])?\s*(?:__\w+\s*)?=\s*\{', t):
        if m.group(1) in TYPES:
            a = m.end() - 1
            k = TYPES[m.group(1)]; n0 = len(out[k])
            handle(k, f, m.group(2), t, a, match(t, a), line, conds, regs)
            if len(out[k]) == n0 and not re.search(r'LIST_HEAD_INIT', t[a:match(t, a)]): warn.append('%s: table %s (%s) yielded nothing' % (f, m.group(2), k))
    for m in re.finditer(r'(?:REGISTER_CONFIG_SECTION|cfg_register_section)\(\s*"([^"]+)"\s*,\s*(\w+)\s*,\s*(\w+)', t):
        sections[m.group(1)] = dict(section=m.group(1), parser=m.group(2), post_parser=m.group(3), file=f, line=line(m.start()))
    for m in re.finditer(r'REGISTER_CONFIG_POSTPARSER\(\s*"([^"]+)"\s*,\s*(\w+)', t):
        postparse.append(dict(name=m.group(1), func=m.group(2), file=f, line=line(m.start())))
    # function bodies: column-0 definition followed by '{' in column 0
    for m in re.finditer(r'^\{', t, re.M):
        e = t.rfind(')', 0, m.start())
        if e < 0 or t[e+1:m.start()].strip(): continue
        d, i = 0, e
        while i >= 0:
            if t[i] == ')': d += 1
            elif t[i] == '(':
                d -= 1
                if d == 0: break
            i -= 1
        nm = re.search(r'(\w+)\s*$', t[max(0, i-120):i])
        if not nm: continue
        z = match(t, m.start()); body = t[m.start():z]
        # any  strcmp(<expr involving arg/kw/word>, "literal")  or isteq/isteqi
        for s in re.finditer(r'\b(?:strcmp|strcasecmp|strncmp|isteqi?|isteq)\(\s*([^,()"]+(?:\([^()]*\))?[^,"]*),\s*(?:ist\()?"((?:\\.|[^"\\])*)"', body):
            bodies.setdefault((f, nm.group(1)), collections.OrderedDict()).setdefault(re.sub(r'\s+', '', s.group(1)), [])
            L = bodies[(f, nm.group(1))][re.sub(r'\s+', '', s.group(1))]
            if s.group(2) not in L: L.append(s.group(2))
    # name/desc and simple named registries
    for m in re.finditer(r'\[\w+\]\s*=\s*\{\s*\.name\s*=\s*"([^"]+)"\s*,\s*(?:\.alt_name\s*=\s*[^,]+,\s*)?\.desc\s*=\s*"((?:\\.|[^"\\])*)"', t):
        out['stats_columns'].append(dict(name=m.group(1), desc=m.group(2), file=f, line=line(m.start())))
    for m in re.finditer(r'\bME_NEW_(\w+)\(\s*"([^"]+)"\s*,\s*("[^"]*"|NULL)\s*,\s*(\w+)\s*,\s*(\w+)', t):
        dm = split(t, t.index('(', m.start()) + 1, match(t, t.index('(', m.start()), '(', ')'))
        out['stats_columns'].append(dict(name=m.group(2), scope=m.group(1), alt_name=m.group(3).strip('"'), nature=m.group(4), format=m.group(5), desc=lit(dm[-1][1]), file=f, line=line(m.start())))
    for m in re.finditer(r'struct\s+trace_source\s+(\w+)\s*(?:__\w+\s*)?=\s*\{', t):
        a = m.end()-1; b = t[a:match(t, a)]
        n = re.search(r'\.name\s*=\s*IST\("([^"]+)"', b)
        if n:
            ev = re.search(r'\.known_events\s*=\s*(\w+)', b); evs = []
            if ev:
                em = re.search(r'struct\s+trace_event\s+%s\[\]\s*(?:__\w+\s*)?=\s*\{' % ev.group(1), t)
                if em:
                    evs = re.findall(r'\.name\s*=\s*"([^"]+)"', t[em.end()-1:match(t, em.end()-1)])
            out['trace_sources'].append(dict(name=n.group(1), events=evs, file=f, line=line(m.start())))
    for m in re.finditer(r'struct\s+mux_proto_list\s+(\w+)\s*=\s*\{', t):
        b = t[m.end()-1:match(t, m.end()-1)]
        g = lambda k: (re.search(r'\.%s\s*=\s*([^,}]+(?:\([^)]*\))?)' % k, b) or [None, ''])[1].strip()
        out['mux_protocols'].append(dict(name=re.sub(r'IST\("(.*)"\)', r'\1', g('mux_proto')), mode=g('mode'), side=g('side'), alpn=g('alpn') or None, file=f, line=line(m.start())))
    for m in re.finditer(r'hap_register_feature\("([^"]+)"', t): out['runtime_features'].append(dict(name=m.group(1), file=f, line=line(m.start())))
    if f == 'src/http.c':
        for m in re.finditer(r'\{\s*"([a-z-]+)"\s*,\s*(HTTP_HRD_\w+)\s*,\s*(HTTP_DIR_\w+)', t):
            out['http_hardening_options'].append(dict(keyword=m.group(1), flag=m.group(2), direction=m.group(3), file=f, line=line(m.start())))
    if f == 'src/stick_table.c':
        for m in re.finditer(r'\[(STKTABLE_DT_\w+)\]\s*=\s*\{\s*\.name\s*=\s*"([^"]+)"\s*,([^}]*)\}', t):
            out['stick_table_data_types'].append(dict(keyword=m.group(2), attrs=re.sub(r'\s+', ' ', m.group(3)).strip(), file=f, line=line(m.start())))
    if f == 'src/log.c':
        for m in re.finditer(r'\{\s*"([^"]{0,4})"\s*,\s*(LOG_FMT_\w+)\s*,\s*([^{}]*)\}', t):
            out['logformat_aliases'].append(dict(alias='%' + m.group(1), type=m.group(2), rest=m.group(3).strip(), file=f, line=line(m.start())))

for s in sections.values():
    b = bodies.get((s['file'], s['parser']), {})
    s['keywords_compared_on_args0'] = b.get('args[0]', [])
out['sections'] = sorted(sections.values(), key=lambda s: s['section'])
out['post_parsers'] = postparse
# hard-coded literals: any parser comparing argument-like expressions
argre = re.compile(r'arg|\bkw|word|token|\*err|cur|str')
out['hardcoded_literals'] = [dict(file=f, function=fn, compares=[dict(expr=e, literals=l) for e, l in d.items() if argre.search(e)])
    for (f, fn), d in sorted(bodies.items()) if any(argre.search(e) for e in d)]
out['cli_commands'].sort(key=lambda r: (r['file'], r['line']))
meta = dict(generator='tools/extract_keywords.py', source='HAProxy ' + open(SRC + '/VERSION').read().strip(),
            counts={k: len(v) for k, v in sorted(out.items())}, warnings=warn)
def dump(o):
    parts = []
    for k, v in o.items():
        if isinstance(v, list): parts.append('%s: [\n%s\n]' % (json.dumps(k), ',\n'.join(json.dumps({a: b for a, b in r.items() if b is not None}) for r in v)))
        else: parts.append('%s: %s' % (json.dumps(k), json.dumps(v, indent=1)))
    return '{\n' + ',\n'.join(parts) + '\n}\n'
meta['known_gaps'] = [
 "Registered tables are complete: tools/check_keywords.py finds nothing missing against `haproxy -dKall` of a USE_OPENSSL+QUIC+LUA+PCRE2 build; json-only names are #ifdef'ed (see `ifdef`) or not dumped by -dK.",
 "Keywords compared by hand-written section parsers (peers, resolvers, cache, ring, mailers, fcgi-app, spoe-*, log-*, healthcheck) are in sections[].keywords_compared_on_args0; http-hardening uses http_hardening_options; `all`/`all-*` forms are in the parser only.",
 "Sub-arguments (tcp-check/http-check rule types, balance algorithms, `option httpchk` etc, cookie options, track-sc params) are NOT structured: hardcoded_literals lists every string literal each function compares argument-like expressions with. It also contains CLI and sample-fetch argument literals and some noise; prefix matches done by strncmp are included, char-by-char ones are not.",
 "ACL match flags (-i -f -m -M -u -n) and pattern match method names are in src/pattern.c pat_match_names and src/acl.c, not extracted.",
 "Lua-registered keywords (lua.<name> actions, fetches, converters, services, CLI, filters, checks) are dynamic and absent.",
 "sample_fetches out_type/use are the C constants; args are ARGn(min,types...) macros; `extra` in cli_commands holds io_release, private and access level.",
 "stats_columns: tables from stats.c (show info), stats-proxy.c (macros, `scope` = PX/FE/BE...) and the per-module tables; column order is table order.",
 "Command-line options are not here: see testing.md and usage() in src/haproxy.c.",
]
open(OUT, 'w').write(dump(dict(_meta=meta, **out)))
print(json.dumps(meta['counts'], indent=0)); print('\n'.join(warn))
