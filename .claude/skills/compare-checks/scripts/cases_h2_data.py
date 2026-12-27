# HTTP/2 checks whose answer has DATA behind HEADERS, over connections which are kept and which are
# not: `checks.py cases_h2_data.py`. With and without an `expect string` rule.
import struct
def frame(t, fl, sid, p=b''):
    return struct.pack('>I', len(p))[1:] + bytes([t, fl]) + struct.pack('>I', sid) + p
SET = frame(4,0,0) + frame(4,1,0)
HEAD = frame(1,4,1,b'\x88')
CASES = []
def case(name, plan, expect='  http-check expect status 200', server='check inter 400ms check-proto h2', seconds=1.4, more='', opts=''):
    CASES.append(dict(name=name, config='backend b\n%s  option httpchk\n%s\n  server s {s1} %s\n%s' % (opts, expect, server, more),
                      servers={'s1': plan}, seconds=seconds, cli=[(seconds-0.05, 'show stat b 4 -1')]))
RECV=('recv',)
D = frame(0,0,1,b'ok')
D = frame(0,1,1,b'ok'); E = frame(0,0,1,b'ok')
for tag, more, opts in (('never', 'check-reuse-pool', '  http-reuse never\n'), ('pmc0', 'check-reuse-pool pool-max-conn 0', ''),
        ('mr0', 'check-reuse-pool max-reuse 0', ''), ('purge0', 'check-reuse-pool pool-purge-delay 0', ''), ('kept', 'check-reuse-pool', ''), ('plain', '', '')):
    for k, a in (('dataend', HEAD+D), ('datanoend', HEAD+E), ('nodata', frame(1,5,1,b'\x88'))):
        CASES.append(dict(name=tag+'-'+k, config='backend b\n%s  option httpchk\n  server s {s1} check inter 400ms proto h2 %s\n' % (opts, more),
            servers={'s1': [RECV, ('send', SET+a), ('hang',)]}, seconds=1.4, cli=[(1.35, 'show stat b 4 -1')]))
        CASES.append(dict(CASES[-1], name=CASES[-1]['name'] + '-string',
            config=CASES[-1]['config'].replace('option httpchk\n', 'option httpchk\n  http-check expect string ok\n')))
