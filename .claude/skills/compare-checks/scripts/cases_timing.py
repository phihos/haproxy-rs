# Which time limit runs while a health check waits: a server which stays silent,
# drips its answer or half-closes, with and without `timeout check` and
# `timeout connect`. See checks.py.
RECV = ('recv',)
OK = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
STAT = 'show stat b 4 -1'
CASES = []


def backend(lines, server='check inter 400ms', more=''):
    return 'backend b\n%s\n  server s {s1} %s\n%s' % (lines, server, more)


def case(name, config, plan, seconds=1.7):
    CASES.append(dict(name=name, config=config, servers={'s1': plan}, seconds=seconds,
                      cli=[(seconds - 0.05, STAT)]))


H = '  option httpchk\n  http-check expect string ok'
T = '  option tcp-check\n  tcp-check send PING\\r\\n\n  tcp-check expect string PONG'
TWO = ('  option tcp-check\n  tcp-check connect\n  tcp-check send A\n  tcp-check expect string a\n'
       '  tcp-check connect\n  tcp-check send B\n  tcp-check expect string b')
SEVERAL = ('  option tcp-check\n  tcp-check send A\n  tcp-check expect string a\n'
           '  tcp-check send B\n  tcp-check expect string b\n  tcp-check send C\n  tcp-check expect string c')

LIMITS = {
    'none': ('', 'check inter 400ms'),
    'check': ('\n  timeout check 700ms', 'check inter 400ms'),
    'check-short': ('\n  timeout check 150ms', 'check inter 400ms'),
    'connect': ('\n  timeout connect 150ms', 'check inter 400ms'),
    'both': ('\n  timeout connect 150ms\n  timeout check 700ms', 'check inter 400ms'),
    'server': ('\n  timeout server 150ms', 'check inter 400ms'),
}
for limit, (extra, server) in LIMITS.items():
    def b(lines, server=server, extra=extra):
        return backend(lines + extra, server)
    case(limit + '-silent', b(H), [('hang',)])
    case(limit + '-late', b(H), [RECV, ('sleep', 0.55), ('send', OK)])
    case(limit + '-drip', b(H), [RECV, ('drip', OK, 0.01)])
    case(limit + '-drip-slow', b(H), [RECV, ('drip', OK, 0.06)], seconds=2.5)
    case(limit + '-shut', b(H), [RECV, ('shut',), ('hang',)])
    case(limit + '-head-shut', b(H), [RECV, ('send', OK[:-2]), ('shut',), ('hang',)])
    case(limit + '-head-hang', b(H), [RECV, ('send', OK[:-2]), ('hang',)])
    case(limit + '-ssl-silent', backend(H + extra, server + ' check-ssl verify none'), [('hang',)])
    case(limit + '-h2-silent', backend(H + extra, server + ' check-proto h2'), [('hang',)])
    case(limit + '-fcgi-silent', backend(H + extra, server + ' check-proto fcgi'), [('hang',)])
    case(limit + '-tcp-silent', b(T), [('hang',)])
    case(limit + '-tcp-shut', b(T), [RECV, ('shut',), ('hang',)])
    case(limit + '-tcp-part-shut', b(T), [RECV, ('send', b'PO'), ('shut',), ('hang',)])
    case(limit + '-tcp-drip', b(T), [RECV, ('drip', b'xxxxPONG', 0.05)])
    case(limit + '-two-connects', b(TWO), [('recv', 1), ('sleep', 0.25), ('send', b'ab')])
    case(limit + '-several', b(SEVERAL),
         [('recv', 1), ('sleep', 0.3), ('send', b'a'), ('recv', 1), ('sleep', 0.3), ('send', b'b'),
          ('recv', 1), ('sleep', 0.3), ('send', b'c'), ('hang',)])
    case(limit + '-agent-silent', backend(extra, server='agent-check agent-port {s1port} agent-inter 400ms'),
         [('hang',)])
    case(limit + '-agent-drip', backend(extra, server='agent-check agent-port {s1port} agent-inter 400ms'),
         [('drip', b'drain maint\n', 0.06)])
    case(limit + '-agent-shut', backend(extra, server='agent-check agent-port {s1port} agent-inter 400ms'),
         [('send', b'drain'), ('shut',), ('hang',)])
