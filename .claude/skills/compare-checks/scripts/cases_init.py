# The health a server starts with: `default-server`, `init-state`, `rise` and
# `disabled` in every order. See checks.py.
CASES = []
DEFAULTS = ['', 'rise 4 fall 5', 'init-state fully-down', 'init-state fully-up',
            'init-state down rise 3', 'init-state up', 'disabled', 'enabled']
SERVERS = ['', 'init-state none', 'init-state up', 'init-state down', 'init-state fully-up',
           'init-state fully-down', 'rise 6', 'init-state down rise 6', 'rise 6 init-state down',
           'init-state none rise 7', 'disabled', 'enabled', 'init-state fully-up enabled',
           'disabled enabled', 'enabled rise 9 fall 9']
for number, default in enumerate(DEFAULTS):
    text = 'backend b\n  server first {s1} check inter 1h\n'
    if default:
        text += '  default-server %s\n' % default
    for at, keywords in enumerate(SERVERS):
        text += '  server s%d {s1} check inter 1h %s\n' % (at, keywords)
        text += '  server-template t%d_ 3 {s1} check inter 1h %s\n' % (at, keywords)

    CASES.append(dict(name='init-%d' % number, config=text, servers={'s1': [('hang',)]}, seconds=0.9,
                      cli=[(0.4, 'show servers state b')]))
