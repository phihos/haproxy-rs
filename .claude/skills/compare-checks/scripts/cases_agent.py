# Agent checks: every word of an answer, damaged answers, the commands. See checks.py.
RECV = ('recv', 3)
STAT = 'show stat b 4 -1'
STATE = 'show servers state b'
AGENT = 'show stat b 4 -1 typed'
CASES = []


def answer(*sends):
    return [('send', s) for s in sends]


def case(name, plan, seconds=0.8, cli=None, server='', more='', config=None, **extra):
    """One server with an agent check alone, unless `server` adds to it."""
    text = config or ('backend b\n%s  server s {s1} agent-check agent-port {s1port} '
                      'agent-inter 5s %s\n' % (more, server))
    CASES.append(dict(name=name, config=text, servers={'s1': plan}, seconds=seconds,
                      cli=list(cli if cli is not None else
                               [(0.4, STAT), (0.45, STATE), (0.5, 'get weight b/s')]), **extra))


for name, line in [
        ('up', b'up\n'), ('down', b'down\n'), ('stopped', b'stopped\n'), ('fail', b'fail\n'),
        ('ready', b'ready\n'), ('drain', b'drain\n'), ('maint', b'maint\n'),
        ('upper', b'DOWN Drain\n'), ('cr', b'down\r'), ('crlf', b'down\r\n'),
        ('empty-line', b'\n'), ('blank', b' , \t\n'), ('percent', b'50%\n'),
        ('percent0', b'0%\n'), ('percent-big', b'99999999999%\n'), ('percent-junk', b'50%x\n'),
        ('percent-mid', b'5%5\n'), ('percent-neg', b'-5%\n'), ('percent-only', b'%\n'),
        ('weight', b'weight:30\n'), ('weight-pc', b'weight:30%\n'), ('weight-empty', b'weight:\n'),
        ('weight-big', b'weight:257\n'), ('weight-junk', b'weight:3x\n'),
        ('weight-neg', b'weight:-1\n'), ('weight-space', b'weight: 3\n'),
        ('maxconn', b'maxconn:30\n'), ('maxconn-empty', b'maxconn:\n'),
        ('maxconn-junk', b'maxconn:3x\n'), ('maxconn-word', b'maxconn:x\n'),
        ('maxconn-neg', b'maxconn:-1\n'), ('maxconn-huge', b'MAXCONN:99999999999999999999\n'),
        ('unknown', b'bogus\n'), ('unknown2', b'bogus other\n'), ('unknown-up', b'up bogus\n'),
        ('unknown-down', b'down bogus\n'), ('down-reason', b'down # disk full\n'),
        ('down-reason-nospace', b'down#disk\n'), ('down-reason2', b'down #\t\t "a<b>" \x01\x80\n'),
        ('up-reason', b'up #all well\n'), ('reason-alone', b'# hello\n'),
        ('reason-long', b'down #' + b'x' * 300 + b'\n'), ('several', b'up down up 10% 20%\n'),
        ('several2', b'maint ready 75%,maxconn:30,down\n'), ('up-warn', b'up weight:300\n'),
        ('down-warn', b'down weight:300 # why\n'), ('err-warn', b'maxconn:x bogus\n'),
        ('two-lines', b'down\nup\n'), ('nul-before', b'do\x00wn\n'), ('nul-after', b'down\n\x00'),
        ('weight-and-maint', b'maint 10%\n'), ('stopped-drain', b'stopped,drain\n'),
]:
    case(name, [RECV] + answer(line) + [('hang',)], server='agent-send hi\\n', more='',
         **{})

case('no-send', [('send', b'down\n'), ('hang',)])
case('silent', [('hang',)], seconds=1.0, server='agent-send hi\\n')
case('silent-close', [RECV, ('close',)], server='agent-send hi\\n')
case('silent-shut', [RECV, ('shut',), ('hang',)], server='agent-send hi\\n')
case('silent-reset', [RECV, ('reset',)], server='agent-send hi\\n')
case('partial-close', [RECV, ('send', b'down'), ('close',)], server='agent-send hi\\n')
case('partial-reset', [RECV, ('send', b'down'), ('sleep', 0.1), ('reset',)], server='agent-send hi\\n')
case('partial-hang', [RECV, ('send', b'down'), ('hang',)], server='agent-send hi\\n',
     seconds=1.6, more='  timeout check 300ms\n', cli=[(0.2, STAT), (1.2, STAT)])
case('partial-then-end', [RECV, ('send', b'down'), ('sleep', 0.2), ('send', b' #x\n'), ('hang',)],
     server='agent-send hi\\n')
# Is what came before kept while an answer is waited for?
case('split-word', [RECV, ('send', b'do'), ('sleep', 0.2), ('send', b'wn\n'), ('hang',)],
     server='agent-send hi\\n')
case('split-after-wake', [RECV, ('send', b'up d'), ('sleep', 0.2), ('send', b'rain'), ('sleep', 0.2),
                          ('send', b'\n'), ('hang',)], server='agent-send hi\\n')
case('bytewise', [RECV, ('drip', b'down # slow\n', 0.02), ('hang',)], server='agent-send hi\\n')
case('flood', [RECV, ('flood',)], server='agent-send hi\\n')
case('full-no-newline', [RECV, ('send', b'down ' * 4000), ('hang',)], server='agent-send hi\\n')
case('full-hang-short', [RECV, ('send', b'x' * 16384), ('hang',)], server='agent-send hi\\n')
case('newline-late', [RECV, ('send', b' ' * 16000 + b'down\n'), ('hang',)], server='agent-send hi\\n')
# Several runs: what a status keeps of the one before it.
for name, plans in [
        ('seq-up-partial', [b'up\n', b'xx', b'xx']),
        ('seq-down-partial', [b'down\n', b'xx', b'xx']),
        ('seq-partial-first', [b'xx', b'xx', b'down\n', b'xx']),
        ('seq-checked-partial', [b'50%\n', b'xx', b'down\n']),
        ('seq-down-up', [b'down\n', b'up\n', b'down\n']),
        ('seq-down-checked', [b'down\n', b'10%\n', b'ready\n', b'up\n']),
        ('seq-down-empty', [b'down\n', b'', b'up\n']),
        ('seq-up-close', [b'up\n', None, b'down\n', None]),
]:
    def plan(n, at, plans=plans):
        line = plans[min(n, len(plans) - 1)]
        if line is None:
            return [('close',)]
        return [('send', line), ('close',)]
    CASES.append(dict(
        name=name, seconds=1.75, servers={'s1': plan},
        config='backend b\n  server s {s1} agent-check agent-port {s1port} agent-inter 400ms\n',
        cli=[(t, STAT) for t in (0.2, 0.6, 1.0, 1.4)] + [(1.45, STATE)]))
