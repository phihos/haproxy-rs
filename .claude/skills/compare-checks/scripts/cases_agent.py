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


# The commands of the CLI.
def lines(line):
    def plan(n, at):
        return [('send', line), ('close',)]
    return plan


def commands(*list_):
    """The commands 0.1s apart from 0.3s on, each followed by nothing."""
    return [(0.3 + i * 0.1, c) for i, c in enumerate(list_)]


def cli_case(name, cli, seconds=None, line=b'up\n', server='', config=None, more='', **extra):
    seconds = seconds or cli[-1][0] + 0.3
    text = config or ('backend b\n%s  server s {s1} agent-check agent-port {s1port} '
                      'agent-inter 400ms %s\n' % (more, server))
    CASES.append(dict(name=name, config=text, servers={'s1': lines(line)}, seconds=seconds,
                      cli=cli, **extra))


SRV = 'set server b/s '
cli_case('cli-agent', commands(
    SRV + 'agent', SRV + 'agent sideways', SRV + 'agent UP', SRV + 'agent down', STAT, STATE,
    SRV + 'agent up', STAT, 'disable agent b/s', STAT, STATE, SRV + 'agent up',
    SRV + 'agent-send x', SRV + 'agent-port 1', SRV + 'agent-addr 127.0.0.1', 'enable agent b/s',
    STAT), server='agent-inter 30s')
cli_case('cli-agent-usage', commands(
    'disable agent', 'disable agent b', 'disable agent b/x', 'disable agent x/s',
    'enable agent', 'enable agent b/x', 'help', SRV + 'agent-addr', SRV + 'agent-port',
    SRV + 'agent-send', STATE))
cli_case('cli-no-agent', commands(
    SRV + 'agent up', SRV + 'agent-send x', SRV + 'agent-port 1', SRV + 'agent-addr 127.0.0.1',
    'enable agent b/s', 'disable agent b/s', STAT, STATE), config='backend b\n  server s {s1}\n')
cli_case('cli-agent-send', commands(
    SRV + 'agent-send hello\\n', SRV + 'agent-send', STATE, SRV + 'agent-send bye'),
    seconds=2.2)
cli_case('cli-agent-send-added', commands(SRV + 'agent-send hello\\n'), seconds=1.2)
cli_case('cli-agent-addr', commands(
    SRV + 'agent-port x', SRV + 'agent-port -1', SRV + 'agent-port 65536', SRV + 'agent-port 1x',
    SRV + 'agent-addr nowhere.invalid', SRV + 'agent-addr 127.0.0.2 port x',
    SRV + 'agent-addr 127.0.0.2 port', SRV + 'agent-addr 127.0.0.2 prot 5', STATE,
    SRV + 'agent-addr localhost port 9', STATE, SRV + 'agent-port 7', STATE), line=b'down\n')
cli_case('cli-agent-moved', commands(SRV + 'agent-port 1', STAT) + [(1.3, STAT), (1.35, STATE)])
cli_case('cli-maint-up', commands(
    SRV + 'state maint', STAT, SRV + 'state ready', STAT, STATE), line=b'down\n',
    seconds=1.6)
cli_case('cli-maint-down-agent', commands(
    SRV + 'agent down', SRV + 'state maint', STAT, SRV + 'state ready', STAT, SRV + 'agent up',
    STAT, STATE), server='agent-inter 30s')
cli_case('cli-drain', commands(
    SRV + 'state drain', STAT, SRV + 'agent down', STAT, SRV + 'agent up', STAT,
    SRV + 'state ready', STAT), server='agent-inter 30s')
cli_case('cli-health-on-agent-only', commands(
    SRV + 'health down', STAT, STATE, SRV + 'health up', STAT, 'disable health b/s',
    'enable health b/s', STAT), server='agent-inter 30s')

# A health check next to the agent check.
BOTH = ('backend b\n  server s {s1} check inter 400ms fall 2 rise 2 agent-check '
        'agent-port {s1port} agent-inter 400ms\n')
ALL = 'show stat b 4 -1 typed'
cli_case('both-agent-down', commands(STAT, STATE, SRV + 'agent up', STAT) + [(1.2, STAT)],
         config=BOTH, line=b'down\n')
cli_case('both-health-forced', commands(
    SRV + 'health down', STAT, STATE, SRV + 'agent down', STAT, SRV + 'health up', STAT,
    SRV + 'agent up', STAT, STATE), config=BOTH.replace('400ms', '30s'))
cli_case('both-health-stopping', commands(
    SRV + 'health stopping', STAT, SRV + 'agent up', STAT, SRV + 'agent down', STAT,
    SRV + 'agent up', STAT), config=BOTH.replace('400ms', '30s'))
cli_case('both-disable', commands(
    SRV + 'agent down', 'disable agent b/s', STAT, SRV + 'health up', STAT, STATE,
    'enable agent b/s', STAT, 'disable health b/s', STAT, STATE),
    config=BOTH.replace('400ms', '30s'))
cli_case('tracked-agent', commands(
    SRV + 'agent down', STAT, 'show stat b 4 -1', STATE, SRV + 'agent up', STAT),
    config='backend b\n  server s {s1} agent-check agent-port {s1port} agent-inter 30s\n'
           '  server t {s1} track b/s\n')

# Servers added at run time.
ADD = 'experimental-mode on; add server b/n {s1} '
cli_case('added-agent', commands(
    ADD + 'agent-check agent-port {s1port} agent-inter 400ms agent-send hi\\n',
    'show stat b 4 -1', STATE, 'enable agent b/n', 'set server b/n state ready') +
    [(1.3, 'show stat b 4 -1'), (1.35, STATE), (1.4, 'set server b/n agent down'),
     (1.45, 'show stat b 4 -1'), (1.5, 'set server b/n state maint'),
     (1.55, 'del server b/n'), (1.65, 'show stat b 4 -1')],
    config='backend b\n  server s {s1}\n', line=b'up\n')
cli_case('added-agent-usage', commands(
    ADD + 'agent-check', ADD + 'agent-check agent-port x', ADD + 'agent-inter 1s',
    ADD + 'agent-port 1', 'show stat b 4 -1', ADD.replace('/n', '/m') + 'agent-send x',
    'show stat b 4 -1', STATE), config='backend b\n  server s {s1}\n')

# The buttons of the statistics page.
PAGE = ('frontend st\n  bind {fe}\n  stats enable\n  stats uri /\n  stats admin if TRUE\n'
        'backend b\n  server s {s1} agent-check agent-port {s1port} agent-inter 30s\n'
        '  server t {s1}\n')
for name, actions in [('page-disable', ['dagent', 'eagent']), ('page-force', ['adown', 'arunn']),
                      ('page-disabled-force', ['dagent', 'adown', 'eagent', 'arunn'])]:
    requests, cli = [], []
    for i, action in enumerate(actions):
        # To the server with an agent, to the one without, and to both.
        for j, servers in enumerate(['s=s', 's=t', 's=s&s=t']):
            at = 0.3 + i * 0.3 + j * 0.1
            requests.append((at, '/', '%s&action=%s&b=b' % (servers, action)))
            cli += [(at + 0.03, STAT), (at + 0.05, STATE)]
    cli_case(name, cli, config=PAGE, requests=requests)
