# Random agent answers: words, separators, percentages, endings, and one answer per agent run.
# SEED=1 N=60 python3 -B checks.py cases_agent_random.py
import os
import random

R = random.Random(int(os.environ['SEED']))
STAT = 'show stat b 4 -1'

WORDS = ['up', 'down', 'ready', 'drain', 'maint', 'stopped', 'stopping', 'fail', 'UP', 'Down', 'upx',
         'nolb', '0%', '1%', '50%', '100%', '200%', '50', '-1%', '%', 'maxconn:0', 'maxconn:5',
         'maxconn:x', 'maxconn:', 'weight:5', '# why', '#', 'x', '']
SEPARATORS = [' ', ' ', ',', '\t', '\r', '  ', ';', '']


def answer():
    words = [R.choice(WORDS) for _ in range(R.choice([1, 1, 2, 2, 3, 4]))]
    text = words[0]
    for word in words[1:]:
        text += R.choice(SEPARATORS) + word
    end = R.choice(['\n', '\n', '\n', '\r\n', '', '\n\n', ' \n', '\nup\n'])
    return (text + end).encode()


CASES = []
for number in range(int(os.environ.get('N', '60'))):
    replies = [answer() for _ in range(4)]
    # A connection is only left open behind an answer which ends its line.
    closes = [R.random() < 0.85 or b'\n' not in reply for reply in replies]

    def plan(n, t, replies=replies, closes=closes):
        at = min(n, 3)
        return [('send', replies[at])] + ([('close',)] if closes[at] else [('hang',)])

    extra = R.choice(['', '', ' weight 50', ' maxconn 7', ' rise 3 fall 2', ' weight 0'])
    CASES.append(dict(
        name='agent-%s-%d' % (os.environ['SEED'], number),
        config='backend b\n  server s {s1} agent-check agent-port {s2port} agent-inter 500ms%s\n' % extra,
        servers={'s1': [('hang',)], 's2': plan}, seconds=1.9,
        cli=[(at, c) for at in (0.25, 0.75, 1.25, 1.75) for c in (STAT, 'show servers state b')]))
