#!/usr/bin/env python3
"""Which cases differ from the reference more often than the reference does from itself.

    OURS=BINARY repeat.py CASES.py NAME,NAME... ROUNDS [DIR]

Each round runs every case three times in turns, twice the reference and once ours, so that the load of the machine is
the same for both comparisons. Prints how often each differed; DIR gets what differed with ours and everything all
three said. SEED and N of a random case file are set so that it builds the named cases (`r71204` is SEED=71204).
"""
import os
import sys
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
import checks

path, names, rounds = sys.argv[1], sys.argv[2].split(','), int(sys.argv[3])
out = sys.argv[4] if len(sys.argv) > 4 else None


def case(name):
    if name.startswith('r') and name[1:].isdigit():
        os.environ['SEED'], os.environ['N'] = name[1:], '1'
    space = {}
    exec(open(path).read(), space)
    return next(c for c in space['CASES'] if c['name'] == name)


def one(job):
    name, number = job
    order = (['c1', 'o', 'c2'], ['o', 'c1', 'c2'], ['c1', 'c2', 'o'])[number % 3]
    said = {who: checks.run(cases[name], checks.OURS if who == 'o' else checks.REF) for who in order}
    differ = [checks.differences(cases[name], said['c1'], said[who]) for who in ('c2', 'o')]
    return name, number, differ, said


cases = {name: case(name) for name in names}
count = {name: [0, 0] for name in names}
if out:
    os.makedirs(out, exist_ok=True)
with ThreadPoolExecutor(2) as pool:
    for name, number, differ, said in pool.map(one, [(n, i) for i in range(rounds) for n in names]):
        for which in range(2):
            count[name][which] += bool(differ[which])
        if out and differ[1]:
            with open('%s/%s.%d.txt' % (out, name, number), 'w') as f:
                f.write('\n'.join(differ[1]) + '\n\n' + '\n'.join('[%s] %r' % item for item in said.items()))
print('%-24s C-C  C-ours  (of %d)' % ('case', rounds))
for name in names:
    print('%-24s %3d  %6d' % (name, *count[name]))
sys.stdout.flush()
os._exit(0)
