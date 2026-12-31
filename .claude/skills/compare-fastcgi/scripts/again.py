#!/usr/bin/env python3
"""again.py SEED NUMBER...: runs single cases of random_cases.py three times and says how often both sides agreed, with
what differed the first time. A case which differed under load and agrees three times alone went by timing. REF, OURS,
WORK as run.py."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import random_cases

seed = int(sys.argv[1])
for number in map(int, sys.argv[2:]):
    equal = 0
    for turn in range(3):
        ref, ours = random_cases.one(seed, number)
        equal += ref == ours
        if ref != ours and turn == 0:
            print("case", number, repr(random_cases.case(seed, number))[:600])
            for x, y in zip(ref, ours):
                if x != y:
                    print("  ref ", repr([v for v in x if v not in y])[:300])
                    print("  ours", repr([v for v in y if v not in x])[:300])
    print("case", number, "equal in", equal, "of 3")
