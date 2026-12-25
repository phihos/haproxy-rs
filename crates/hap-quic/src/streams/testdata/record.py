#!/usr/bin/env python3
"""Cases of frames and application calls, run through C's mux.

    record.py HARNESS                    rewrite c_streams.txt
    record.py HARNESS --compare SECONDS  compare new cases until the time is up

HARNESS is a program linked against the reference's objects (skill
compare-with-c-internals) which reads one case a line, `;` between the
operations, and prints the state after each, and `.` at the end of the case.
It takes tune.bufsize as its argument.

`I back cwnd max-total elasticity actconn hardmaxconn local[6] peer[6] take need`
starts a case (the parameters: max_data, stream data bidi local, bidi remote,
uni, streams bidi, uni; the application takes `take` bytes at a time of at
least `need`). `S id offset length fin corrupt`, `R id code final`,
`P id code`, `M max`, `N id max`, `X bidi max` are frames; `V take need`,
`O bidi` (open), `H id` (attach), `D id` (detach), `W id length fin seed`
(write), `K id code` (reset), `T id code` (stop sending), `G room` (send),
`L room` (send again what was lost), `A n` / `Z n` (the n-th frame in flight
is acknowledged / lost), `Q cwnd`.
"""
import os
import random
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIZES = [64, 128, 1024]


def case(rng, bufsize, ops):
    size = bufsize - 4
    back = rng.random() < 0.3
    streams = rng.choice([1, 2, 3, 5])
    unis = rng.choice([1, 3])

    def params():
        stream = [rng.choice([size // 2, size, 2 * size, 4 * size, 5 * size + 3])
                  for _ in range(3)]
        data = rng.choice([size, 2 * size, 8 * size, 40 * size])
        return [data, *stream, streams, unis]

    local, peer = params(), params()
    total = rng.choice([0, 0, 0, 1, 3, 9]) if not back else 0
    if total:
        # as the transport parameters of a frontend are limited
        local[4] = min(local[4], total)
    elasticity = rng.choice([0, 0, 0, 100, 150, 300]) if not back else 0
    hard = rng.randint(1, 40)
    cwnd = rng.choice([1, bufsize, 3 * bufsize, 100 * bufsize])
    head = [int(back), cwnd, total, elasticity, rng.randint(1, hard), hard,
            *local, *peer, rng.choice([1, 7, size, 10**6]), rng.choice([0, 0, 0, 9, size // 2])]
    out = ["I " + " ".join(map(str, head))]

    mine, theirs = (0, 1) if back else (1, 0)
    peers_bidi = [theirs + 4 * k for k in range(streams)]
    peers_uni = [theirs + 2 + 4 * k for k in range(unis)]
    my_bidi = [mine] if back else []
    my_uni = []
    wrong = [theirs + 6, mine, mine + 2, theirs + 2, theirs + 4 * streams * 3, 1000]
    cursor, highest, ended = {}, {}, set()
    # how much a stream takes at once, about
    window = min(local[1:4])

    def pick(receives, sends):
        ids = peers_bidi + my_bidi + (peers_uni if receives else []) + (my_uni if sends else [])
        if rng.random() < 0.004:
            ids = wrong
        return rng.choice(ids[:rng.choice([1, 2, len(ids)])])

    for _ in range(ops):
        op = rng.choices("SRPMNXVOHDWKTGLAZQ",
                         [30, 1.5, 1.5, 3, 4, 2, 1, 5, 5, 5, 16, 2, 2, 14, 4, 14, 4, 2])[0]
        if op == "S":
            i = pick(True, False)
            end = cursor.get(i, 0)
            length = rng.choice([0, 1, 1, 2, 7, 8, 9, window // 3, window // 2, size,
                                 rng.randint(0, window)])
            how = rng.random()
            if how < 0.55:
                offset = end
            elif how < 0.7:
                offset = max(0, end - rng.randint(0, window))
            else:
                offset = end + rng.choice([1, 7, 8, 9, rng.randint(1, window)])
            if rng.random() < 0.3:
                # fill what is behind
                offset = rng.randint(0, end + 1)
            if rng.random() < 0.99:
                # within what was announced, mostly
                length = max(0, min(length, end + window // 2 - offset))
                offset = min(offset, end + window // 2)
            fin = int(rng.random() < 0.05)
            if i in ended or (fin and offset + length < highest.get(i, 0)):
                if rng.random() < 0.97:
                    fin = 0
                    length = max(0, min(length, highest.get(i, 0) - offset))
                    offset = min(offset, highest.get(i, 0))
            if fin:
                ended.add(i)
            highest[i] = max(highest.get(i, 0), offset + length)
            if offset <= end:
                cursor[i] = max(end, offset + length)
            corrupt = rng.randint(1, 200) if rng.random() < 0.002 else 0
            out.append(f"S {i} {offset} {length} {fin} {corrupt}")
        elif op == "R":
            i = pick(True, False)
            final = highest.get(i, 0)
            if i not in ended:
                final += rng.choice([0, 0, 1, rng.randint(0, window // 2)])
            if rng.random() < 0.02:
                final = max(0, final - 1)
            ended.add(i)
            highest[i] = max(highest.get(i, 0), final)
            out.append(f"R {i} {rng.randint(0, 9)} {final}")
        elif op in "PKT":
            i = pick(op == "T", op != "T")
            out.append(f"{op} {i} {rng.randint(0, 9)}")
        elif op == "M":
            out.append(f"M {rng.randint(0, 60) * size // rng.choice([1, 2])}")
        elif op == "N":
            out.append(f"N {pick(False, True)} {rng.randint(0, 30) * size // rng.choice([1, 2, 3])}")
        elif op == "X":
            big = rng.choice([rng.randint(0, 12)] * 60 + [1 << 60, (1 << 60) + 1])
            out.append(f"X {rng.randint(0, 1)} {big}")
        elif op == "V":
            out.append(f"V {rng.choice([1, 7, size, 10**6, 10**6])} {rng.choice([0, 0, 0, 9, size // 2])}")
        elif op == "O":
            bidi = rng.randint(0, 1)
            opened = my_bidi if bidi else my_uni
            if len(opened) < peer[4 if bidi else 5]:
                opened.append(mine + 4 * len(opened) + (0 if bidi else 2))
            out.append(f"O {bidi}")
        elif op in "HD":
            out.append(f"{op} {pick(True, True)}")
        elif op == "W":
            length = rng.choice([0, 1, 5, size // 2, bufsize, bufsize + 1, 3 * bufsize,
                                 rng.randint(0, 2 * bufsize)])
            out.append(f"W {pick(False, True)} {length} {int(rng.random() < 0.2)} {rng.randint(0, 255)}")
        elif op in "GL":
            out.append(f"{op} {rng.choice([0, 1, 5, 20, size // 2, size, 3 * size, 10**7, 10**7])}")
        elif op in "AZ":
            out.append(f"{op} {rng.choice([0, 0, 1, rng.randint(0, 99)])}")
        else:
            out.append(f"Q {rng.choice([1, bufsize, 3 * bufsize, 100 * bufsize])}")
    return ";".join(out)


def run(harness, bufsize, cases):
    """The cases with C's answers, as the test reads them."""
    done = subprocess.run([harness, str(bufsize)], input="".join(c + "\n" for c in cases),
                          capture_output=True, text=True, timeout=300)
    blocks = done.stdout.split("\n.\n")[:-1]
    if done.returncode != 0 or len(blocks) != len(cases):
        print(f"harness ended with {done.returncode} in case:\nB {bufsize}\n{cases[len(blocks)]}",
              file=sys.stderr)
    text = [f"B {bufsize}"]
    for c, block in zip(cases, blocks):
        text.append(c)
        text.append(block + "\n.")
    return "\n".join(text) + "\n", len(blocks)


def main():
    harness = sys.argv[1]
    if "--compare" not in sys.argv:
        rng = random.Random(1)
        text = ""
        for bufsize in SIZES:
            text += run(harness, bufsize, [case(rng, bufsize, 40) for _ in range(15)])[0]
        with open(os.path.join(HERE, "c_streams.txt"), "w") as f:
            f.write(text)
        return
    seconds = float(sys.argv[sys.argv.index("--compare") + 1])
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 1
    rng = random.Random(seed)
    end = time.time() + seconds
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "cases")
        while time.time() < end:
            bufsize = rng.choice(SIZES + [16384])
            cases = [case(rng, bufsize, rng.choice([20, 60, 200])) for _ in range(100)]
            text, count = run(harness, bufsize, cases)
            with open(path, "w") as f:
                f.write(text)
            test = subprocess.run(
                ["cargo", "test", "-q", "-p", "hap-quic", "--", "--ignored", "compare_with_c", "--nocapture"],
                env={**os.environ, "STREAMS_CASES": path}, capture_output=True, text=True, cwd=HERE)
            total += count
            if test.returncode != 0:
                print(test.stdout[-3000:], test.stderr[-3000:])
                sys.exit(1)
    print(f"{total} cases agree")


if __name__ == "__main__":
    main()
