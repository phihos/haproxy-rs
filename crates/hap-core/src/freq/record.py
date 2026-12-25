#!/usr/bin/env python3
"""Random operations on one frequency counter, answered by the reference's C functions.

    record.py <dir for the harness> [--seed N] [--cases N] [--out results.txt]

Each line of the result is an operation, "->", what C returned and the counter after it. `cargo test -p hap-core freq`
replays results.txt; HAP_FREQ_CASES names another file to replay.
"""
import argparse, random, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]

HARNESS = r'''
#include <stdio.h>
#include <string.h>
#include <haproxy/api.h>
#include <haproxy/freq_ctr.h>
#include <haproxy/clock.h>
static uint gnow;
int main(int argc, char **argv)
{
	struct freq_ctr c = {0};
	char op; unsigned long now, period, a, b;
	global_now_ms = &gnow;
	while (scanf(" %c %lu %lu %lu %lu", &op, &now, &period, &a, &b) == 5) {
		unsigned long long r = 0;
		now_ms = now; gnow = now;
		switch (op) {
		case 'N': memset(&c, 0, sizeof(c)); break;
		case 'U': r = update_freq_ctr_period(&c, period, a); break;
		case 'R': r = read_freq_ctr_period(&c, period); break;
		case 'M': r = freq_ctr_remain_period(&c, period, a, b); break;
		case 'D': r = next_event_delay_period(&c, period, a, b); break;
		case 'O': r = freq_ctr_overshoot_period(&c, period, a); break;
		}
		printf("%llu %u %u %u\n", r, c.curr_tick, c.curr_ctr, c.prev_ctr);
	}
	return 0;
}
'''


def cases(seed, count):
    r = random.Random(seed)
    for _ in range(count):
        yield "N 0 0 0 0"
        period = r.choice([1, 2, 7, 10, 100, 1000, 1000, 10000, 60000, 86400000, 2147483647, r.randrange(1, 5000)])
        now = r.choice([0, 1, r.randrange(1 << 32), (1 << 32) - r.randrange(1, 3000), (1 << 31) - r.randrange(3000)])
        for _ in range(r.randrange(5, 30)):
            k = r.random()
            if k < 0.55:
                now += r.randrange(0, max(2, period // 3))
            elif k < 0.75:
                now += r.randrange(0, period * 3 + 2)
            elif k < 0.82:
                now += period
            elif k < 0.86:
                now += period * 2
            elif k < 0.90:
                now -= r.randrange(0, period + 2)
            elif k < 0.93:
                now += r.randrange(1 << 32)
            now &= 0xffffffff
            op = r.choice("UUUURRMDO")
            inc = r.choice([0, 1, 1, 1, 2, 5, 100, 65536, r.randrange(1 << 20), 0xffffffff if r.random() < 0.1 else 3])
            limit = r.choice([0, 1, 2, 3, 10, 1000, r.randrange(1 << 20), 0xffffffff if r.random() < 0.1 else 7])
            pending = r.choice([0, 0, 1, 2, 100])
            yield f"{op} {now} {period} {inc if op == 'U' else limit} {pending}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--cases", type=int, default=60)
    parser.add_argument("--out", type=Path, default=HERE / "results.txt")
    args = parser.parse_args()
    args.build.mkdir(parents=True, exist_ok=True)
    source = args.build / "freq.c"
    source.write_text(HARNESS)
    link = ROOT / ".claude/skills/compare-with-c-internals/scripts/link-harness.sh"
    subprocess.run(["sh", str(link), str(source), str(args.build / "freq_c")], check=True, stderr=subprocess.DEVNULL)
    lines = list(cases(args.seed, args.cases))
    done = subprocess.run([str(args.build / "freq_c")], input="\n".join(lines) + "\n", capture_output=True, text=True,
                          check=True)
    answers = done.stdout.splitlines()
    if len(answers) != len(lines):
        sys.exit(f"{len(lines)} cases, {len(answers)} answers")
    args.out.write_text("".join(f"{line} -> {answer}\n" for line, answer in zip(lines, answers)))


if __name__ == "__main__":
    main()
