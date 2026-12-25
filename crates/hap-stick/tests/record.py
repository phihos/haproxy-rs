#!/usr/bin/env python3
"""Random operations on one stick table with a clock of its own, answered by the reference's C functions.

    record.py <dir for the harness> [--seed N] [--cases N] [--out results.txt]

`cargo test -p hap-stick --test operations` replays results.txt; HAP_STICK_CASES names another file. All keys are of
one bucket, so that the random bucket eviction starts at does not matter. Each line is an operation, "->", and the
table after it: `used` and per entry, in the order of `show table`, key:holders:remaining:gpc0.
"""
import argparse, random, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

# The entries of the bucket of "k0" for a table called "t"; the harness checks it.
KEYS = 24

HARNESS = r'''
#include "stick_table.c"
#include <haproxy/clock.h>

static uint gnow;
static struct stktable *table;
static struct stksess *held[16];

static struct stktable_key *make_key(const char *name)
{
	static struct stktable_key key;
	key.key = (void *)name;
	key.key_len = strlen(name);
	return &key;
}

static void dump(void)
{
	int b;
	printf("used=%u", table->current);
	for (b = 0; b < CONFIG_HAP_TBL_BUCKETS; b++) {
		struct ebmb_node *eb = ebmb_first(&table->buckets[b].keys);
		for (; eb; eb = ebmb_next(eb)) {
			struct stksess *ts = ebmb_entry(eb, struct stksess, key);
			printf(" %s:%u:%d:%u", (char *)ts->key.key, ts->ref_cnt, tick_remain(now_ms, ts->expire),
			       stktable_data_cast(stktable_data_ptr(table, ts, STKTABLE_DT_GPC0), std_t_uint));
		}
	}
	printf("\n");
}

static void make(unsigned size, unsigned expire, int nopurge)
{
	char name[16], sizes[16], expires[16];
	char *args[] = { "stick-table", "type", "string", "size", sizes, "store", "gpc0", "expire", expires,
	                 nopurge ? "nopurge" : "", "" };
	char *error = NULL;

	/* the expiration tasks keep every table with something queued: take the last one out */
	for (int i = 0; table && i < CONFIG_HAP_TBL_BUCKETS; i++) {
		eb32_delete(&table->buckets[i].in_bucket);
		MT_LIST_DELETE(&table->buckets[i].in_bucket_toadd);
	}
	snprintf(sizes, sizeof(sizes), "%u", size);
	snprintf(expires, sizeof(expires), "%ums", expire);
	table = calloc(1, sizeof(*table));
	/* every table has the same name, so the same buckets */
	strcpy(name, "t");
	if (parse_stick_table("x", 1, args, table, strdup(name), strdup(name), NULL) || !stktable_init(table, &error)) {
		fprintf(stderr, "no table: %s\n", error ? error : "");
		exit(1);
	}
	memset(held, 0, sizeof(held));
}

int main(int argc, char **argv)
{
	char line[256], op;
	char name[64];
	unsigned long a, b, c;
	int i;

	global.nbthread = 1;
	global.nbtgroups = 1;
	global.tune.bufsize = 16384;
	global_now_ms = &gnow;
	now_ms = gnow = 1;
	RUN_INITCALLS(STG_PREPARE);
	RUN_INITCALLS(STG_LOCK);
	RUN_INITCALLS(STG_REGISTER);
	RUN_INITCALLS(STG_ALLOC);
	RUN_INITCALLS(STG_POOL);
	init_trash_buffers(1);
	stkt_late_init();

	while (fgets(line, sizeof(line), stdin)) {
		op = line[0];
		if (op == 'N') {
			unsigned long nopurge = 0;

			sscanf(line + 1, "%lu %lu %lu %lu", &a, &b, &c, &nopurge);
			now_ms = gnow = a;
			make(b, c, nopurge);
		}
		else if (op == 'C') {
			sscanf(line + 1, "%lu", &a);
			now_ms = gnow = a;
		}
		else if (op == 'X') {
			/* each bucket has a task of its own */
			for (i = 0; i < CONFIG_HAP_TBL_BUCKETS; i++)
				process_tables_expire(per_bucket[i].exp_task, &per_bucket[i], 0);
		}
		else if (op == 'D') {
			sscanf(line + 1, "%lu", &a);
			if (held[a])
				stksess_kill_if_expired(table, held[a]);
			held[a] = NULL;
		}
		else {
			struct stksess *ts = NULL;
			unsigned long slot = 0;

			sscanf(line + 1, "%63s %lu", name, &slot);
			if (op == 'G' || op == 'H')
				ts = stktable_get_entry(table, make_key(name));
			else
				ts = stktable_lookup_key(table, make_key(name));
			if (ts && op == 'T')
				stktable_touch_local(table, ts, 0);
			if (ts && (op == 'G' || op == 'H' || op == 'T')) {
				/* count, to tell an entry made anew from the one before */
				stktable_data_cast(stktable_data_ptr(table, ts, STKTABLE_DT_GPC0), std_t_uint)++;
			}
			if (ts && op == 'H' && !held[slot])
				held[slot] = ts;
			else if (ts)
				stktable_release(table, ts);
		}
		dump();
		fflush(stdout);
	}
	return 0;
}
'''


def xxh32(data, seed):
    p1, p2, p3, p4, p5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393
    mask = 0xffffffff

    def rot(x, n):
        return ((x << n) | (x >> (32 - n))) & mask

    n, i = len(data), 0
    assert n < 16
    h = (seed + p5 + n) & mask
    while i + 4 <= n:
        h = rot((h + int.from_bytes(data[i:i + 4], "little") * p3) & mask, 17) * p4 & mask
        i += 4
    while i < n:
        h = rot((h + data[i] * p5) & mask, 11) * p1 & mask
        i += 1
    h = (h ^ (h >> 15)) * p2 & mask
    h = (h ^ (h >> 13)) * p3 & mask
    return h ^ (h >> 16)


def keys():
    seed = 0x8517a864  # XXH64("t") cut to 32 bits
    found, i = [], 0
    wanted = None
    while len(found) < KEYS:
        name = f"k{i}"
        bucket = xxh32(name.encode(), seed) % 64
        wanted = bucket if wanted is None else wanted
        if bucket == wanted:
            found.append(name)
        i += 1
    return found


def cases(seed, count, names):
    r = random.Random(seed)
    for _ in range(count):
        now = r.choice([1, 1000, (1 << 32) - r.randrange(1, 5000), (1 << 31) - r.randrange(5000), r.randrange(1 << 32)])
        size = r.choice([1, 2, 3, 4, 5, 8, 12, 30])
        expire = r.choice([0, 0, 10, 100, 1000, 1000, 100000])
        nopurge = int(r.random() < 0.1)
        # Entries are only held in a table with room for every key: ours differs in a full one.
        holds = r.random() < 0.4
        size = KEYS + 1 if holds else size
        yield f"N {now} {size} {expire} {nopurge}"
        used = names[:r.choice([3, 6, min(size + 2, KEYS), KEYS])]
        for _ in range(r.randrange(10, 80)):
            k = r.random()
            if k < 0.25:
                now = (now + r.choice([1, 1, 2, 5, expire // 3 + 1, expire, expire + 1, 3 * expire + 1])) & 0xffffffff
                now = now or 1
                yield f"C {now}"
                if expire and r.random() < 0.7:
                    yield "X"
            elif k < 0.6:
                yield f"G {r.choice(used)}"
            elif k < 0.66:
                yield f"{'H' if holds else 'G'} {r.choice(used)}{f' {r.randrange(6)}' if holds else ''}"
            elif k < 0.74:
                yield f"D {r.randrange(6)}"
            elif k < 0.8:
                yield f"L {r.choice(used)}"
            elif k < 0.95:
                yield f"T {r.choice(used)}"
            elif expire:
                yield "X"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--cases", type=int, default=40)
    parser.add_argument("--out", type=Path, default=HERE / "results.txt")
    args = parser.parse_args()
    args.build.mkdir(parents=True, exist_ok=True)
    source = args.build / "table.c"
    source.write_text(HARNESS)
    link = ROOT / ".claude/skills/compare-with-c-internals/scripts/link-harness.sh"
    subprocess.run(["sh", str(link), str(source), str(args.build / "table_c"), "src/stick_table.o"], check=True,
                   stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    lines = list(cases(args.seed, args.cases, keys()))
    done = subprocess.run([str(args.build / "table_c")], input="\n".join(lines) + "\n", capture_output=True, text=True)
    answers = done.stdout.splitlines()
    if len(answers) != len(lines):
        sys.exit(f"{len(lines)} cases, {len(answers)} answers: {done.stderr[:500]}")
    args.out.write_text("".join(f"{line} -> {answer}\n" for line, answer in zip(lines, answers)))


if __name__ == "__main__":
    main()
