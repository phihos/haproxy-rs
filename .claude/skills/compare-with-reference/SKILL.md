---
name: compare-with-reference
description: Run many command lines through the C reference haproxy and ours and diff exit status, stdout and stderr. Use to check command-line handling, -c, -cc and diagnostics, or to find out how the reference behaves for a list of inputs.
---
# Compare command lines with the reference

```sh
cargo build
printf '%s\n' "-cc 'streq(a,b)'" 'X=1 -c -f a.cfg' > /tmp/cases
python3 -B .claude/skills/compare-with-reference/scripts/compare.py /tmp/cases --files /tmp/inputs
```

One case per line: arguments only, shell quoting, optional leading `NAME=VALUE`. `--files DIR` puts config files into each
case's working directory. For whole `port/configs/*.cfg` cases, call `compare()` of
`.claude/skills/catch-up/scripts/configs.py` as `port.py check` does.

## Random configuration lines

For the keywords of a section, `fuzz_config.py` finds what reading the C source missed (absent argument-count checks,
exit codes, order of checks):

```sh
cargo build
printf '{"head": "global\\n", "keywords": ["maxconn", "stats socket"], "values": ["/tmp/s", "level"]}' > /tmp/spec
python3 -B .claude/skills/compare-with-reference/scripts/fuzz_config.py /tmp/spec --count 3000 --seed 1
```

`ignore` in the spec is a regex of output lines that may differ (thread counts depend on parts not built yet:
`usable CPUs detected|Created .* threads`). Sections we do not have yet make every case differ: do not use them in `head`.
3000 cases take about 4 minutes; keep a run under the 10 minute limit of a command.

Do not put keywords with side effects in `keywords` (paths that are written, `force-cfg-parser-pause` with long times).

## "did you mean" ties

The first registered keyword wins, so a keyword table is in C's registration order: the link order of the objects,
`$(OPTIONS_OBJS)` (the `OPTIONS_OBJS +=` lines of the Makefile, top to bottom) then `$(OBJS)`, and the order within a file.
A suggestion naming a keyword we do not implement yet is an expected difference.

## Reference behaviour that looks like a bug and is not

- `-c` reads the configuration twice: a discovery pass (only `global` keywords flagged for it; errors end the process
  there) and then everything. So a keyword's message can come from either pass, and `setenv` from pass one is visible in
  pass two.
- `-cc` tokenizes its argument in place: a variable longer than its `$NAME` overwrites unread input ("Unmatched quote").
- A `${NAME-default}` on the first line that needs the word buffer is parsed twice and reports an unmatched brace.
- Test each new message on a line that is not the first of its file for that reason.
- `-c` also runs a good part of start-up: a `global stats socket` makes it exit 0 (the listener counts), some keywords
  load files then, `tune.bufsize 1` fails on the default error files, `cpu-map` warns about unmapped threads.
- After a fatal error, "already specified" may come from a value C left uninitialised (`parse_size_err()`).

For parsers, also generate a few thousand random cases from the syntax's special characters and compare those: a script of
thirty lines around `subprocess.run` of both binaries finds what hand-written cases miss. Run both with the same small `env`.
