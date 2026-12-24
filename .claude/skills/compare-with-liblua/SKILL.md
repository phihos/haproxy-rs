---
name: compare-with-liblua
description: Run Lua scripts with the reference's liblua5.4 (through ctypes, no C) and with hap-lua, record expected output as test data, and fuzz for differences. Use for any work on crates/hap-lua, such as the standard library or the HAProxy Lua API's use of the interpreter.
---
# Compare hap-lua with liblua

The reference links `/usr/lib/.../liblua5.4`; that library is the specification of the interpreter.

```sh
S=.claude/skills/compare-with-liblua/scripts
python3 -B $S/liblua.py run /tmp/x.lua                  # what liblua does
cargo run -q -p hap-lua --example lua-run -- /tmp/x.lua # what we do
python3 -B $S/liblua.py run /tmp/x.lua 16777216          # with a memory limit; lua-run takes the same argument
python3 -B $S/liblua.py record crates/hap-lua/tests/data/*.lua   # after adding cases
cargo build --release -p hap-lua --example lua-run && python3 -B $S/fuzz.py mutate 5000 1   # also: expr, program
```

`tests/data/<group>.lua` holds cases introduced by `--- name`; `tests/corpus.rs` runs them against the recorded `.out`.
`LUA_CORPUS_TRACE=1` with `--nocapture` prints each case name before it runs (to find one that hangs).

A new library: register it with `hap_lua::register` (see `src/stdlib/`), add it to `LIBS` in `liblua.py`, open it in
`examples/lua-run.rs` and `tests/corpus.rs`. A library function that calls Lua returns `Action::Call` and continues in a
closure; keep Lua values on the stack, never in the closure (the collector does not see them). `yieldable: false` gives
C's `attempt to yield across a C-call boundary`.

## Memory limit

Sizes counted are only roughly C's, so compare what a script sees (which error, whether it can go on), not the point
where it fails. `load` returns `nil, not enough memory` instead of raising: a loop that stores its result spins in both.
Test with limits of some hundred KB and an instruction hook, so a failure cannot hang the unit tests.

## Where C itself is not reproducible: keep these out of recorded cases

- Order of `pairs` over string keys, and `#t` or rehashing once string keys share a table with integers: liblua seeds
  its string hash at random. Addresses in `tostring`.
- When a finalizer or a weak entry goes, unless the script calls `collectgarbage()` and no other live register holds
  the object (hold objects in a local table, then drop the table).
- `upvalue_table[a < b]` reads a stale register in liblua 5.4.6 (its code generator loads the table inside the jump).
  We generate the same code, so the error matches when the stale value does; do not record other variants.
- `load(function() return 1 end)` never ends.

## Reading the source

`curl https://www.lua.org/ftp/lua-5.4.6.tar.gz` into an empty directory under /tmp. `lcode.c`, `ldebug.c` (names in
messages) and `lvm.c` answer most questions. Ubuntu builds with `LUA_COMPAT_5_3` (`__le` falls back to `__lt`).

To shake out rooting bugs, set `threshold` to 0 in `set_threshold` (gc.rs) for one test run and skip the deep
recursion cases; only timing of finalizers and weak entries may then differ.
