#!/bin/sh
# Strips a linked binary and keeps the names of its functions, compressed, in
# its `.gnu_debugdata` section, which traces, gdb and `MINIDEBUG` read.
# C: scripts/minidbg.sh, which does the same after linking.
#
# usage: minidebug.sh <binary> [<output>]      (without <output>, in place)
#
# Needs nm, objcopy and strip of binutils, and xz.
set -eu

die() { echo "minidebug: $1" >&2; exit 1; }

[ $# = 1 ] || [ $# = 2 ] || die "usage: $0 <binary> [<output>]"
binary=$1
output=${2:-$1}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

nm --format=posix --defined-only "$binary" 2>/dev/null |
	awk '$2 == "T" || $2 == "t" { print $1 }' | sort -u > "$work/functions"
[ -s "$work/functions" ] || die "$binary names no functions: is it stripped already?"

# The table is an ELF file of the same addresses with these symbols alone.
objcopy --only-keep-debug "$binary" "$work/debug"
objcopy -S --remove-section .gdb_index --remove-section .comment \
	--keep-symbols="$work/functions" "$work/debug" "$work/table"
xz -9 "$work/table"

strip --strip-all -o "$work/stripped" "$binary"
objcopy --add-section .gnu_debugdata="$work/table.xz" "$work/stripped" "$work/done"
chmod --reference="$binary" "$work/done"
mv -f "$work/done" "$output"
