#!/bin/sh
# Links a C harness against the objects of the reference build.
#   link-harness.sh HARNESS.c OUTPUT [src/replaced.o...]
# The objects named are left out: a harness which includes their C file sees its static variables and functions.
# Writes only OUTPUT and temporary files; the reference directory is not changed.
# COVERAGE=<dir> compiles the harness sources with --coverage and leaves the objects in <dir> for gcov.
set -eu
src=$(realpath "$1")
dir_of_harness=$(dirname "$src")
out=$(realpath -m "$2")
shift 2
repo=$(cd "$(dirname "$0")" && git rev-parse --show-toplevel)
ref=$(python3 -B "$repo/.claude/skills/catch-up/scripts/port.py" where | sed -n 's/^C reference[^:]*: //p')
cov=
if [ -n "${COVERAGE:-}" ]; then
	tmp=$(realpath "$COVERAGE")
	cov=--coverage
else
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
fi
cd "$ref"
# the options the reference was built with, to get its flags and link line
options="TARGET=linux-glibc $(./haproxy -vv | sed -n 's/^ *OPTIONS = //p')"
# a reference built against a private OpenSSL (see port.py) needs it again
ssl=$(./haproxy -vv | sed -n 's/^Built with SSL library version : OpenSSL \([0-9.]*\).*/\1/p')
dir=$(dirname "$ref")/openssl-$ssl
if [ -n "$ssl" ] && [ -d "$dir/lib" ]; then
	options="$options SSL_INC=$dir/include SSL_LIB=$dir/lib"
fi
compile=$(make -n $options -W src/h1.c src/h1.o | grep ' -c -o src/h1\.o src/h1\.c' | tail -1)
link=$(make -n $options -W src/h1.c haproxy | grep '^cc .* -o haproxy ')
${compile%% -c -o src/h1.o*} -I "$ref/src" $cov -c -o "$tmp/harness.o" "$src"
# EXTRA_SOURCES: more translation units of the harness. Two C files of the reference cannot be included in one
# (pool and trace names clash); include each in its own.
extra=
n=0
for more in ${EXTRA_SOURCES:-}; do
	n=$((n + 1))
	${compile%% -c -o src/h1.o*} -I "$ref/src" $cov -c -o "$tmp/extra$n.o" "$dir_of_harness/$more"
	extra="$extra $tmp/extra$n.o"
done
objcopy --redefine-sym main=haproxy_main src/haproxy.o "$tmp/nomain.o"
link=$(printf '%s\n' "${link%%;*}" | sed "s| src/haproxy.o | $tmp/nomain.o $tmp/harness.o$extra |; s| -o haproxy | -o $out |")
for object in "$@"; do
	link=$(printf '%s\n' "$link" | sed "s| $object | |")
done
# LDFLAGS adds options to the link, such as -Wl,--wrap=RAND_bytes to replace what the reference calls
eval "${link%% -o *} $cov ${LDFLAGS:-} -o ${link#* -o }"
echo "$out"
