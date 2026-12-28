#!/bin/sh
# Builds the `openssl` program of the reference's OpenSSL (3.5, which has ML-KEM; the system's 3.0 has not) into the file
# named, from a copy of its source tree, which was configured with `no-apps`. About a minute.
set -e
out=${1:?file to write}
src=$(ls -d /home/user/upstream/openssl-3.*-src)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -a "$src" "$work/ssl"
cd "$work/ssl"
# progs.pl takes the commands from the build's object list, which `no-apps` leaves empty: give it the files.
python3 - <<'PY'
text = open('apps/progs.pl').read()
start, end = text.index('my @openssl_source'), text.index('foreach my $filename (@openssl_source)')
text = text[:start] + 'my @openssl_source = grep { !m!progs|cmp_mock! } glob("apps/*.c");\n' + text[end:]
open('apps/progs2.pl', 'w').write(text)
PY
perl -I. -Mconfigdata apps/progs2.pl -H apps/openssl > apps/progs.h
perl -I. -Mconfigdata apps/progs2.pl -C apps/openssl > apps/progs.c
gcc -O1 -w -Iinclude -I. -Iapps/include -Iapps $(ls apps/*.c apps/lib/*.c | grep -vE 'vms|win32|tsget') libssl.a libcrypto.a -ldl -lpthread -o "$work/openssl"
strip "$work/openssl"
cp "$work/openssl" "$out"
