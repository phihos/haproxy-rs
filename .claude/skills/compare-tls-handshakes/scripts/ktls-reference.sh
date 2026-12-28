#!/bin/bash
# A second reference which can use kTLS: OpenSSL 3.5.10 with enable-ktls (the OpenSSL of the reference is built
# no-ktls, so the reference never hands anything to the kernel) and HAProxy of the reference's commit against it.
#     ktls-reference.sh [DIR]     # several minutes; DIR/haproxy-ktls, default /var/tmp/haproxy-rs-ktls-ref
set -e
d=${1:-/var/tmp/haproxy-rs-ktls-ref}
up=$(python3 -B "$(dirname "$0")/../../catch-up/scripts/port.py" where | grep -o '/[^ ]*' | head -1)
up=${up%/*}
mkdir -p $d
rm -rf $d/openssl-src $d/haproxy $d/openssl
cp -r $up/openssl-3.5.10-src $d/openssl-src
cd $d/openssl-src
make distclean >/dev/null 2>&1 || true
./Configure --prefix=$d/openssl --openssldir=/usr/lib/ssl --libdir=lib enable-ktls no-apps no-tests no-docs no-shared no-module >/dev/null
make -j2 build_libs >../openssl.log 2>&1
make install_dev >>../openssl.log 2>&1
mkdir $d/haproxy
cd $up/ref
cp -r Makefile VERSION VERDATE SUBVERS include src addons dev admin $d/haproxy/
cd $d/haproxy
find . -name '*.o' -delete
make -j2 TARGET=linux-glibc USE_OPENSSL=1 USE_LUA=1 USE_QUIC=1 USE_PROMEX=1 USE_PCRE2=1 SSL_INC=$d/openssl/include SSL_LIB=$d/openssl/lib >../haproxy.log 2>&1
strip -o $d/haproxy-ktls haproxy
rm -rf $d/openssl-src $d/haproxy
echo built
