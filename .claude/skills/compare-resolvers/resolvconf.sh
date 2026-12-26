#!/bin/sh
# resolvconf.sh <reference haproxy> <our haproxy>
# `-c` of both with made-up /etc/resolv.conf files, each in a mount namespace of
# its own (needs root). Prints what differs; nothing means all are equal.
set -u
ref=$(realpath "$1"); our=$(realpath "$2"); d=$(mktemp -d /tmp/resolvconf.XXXXXX)
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
base='defaults\n\ttimeout connect 1s\n\ttimeout client 1s\n\ttimeout server 1s\n'
printf "${base}resolvers r\n\tparse-resolv-conf\n" > explicit.cfg
printf "${base}resolvers r\n\tnameserver 127.0.0.1 127.0.0.1:53\n\tparse-resolv-conf\n\tparse-resolv-conf\n" > twice.cfg
printf "${base}backend b\n\tserver s 127.0.0.1:1 resolvers default\n" > implicit.cfg
printf "global\n\thttpclient.resolvers.disabled on\nresolvers r\n\tparse-resolv-conf\n" > disabled.cfg
printf 'nameserver\nnameserver zz..bad\nnameserver 10.0.0.1\nnameserver 10.0.0.1\nnameserver fe80::1%%lo\nnameserverx 1.2.3.4\nnameserver localhost\nnameserver 127.0.0.1\n' > mixed
: > empty
# Addresses C takes but cannot name the TCP fallback after.
printf 'nameserver *\n' > star
printf 'nameserver [::1]\n' > brackets
# A socket in the file's place cannot be opened, also by root.
python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("closed")'
for conf in mixed empty star brackets closed; do
    for cfg in *.cfg; do
        for exe in ref our; do
            eval "bin=\$$exe"
            unshare -m sh -c "mount --bind $d/$conf /etc/resolv.conf && timeout 10 '$bin' -c -f $cfg" > $exe.out 2>&1
            echo "exit $?" >> $exe.out
            sed -i -e 's/ *([0-9]*) :/ :/' -e '/path to executable/d' $exe.out
        done
        cmp -s ref.out our.out || { echo "== $conf $cfg"; diff ref.out our.out; }
    done
done
