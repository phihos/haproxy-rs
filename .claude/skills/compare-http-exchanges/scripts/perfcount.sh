#!/bin/bash
# perfcount.sh BINARY THREADS : system calls, context switches and CPU per new connection, `wrk` 64 at a time
# with `Connection: close`, as newconn.py loads it. BINARY may be the reference.
P=/usr/lib/linux-tools/6.8.0-163-generic/perf
d=$(mktemp -d)
port=$((20000+RANDOM%10000))
printf 'global\n maxconn 4000\n nbthread %s\ndefaults\n mode http\n timeout client 30s\nfrontend l\n bind 127.0.0.1:%s\n http-request return status 200 content-type text/plain string ok\n' $2 $port > $d/c
cores=0-3; [ $2 = 1 ] && cores=0
taskset -c $cores $1 -db -f $d/c >/dev/null 2>&1 &
pid=$!
sleep 0.5
ev=""
for e in accept4 epoll_wait futex sched_yield epoll_ctl recvfrom sendto close; do ev="$ev -e syscalls:sys_enter_$e"; done
$P stat -x, -o $d/s $ev -e syscalls:sys_exit_accept4 --filter 'ret<0' -e syscalls:sys_exit_epoll_wait --filter 'ret==0' -e raw_syscalls:sys_enter -e context-switches -e task-clock -p $pid -- sleep 3.3 &
st=$!
sleep 0.2
n=$(taskset -c 1,2 wrk -t2 -c64 -d3s -H "Connection: close" http://127.0.0.1:$port/ | awk '/requests in/{print $1}')
wait $st; kill $pid; wait $pid
echo "$(basename $(dirname $1))/$(basename $1) t=$2 conns=$n"
awk -F, -v n=$n 'NF>3 && $3!="" {e=$3; sub(/syscalls:sys_/,"",e); if (e=="task-clock") printf "  %-22s %6.2f us/conn\n", e, $1*1000/n; else printf "  %-22s %6.2f/conn\n", e, $1/n}' $d/s
rm -rf $d
