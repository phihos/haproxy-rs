#!/bin/bash
# Run one configuration (with its Lua scripts) in the reference and in ours, send requests, diff answers and output.
#   apidiff.sh <reference haproxy> <our haproxy> <cfg> <port> <path>...
# Leaves ref.ans, ref.log, ours.ans and ours.log in the current directory. LOAD in the cfg is replaced by
# lua-load and then by lua-load-per-thread. For TCP or timing cases write a Python client like the requests here.
ref=$1 ours=$2 cfg=$3 port=$4
shift 4
for load in lua-load lua-load-per-thread; do
  echo "== $load"
  sed "s/LOAD/$load/" "$cfg" > apidiff.cfg
  for side in ref:"$ref" ours:"$ours"; do
    name=${side%%:*}
    timeout 4 "${side#*:}" -db -f apidiff.cfg > "$name.out" 2>&1 &
    sleep 0.6
    for path in "$@"; do
      echo "== $path"
      curl -s -m2 -i "http://127.0.0.1:$port$path" | tr -d '\r' | grep -v '^date'
    done > "$name.ans"
    wait
    grep -v 'NOTICE\|started as the root\|bool-sample' "$name.out" |
      sed -e 's/([0-9]*)/(P)/g' -e 's/0x[0-9a-f]*/X/g' > "$name.log"
  done
  echo "--- answers"; diff ref.ans ours.ans
  echo "--- output"; diff ref.log ours.log
done
rm -f apidiff.cfg
