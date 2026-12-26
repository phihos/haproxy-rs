#!/bin/bash
# Runs whole case files at the same time, each for one or more builds, and
# prints one line per file and build: which cases differ from the reference.
# The scripts wait far more than they compute, so ten at once keep the machine
# almost idle and give the verdicts of runs in turn.
#
#   cases.sh OUT_DIR "BUILD..." FILE...       FILE as in cases_FILE.py, or a path
#   JOBS=6 cases.sh /tmp/x "base target/debug/haproxy" h2 h2_frames h2b tcp
#
# OUT_DIR/FILE.BUILDNUMBER has the full output.
here=$(cd "$(dirname "$0")" && pwd)
out=$1 builds=$2; shift 2; mkdir -p "$out"
one() {
    build=$1 number=$2 file=$3 name=$(basename "$3" .py); name=${name#cases_}
    [ -f "$file" ] || file=$here/cases_$file.py
    case $name in
        h2b*) driver=h2backend.py ;;
        h2*|ct*) driver=h2frames.py ;;
        tcp*|proxy) driver=tcp.py ;;
        *) driver=exchange.py ;;
    esac
    log=$out/$name.$number start=$SECONDS
    OURS=$build timeout 280 python3 -B "$here/$driver" "$file" >"$log" 2>&1
    echo "$name $(basename "$build") exit $? $((SECONDS - start))s: $(grep -E ' differ' "$log" | tail -1) $(grep '^===' "$log" | sort | tr '\n' ' ')"
}
export -f one; export here out
for file; do n=0; for build in $builds; do n=$((n + 1)); echo "$(realpath "$build") $n $file"; done; done |
    xargs -P "${JOBS:-10}" -L1 bash -c 'one "$@"' _ | sort
