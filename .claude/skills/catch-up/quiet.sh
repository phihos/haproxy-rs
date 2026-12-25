#!/bin/bash
# One gate run or time measurement at a time on this machine, ahead of builds and other work:
#   quiet.sh COMMAND...      waits for its turn (an hour at most), then runs the command with priority
# Do not wait for a low load instead: with several people at work it never comes.
exec 9>/tmp/haproxy-rs-gate.lock
flock -w 3600 9 || { echo "no turn within an hour" >&2; exit 75; }
nice -n -10 "$@" 9>&-
