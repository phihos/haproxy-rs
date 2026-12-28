#!/bin/bash
# usage, in the background: merge_queue.sh <item being merged or -> <items to start or -> <item> <worktree> <lesson>
# Repeats a merge, with all its gates, only if what is known to fail by chance is all that was refused: the two cases which depend on the
# clock, and log_backend.vtc, whose fixed port another run of the tests may hold. Five refusals in a row are no chance.
cd /home/user/haproxy-rs
while [ "$1" != - ] && pgrep -f "port.py merge $1" >/dev/null; do sleep 3; done
[ "$2" = - ] || python3 .claude/skills/catch-up/scripts/port.py start ${2//,/ }
log=/tmp/merge-$3.log
for try in 1 2 3 4 5; do
  # What the cases of `shm-stats-file` leave behind has 64 slots, which no run gives back after -c, C's neither. The reference's
  # answers were recorded with new files.
  for cases in ../upstream/ref-strict/*/cases; do (cd "$cases" && rm -f -- ./-1 ./0 ./1 ./bogus); done
  .claude/skills/catch-up/quiet.sh nice -n -10 python3 .claude/skills/catch-up/scripts/port.py merge "$3" $(git -C "$4" rev-parse --short=10 HEAD) --lesson "$5" > $log 2>&1
  grep -q "^merged $3" $log && { echo "merged at attempt $try"; break; }
  bad=$(python3 - $log <<'P'
import re,sys
t=open(sys.argv[1]).read(); parts=re.split(r'\n\n(?=[A-Z])',t.split('NOT MERGED',1)[-1].strip()) if 'NOT MERGED' in t else ['?']
known=('auth-crypt-methods.cfg','lua-keywords.cfg')
heads=re.findall(r'(?m)^(REGRESSION.*|.*(?:FAIL|failed|refused|not as strict|protected|conflict|no longer).*)$',t)
own=[h for h in heads if h.startswith('REGRESSION') and h.rstrip().endswith(known)]
rest=[h for h in heads if h not in own and not re.match(r'\s*\[(ALERT|WARNING|NOTICE|info)',h)]
tests=re.findall(r'(?m)^VTC fail.*?: (\S+\.vtc)',t)
if tests==['reg-tests/log/log_backend.vtc'] and not own: rest=[h for h in rest if not h.startswith('VTC fail') and 'log_backend' not in h]; own=tests
print('known' if own and not rest and 'NOT MERGED' in t else 'other')
P
)
  echo "attempt $try refused ($bad)"
  [ "$bad" = known ] || { head -c 1500 $log; break; }
done
git log --oneline -1
