#!/bin/bash
# `port advance`, repeated until it loses no check: a disturbance of the machine while the reference is recorded
# makes cases look inconsistent, or a test which depends on timing fail, and they would leave the comparison in silence.
#   .claude/skills/catch-up/advance_checked.sh [REF]      nothing may be merged or handed in meanwhile; about 10 minutes
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1
[ -z "$(git status --porcelain)" ] || { echo "commit first"; exit 1; }
port=.claude/skills/catch-up/scripts/port.py; strict=../upstream/ref-strict; start=$(git rev-parse HEAD)
unstable() { grep -c . "$1/unstable.txt" 2>/dev/null || echo 0; }
last=$(ls -td $strict/*/ | head -1); was=$(unstable "$last")
for try in 1 2 3 4 5; do
  .claude/skills/catch-up/quiet.sh python3 $port advance "${1:-latest}" 2>&1 | tail -2
  [ "$(git rev-parse HEAD)" != "$start" ] || { echo "nothing moved"; exit 1; }
  new=$(ls -td $strict/*/ | head -1); now=$(unstable "$new"); lost=$(git diff "$start" HEAD -- port/parity/passing.txt | grep '^-reg-tests')
  # A few more than before are chance; tests which upstream removed are listed for you to judge.
  if [ "$now" -le $((was + 10)) ] && [ -z "$lost" ]; then git push -q origin HEAD; echo "moved at try $try, inconsistent cases $was before, $now now"; exit; fi
  echo "try $try: inconsistent cases $was before, $now now; lost: ${lost:-none}"
  git reset -q --hard "$start"
  [ "$now" -le $((was + 10)) ] || [ "$new" = "$last" ] || mv "$new" "$(mktemp -d)"   # recorded anew
done
echo "NOT MOVED: the same checks are lost at every try, so look at them: did upstream change them?"; exit 1
