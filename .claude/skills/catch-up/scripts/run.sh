#!/bin/sh
# Runs /catch-up unattended until the goal is met, a limit the user set is reached, or the user ends it.
#   run.sh [target] [--hours H] [--items N]
# A session that dies early (crash, API error, usage limit) is resumed; the goal file says whether it was finished.
cd "$(dirname "$0")/../../../.." || exit 1
goal=$(git rev-parse --path-format=absolute --git-common-dir)/port-goal.json
log=${CATCH_UP_LOG:-target/catch-up.jsonl}
mkdir -p "$(dirname "$log")"
echo $$ >"${goal%/*}/port-run.pid"
# By default headless Claude Code kills background agents after 10 minutes; implementers need longer.
export CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=0 CLAUDE_CODE_STOP_HOOK_BLOCK_CAP=1000

session() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$goal" 2>/dev/null; }
claude_p() {
    claude -p "$@" --permission-mode auto --permission-prompts none --output-format stream-json --verbose </dev/null >>"$log" 2>>"$log.err"
}

wait=30
resume=$(session)
while :; do
    began=$(date +%s)
    if [ -n "$resume" ]; then
        claude_p "The session was interrupted before the goal was met. ${CATCH_UP_NOTE:-} Continue the catch-up loop: re-read .claude/skills/catch-up/SKILL.md and begin with its Start section, keeping the existing goal." --resume "$resume"
    else
        claude_p "/catch-up $*"
    fi
    if [ ! -f "$goal" ]; then
        echo "catch-up ended: goal met, limit reached, or stopped by the user"
        exit 0
    fi
    resume=$(session)
    # Back off while sessions fail at once, for example at a usage limit.
    if [ $(($(date +%s) - began)) -gt 600 ]; then wait=30; elif [ $wait -lt 1800 ]; then wait=$((wait * 2)); fi
    echo "$(date '+%F %T') interrupted, resuming in ${wait}s"
    sleep $wait
done
