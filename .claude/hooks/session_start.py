"""SessionStart: show where the port stands, and rebind an interrupted goal."""
import json
import sys

import _lib  # noqa: F401
from common import GIT_DIR, REFERENCE, load, save

event = json.load(sys.stdin)
goal = load(GIT_DIR / "port-goal.json", None)
if goal and event.get("source") in ("resume", "compact") and goal["session"] != event["session_id"]:
    save(GIT_DIR / "port-goal.json", {**goal, "session": event["session_id"]})
if goal:
    print(f"A catch-up goal (HAProxy {goal['target']}) is unfinished. After a compaction or resume, re-read "
          ".claude/skills/catch-up/SKILL.md and continue the loop. In a new session, the user continues it with /catch-up.")
elif not (REFERENCE / "haproxy").exists():
    print("The C reference is not built here. /catch-up does that first.")
