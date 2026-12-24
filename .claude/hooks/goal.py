"""Stop: keep going until HAProxy is matched. The goal is measured, not judged."""
import json
import sys
import time

import _lib  # noqa: F401
from common import GIT_DIR, MAIN, git, load, save

RETRO_EVERY = 5  # merged items

GOAL = GIT_DIR / "port-goal.json"
event, goal = json.load(sys.stdin), load(GOAL, None)
if goal is None or goal["session"] != event["session_id"]:
    sys.exit(0)
if any(t.get("type") == "subagent" for t in event.get("background_tasks") or []):
    sys.exit(0)  # paused, not stopped: a finishing implementer wakes the session
if any("wait-line" in t.get("command", "") for t in event.get("background_tasks") or []):
    sys.exit(0)  # another version line is being worked on by a session of its own

from port import remaining  # noqa: E402  (slow import only when needed)

left = remaining(goal["target"])
if not left:
    GOAL.unlink()
    print(json.dumps({"systemMessage": f"Caught up with HAProxy {goal['target']}."}))
    sys.exit(0)
limit = None
if goal["deadline"] and time.time() > goal["deadline"]:
    limit = "the time limit"
if goal["max_items"] and goal["merged"] >= goal["max_items"]:
    limit = "the item limit"
if limit:
    GOAL.unlink()
    print(json.dumps({"systemMessage": f"Catch-up stopped at {limit} the user set. Left: {'; '.join(left)}"}))
    sys.exit(0)

head = git("rev-parse", "HEAD", cwd=MAIN)
stalls = goal["stalls"] + 1 if head == goal["head"] else 0
save(GOAL, {**goal, "head": head, "stalls": stalls, "blocks": goal["blocks"] + 1})
message = f"HAProxy {goal['target']} is not matched yet:\n" + "\n".join(f"- {r}" for r in left)
message += "\n\nContinue with the loop in the catch-up skill. No implementer is running, so start with `port.py ready`."
if goal.get("since_retro", 0) >= RETRO_EVERY or stalls >= 2:
    message += "\n\nBefore anything else, hold a retrospective as in the improve-loop skill, and commit what it changes."
    save(GOAL, {**load(GOAL, {}), "since_retro": 0})
if stalls >= 2:
    message += (f"\n\nNothing landed on main in {stalls} rounds. Repeating the same step will not help. Find the cause "
                "yourself: read the blocked items' notes and the failing logs, compare with the reference binary, then split "
                "the item, do its groundwork first, or take another part of the goal.")
print(message, file=sys.stderr)
sys.exit(2)
