"""PreToolUse: keep implementers away from what defines "correct", keep the
coordinator from writing the code it reviews, keep the goal in the user's hands."""
import json
import re
import sys
from pathlib import Path

import _lib  # noqa: F401
from common import CFG, GIT_DIR, MAIN, load, top

event = json.load(sys.stdin)
tool, args = event["tool_name"], event["tool_input"]
implementer = event.get("agent_type") == "implementer"


def deny(reason: str) -> None:
    print(reason, file=sys.stderr)
    sys.exit(2)


if tool == "Bash":
    command = args.get("command", "")
    if re.search(r"port\.py\S*\s+goal\s+stop|port-goal\.json", command):
        deny("Only the user ends the goal, with /stop-catch-up. Continue with what `port.py status` lists.")
    if implementer and re.search(r"port\.py\S*\s+(merge|start|decide|advance|release|block|supersede|requeue|goal|parity)\b", command):
        deny("That is the coordinator's step. Implementers only use `port.py check`.")
    sys.exit(0)

file = Path(args.get("file_path") or args.get("notebook_path") or "")
file = file if file.is_absolute() else Path(event["cwd"]) / file
if implementer:
    tree = top(Path(event["cwd"]))
    if not file.resolve().is_relative_to(tree):
        deny(f"{file} is outside your worktree {tree}.")
    rel = str(file.resolve().relative_to(tree))
    if any(rel == p or rel.startswith(p) for p in CFG["protected"]):
        deny(f"{rel} is protected: it defines what counts as correct. Change the implementation, or report the problem.")
elif load(GIT_DIR / "port-goal.json", {}).get("session") == event["session_id"]:
    if file.resolve().is_relative_to(MAIN / "crates"):
        deny("While a catch-up goal is active, implementers write the code and you review it. Send this to an implementer.")
