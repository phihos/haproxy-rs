"""SubagentStop: an implementer is finished when the gates pass, not when it says so."""
import json
import re
import sys
from pathlib import Path

import _lib  # noqa: F401
from common import MAIN, branch_policy, gates, git, items, top

event = json.load(sys.stdin)
tree = top(Path(event["cwd"]))
if tree == MAIN or event.get("last_assistant_message", "").lstrip().startswith("BLOCKED:"):
    sys.exit(0)  # the coordinator reads the reason and plans differently


def refuse(reason: str) -> None:
    print(reason, file=sys.stderr)
    sys.exit(2)


names = set(re.findall(r"^Item: (\S+)$", git("log", "--format=%B", "main..HEAD", cwd=tree), re.M))
known = items(tree)
if len(names) != 1 or not names <= known.keys():
    refuse("Commit your work with the trailer line `Item: <id>`, naming your one item from port/items/. "
           f"Found: {sorted(names) or 'none'}")
if errors := branch_policy(tree) + gates(tree, known[names.pop()]["vtc"]):
    refuse("Not finished, the gates fail:\n\n" + "\n\n".join(errors)[:20000] +
           "\n\nFix the causes and commit. Only if you cannot get further, start your final message with `BLOCKED:` "
           "and say what you tried and what is in the way.")
