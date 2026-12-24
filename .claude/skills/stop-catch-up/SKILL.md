---
name: stop-catch-up
description: End the active catch-up goal before HAProxy is matched.
disable-model-invocation: true
allowed-tools: Bash(python3 *port.py goal stop)
---
!`python3 -B "${CLAUDE_PROJECT_DIR}/.claude/skills/catch-up/scripts/port.py" goal stop`

The user ended the catch-up goal. Let running implementers finish, but start no new ones. Report in a few lines what was
merged, what is open, and which worktrees hold unmerged work.
