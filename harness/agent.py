"""Headless Claude Code calls with structured output and a hard spend limit."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time

from common import CFG, HARNESS, LOCK, STATE, log, path

RUNS = STATE / "runs.jsonl"


class BudgetExhausted(Exception):
    pass


class AgentFailed(Exception):
    pass


class Budget:
    """`total_cost_usd` is cumulative over a resumed session, so only the
    increase since the session's previous call is charged."""

    def __init__(self, limit: float):
        self.limit, self.spent, self.stop = limit, 0.0, False
        self.sessions: dict[str, float] = {}

    def charge(self, session: str, total: float) -> float:
        with LOCK:
            delta = max(0.0, total - self.sessions.get(session, 0.0))
            self.sessions[session] = max(total, self.sessions.get(session, 0.0))
            self.spent += delta
            return delta

    def check(self) -> None:
        if self.stop or self.spent >= self.limit:
            raise BudgetExhausted(f"spent ${self.spent:.2f} of ${self.limit:.2f}")


def prompt(name: str, **values) -> str:
    text = (HARNESS / "prompts" / f"{name}.md").read_text()
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value if isinstance(value, str) else json.dumps(value, indent=1))
    return text


def call(role: str, text: str, schema: dict, budget: Budget, *, cwd, label: str,
         resume: str | None = None, env: dict | None = None) -> tuple[dict, str]:
    """Run one agent turn. Returns (structured output, session id)."""
    budget.check()
    cmd = ["claude", "-p", "--model", CFG["models"][role], "--effort", CFG["models"][role + "_effort"],
           "--output-format", "json", "--json-schema", json.dumps(schema),
           "--setting-sources", "project", "--strict-mcp-config", "--disable-slash-commands",
           "--permission-mode", "auto", "--permission-prompts", "none",
           "--add-dir", str(path("upstream")), str(path("reference")),
           "--max-budget-usd", str(CFG["limits"]["item_cost_usd"])]
    # The coordinator directs and reviews; it must not write code itself.
    cmd += ["--disallowedTools", "Agent", "Workflow"]
    if role == "coordinator":
        cmd += ["Edit", "Write", "NotebookEdit"]
    if resume:
        cmd += ["--resume", resume]
    start = time.monotonic()
    proc = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env={**os.environ, **(env or {})}, start_new_session=True)
    try:
        out, err = proc.communicate(text, timeout=CFG["limits"]["agent_minutes"] * 60)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise AgentFailed(f"{label}: no answer within {CFG['limits']['agent_minutes']} min")
    try:
        data = json.loads(out)
    except ValueError:
        raise AgentFailed(f"{label}: unreadable output: {(out + err)[-800:]}")
    session = data.get("session_id", "")
    cost = budget.charge(session, data.get("total_cost_usd") or 0.0)
    minutes = (time.monotonic() - start) / 60
    with LOCK:
        RUNS.parent.mkdir(parents=True, exist_ok=True)
        with RUNS.open("a") as f:
            f.write(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "label": label, "role": role,
                                "models": sorted(data.get("modelUsage", {})), "usd": round(cost, 4),
                                "minutes": round(minutes, 1), "turns": data.get("num_turns"),
                                "denials": len(data.get("permission_denials", [])),
                                "result": data.get("subtype")}) + "\n")
    log(f"{label}: {data.get('subtype')} ${cost:.2f} {minutes:.1f}min (run total ${budget.spent:.2f})")
    if data.get("api_error_status") in (401, 402, 403, 429):
        budget.stop = True
        raise BudgetExhausted(f"API refused the call: {data.get('result')}")
    if data.get("is_error") or data.get("structured_output") is None:
        raise AgentFailed(f"{label}: {data.get('subtype')}: {str(data.get('result'))[:500]}")
    return data["structured_output"], session
