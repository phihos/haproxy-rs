"""Configuration, state files and subprocess helpers shared by the harness."""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "harness"
STATE = HARNESS / "state"
PARITY = ROOT / "parity"
CFG = tomllib.loads((HARNESS / "config.toml").read_text())
LOCK = threading.RLock()


def _main_checkout() -> Path:
    """Worktrees carry their own copy of harness/, but paths in config.toml are
    relative to the main checkout."""
    out = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                         cwd=ROOT, text=True, capture_output=True)
    return Path(out.stdout.strip()).parent if out.returncode == 0 else ROOT


MAIN = _main_checkout()


def path(name: str) -> Path:
    return (MAIN / CFG["paths"][name]).resolve()


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def load(file: Path, default):
    return json.loads(file.read_text()) if file.exists() else default


def save(file: Path, data) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    tmp = file.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=isinstance(data, dict)) + "\n")
    tmp.replace(file)


def sh(cmd: list[str], cwd: Path, *, check=True, timeout: int | None = None, env=None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=cwd, text=True, errors="replace", stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout, env={**os.environ, **(env or {})})
    if check and proc.returncode:
        raise RuntimeError(f"{' '.join(cmd[:6])} failed ({proc.returncode}):\n{proc.stdout[-3000:]}")
    return proc


def git(*args: str, cwd: Path = ROOT, check=True) -> str:
    return sh(["git", *args], cwd, check=check).stdout.strip()


class Backlog:
    """Work items, kept as one JSON file so the state is reviewable in git.

    status: ready -> active -> done | blocked
    """
    FILE = STATE / "backlog.json"

    def __init__(self):
        self.items: dict[str, dict] = load(self.FILE, {})

    def save(self) -> None:
        with LOCK:
            save(self.FILE, self.items)

    def add(self, item: dict) -> bool:
        with LOCK:
            if item["id"] in self.items:
                return False
            self.items[item["id"]] = {"status": "ready", "attempts": 0, "notes": [], **item}
            self.save()
            return True

    def set(self, item_id: str, **fields) -> None:
        with LOCK:
            self.items[item_id].update(fields)
            self.save()

    def note(self, item_id: str, text: str) -> None:
        with LOCK:
            self.items[item_id]["notes"].append(text)
            self.save()

    def by_status(self, status: str) -> list[dict]:
        with LOCK:
            return [i for i in self.items.values() if i["status"] == status]

    def next_ready(self) -> dict | None:
        """Highest-priority item whose dependencies are done and whose files no
        active item touches, so parallel worktrees rarely conflict."""
        with LOCK:
            busy = [p for i in self.by_status("active") for p in i["touches"]]
            for item in sorted(self.by_status("ready"), key=lambda i: (i["priority"], i["id"])):
                deps = [self.items.get(d, {}).get("status") for d in item["depends_on"]]
                if any(s != "done" for s in deps):
                    continue
                if any(a.startswith(b) or b.startswith(a) for a in item["touches"] for b in busy):
                    continue
                return item
        return None
