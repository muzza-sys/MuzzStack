"""Background jobs for long-running operations (builds, backups, updates).

Each job records which panel user it belongs to so the web panel can only show
a client their own jobs.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import traceback
from typing import Callable

from . import paths

_lock = threading.Lock()
_jobs: dict[str, dict] = {}
MAX_LOG = 200_000


class JobLog:
    def __init__(self, job: dict):
        self.job = job

    def __call__(self, line: str) -> None:
        with _lock:
            self.job["log"] = (self.job["log"] + line.rstrip() + "\n")[-MAX_LOG:]


def start(kind: str, owner: str | None, target: str | None, fn: Callable[[JobLog], None]) -> str:
    jid = secrets.token_hex(8)
    job = {
        "id": jid, "kind": kind, "owner": owner, "target": target,
        "status": "running", "log": "", "started": time.time(), "finished": None,
    }
    with _lock:
        _jobs[jid] = job
        # keep memory bounded
        if len(_jobs) > 500:
            for old in sorted(_jobs.values(), key=lambda j: j["started"])[:100]:
                if old["status"] != "running":
                    _jobs.pop(old["id"], None)

    def runner() -> None:
        logf = JobLog(job)
        try:
            fn(logf)
            status = "ok"
        except Exception as e:  # noqa: BLE001
            logf(f"ERROR: {e}")
            logf(traceback.format_exc(limit=3))
            status = "failed"
        with _lock:
            job["status"] = status
            job["finished"] = time.time()
        _persist(job)

    threading.Thread(target=runner, name=f"job-{kind}-{jid}", daemon=True).start()
    return jid


def run_sync(kind: str, fn: Callable[[JobLog], None]) -> dict:
    """Run a job in the foreground (used by systemd timers via the CLI)."""
    jid = start(kind, None, None, fn)
    while get(jid)["status"] == "running":
        time.sleep(1)
    return get(jid)


def get(jid: str) -> dict | None:
    with _lock:
        j = _jobs.get(jid)
        return dict(j) if j else None


def _persist(job: dict) -> None:
    try:
        paths.JOBS_DIR.mkdir(parents=True, exist_ok=True)
        (paths.JOBS_DIR / f"{job['id']}.json").write_text(json.dumps(job))
    except OSError:
        pass
