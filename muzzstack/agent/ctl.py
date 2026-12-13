"""muzzstack-ctl: run agent jobs from systemd timers or the shell (root).

    muzzstack-ctl backup          # nightly backup (systemd timer)
    muzzstack-ctl update-images   # nightly container image updates (systemd timer)
    muzzstack-ctl status
"""

from __future__ import annotations

import json
import sys
import time

from ..common.agent_client import AgentError, call


def _wait(job_id: str) -> int:
    while True:
        j = call("job.get", job_id=job_id)
        if j["status"] != "running":
            print(j["log"])
            return 0 if j["status"] == "ok" else 1
        time.sleep(3)


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in ("backup", "update-images", "status"):
        sys.exit(__doc__)
    cmd = sys.argv[1]
    try:
        if cmd == "status":
            print(json.dumps(call("system.status"), indent=2))
            return
        op = {"backup": "backup.run", "update-images": "system.update_images"}[cmd]
        jid = call(op)
        sys.exit(_wait(jid))
    except AgentError as e:
        if cmd == "backup" and "not configured" in e.message:
            print("Backups not configured; skipping.")
            return
        sys.exit(f"{e.message} {e.detail}")


if __name__ == "__main__":
    main()
