"""Subprocess wrapper. Never uses a shell; arguments are always lists."""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass

log = logging.getLogger("muzzstack.agent")

DRY_RUN = os.environ.get("MUZZSTACK_DRY_RUN") == "1"
dry_run_log: list[list[str]] = []


@dataclass
class Result:
    rc: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


class CommandError(RuntimeError):
    def __init__(self, cmd: list[str], res: Result):
        self.cmd = cmd
        self.res = res
        tail = (res.err or res.out).strip()[-2000:]
        super().__init__(f"{cmd[0]} failed (exit {res.rc}): {tail}")


def run(
    cmd: list[str],
    *,
    check: bool = True,
    input: str | bytes | None = None,
    timeout: int = 600,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
    binary: bool = False,
) -> Result:
    assert all(isinstance(c, str) for c in cmd), cmd
    if DRY_RUN:
        dry_run_log.append(cmd)
        return Result(0, "", "")
    log.info("exec: %s", " ".join(cmd[:6]) + (" ..." if len(cmd) > 6 else ""))
    full_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "C.UTF-8", "HOME": "/root"}
    if env:
        full_env.update(env)
    p = subprocess.run(
        cmd,
        input=input,
        capture_output=True,
        timeout=timeout,
        env=full_env,
        cwd=cwd,
        text=not binary,
    )
    out = p.stdout if not binary else p.stdout.decode("utf-8", "replace")
    err = p.stderr if not binary else p.stderr.decode("utf-8", "replace")
    res = Result(p.returncode, out, err)
    if check and not res.ok:
        raise CommandError(cmd, res)
    return res
