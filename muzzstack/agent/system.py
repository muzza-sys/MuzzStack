"""Host status and update management (admin only)."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from . import jobs, paths, sites
from .runner import run


def _read(p: str) -> str:
    try:
        return Path(p).read_text()
    except OSError:
        return ""


def _status(name: str) -> dict:
    f = paths.STATUS_DIR / f"{name}.json"
    return json.loads(f.read_text()) if f.exists() else {}


def _record(name: str, result: str, detail: str = "") -> None:
    paths.STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (paths.STATUS_DIR / f"{name}.json").write_text(
        json.dumps({"last_run": int(time.time()), "result": result, "detail": detail[-2000:]}))


def status(_args: dict | None = None) -> dict:
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        k, _, val = line.partition(":")
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            mem[k] = int(val.split()[0]) // 1024
    du = shutil.disk_usage("/")
    upgradable = run(["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"], check=False, timeout=120)
    pending = [l.split()[1] for l in upgradable.out.splitlines() if l.startswith("Inst ")]
    security = [l.split()[1] for l in upgradable.out.splitlines()
                if l.startswith("Inst ") and "security" in l.lower()]
    try:
        load = os.getloadavg()
    except OSError:
        load = (0.0, 0.0, 0.0)
    docker_v = run(["docker", "version", "--format", "{{.Server.Version}}"], check=False, timeout=15).out.strip()
    running = run(["docker", "ps", "-q"], check=False, timeout=15).out.split()
    os_release = dict(
        l.split("=", 1) for l in _read("/etc/os-release").splitlines() if "=" in l
    )
    return {
        "hostname": _read("/etc/hostname").strip(),
        "os": os_release.get("PRETTY_NAME", "").strip('"'),
        "kernel": os.uname().release if hasattr(os, "uname") else "",
        "uptime_h": int(float((_read("/proc/uptime").split() or ["0"])[0]) // 3600),
        "load": [round(x, 2) for x in load],
        "cpus": os.cpu_count(),
        "mem_total_mb": mem.get("MemTotal", 0),
        "mem_avail_mb": mem.get("MemAvailable", 0),
        "disk_total_gb": round(du.total / 2**30, 1),
        "disk_free_gb": round(du.free / 2**30, 1),
        "docker": docker_v,
        "containers_running": len(running),
        "sites": len(sites.all_specs()),
        "pending_updates": len(pending),
        "pending_security": len(security),
        "pending_list": pending[:100],
        "reboot_required": Path("/var/run/reboot-required").exists(),
        "last_image_update": _status("images"),
        "last_os_update": _status("os"),
    }


def update_images(_args: dict | None = None, sync: bool = False):
    """Pull newer base images, rebuild per-site images and recreate containers
    whose image changed. Containers with unchanged images keep running."""

    def do(log: jobs.JobLog) -> None:
        failures = []
        for spec in sites.all_specs():
            if not spec.get("enabled", True):
                continue
            try:
                with sites._site_lock(spec["id"]):
                    log(f"== {spec['name']} ({spec['id']})")
                    sites._deploy(spec, log)
            except Exception as e:  # noqa: BLE001
                failures.append(spec["id"])
                log(f"FAILED {spec['id']}: {e}")
        r = run(["docker", "image", "prune", "-f"], check=False)
        log(r.out[-1000:])
        r = run(["docker", "builder", "prune", "-f", "--filter", "until=168h"], check=False)
        _record("images", "failed" if failures else "ok",
                f"Failed: {', '.join(failures)}" if failures else "All sites up to date")
        if failures:
            raise RuntimeError(f"{len(failures)} site(s) failed to update")

    if sync:
        return jobs.run_sync("system.update_images", do)
    return jobs.start("system.update_images", None, None, do)


def os_upgrade(_args: dict | None = None) -> str:
    """Run unattended-upgrades now (same policy as the nightly run)."""

    def do(log: jobs.JobLog) -> None:
        try:
            r = run(["apt-get", "update"], timeout=600)
            log(r.out[-2000:])
            r = run(["unattended-upgrade", "-v"], timeout=3600,
                    env={"DEBIAN_FRONTEND": "noninteractive"})
            log((r.out + r.err)[-8000:])
            _record("os", "ok", "unattended-upgrade completed")
        except Exception as e:
            _record("os", "failed", str(e))
            raise

    return jobs.start("system.os_upgrade", None, None, do)


def reboot(_args: dict | None = None) -> dict:
    run(["shutdown", "-r", "+1", "MuzzStack: reboot requested from panel"])
    return {"scheduled": True}
