"""Encrypted, deduplicated off-server backups with restic over SFTP.

- Database dumps are taken from every site with a database first.
- restic then backs up client files, dumps and all panel/agent state.
- The repository is encrypted with /etc/muzzstack/restic.pass. Keep a copy of
  that file somewhere safe: without it the backups cannot be restored.
- The remote host key is pinned (trust-on-first-use) in backup_known_hosts.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from ..common import validate as v
from . import jobs, paths, sites
from .runner import DRY_RUN, run

BACKUP_PATHS = [
    "srv/muzzstack/clients",
    "var/lib/muzzstack",
    "var/lib/muzzstack-web",
    "etc/muzzstack",
    "etc/caddy",
]
EXCLUDES = ["var/lib/muzzstack/jobs", "**/node_modules/.cache"]


def _conf() -> dict | None:
    if not paths.BACKUP_CONF.exists():
        return None
    return json.loads(paths.BACKUP_CONF.read_text())


def _status_file() -> Path:
    return paths.STATUS_DIR / "backup.json"


def _ssh_cmd(c: dict) -> str:
    # restic splits sftp.command on whitespace; all parts are validated.
    return (f"ssh -i {paths.BACKUP_KEY} -p {int(c['port'])} "
            f"-o UserKnownHostsFile={paths.BACKUP_KNOWN_HOSTS} -o StrictHostKeyChecking=yes "
            f"-o BatchMode=yes -o ServerAliveInterval=60 -o ServerAliveCountMax=240 "
            f"{c['user']}@{c['host']} -s sftp")


def _restic(c: dict, *args: str, timeout: int = 86400, check: bool = True):
    repo = f"sftp:{c['user']}@{c['host']}:{c['path']}"
    return run(
        ["restic", "-r", repo, "-o", f"sftp.command={_ssh_cmd(c)}",
         "--password-file", str(paths.RESTIC_PASS), "--no-cache" if DRY_RUN else "--cleanup-cache",
         *args],
        timeout=timeout, check=check,
    )


def ensure_key() -> str:
    paths.ETC_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.ETC_DIR, 0o700)
    if not paths.BACKUP_KEY.exists():
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "muzzstack-backup",
             "-f", str(paths.BACKUP_KEY)])
    if not paths.RESTIC_PASS.exists():
        fd = os.open(paths.RESTIC_PASS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(48) + "\n")
    pub = paths.BACKUP_KEY.with_suffix(".pub")
    return pub.read_text().strip() if pub.exists() else ""


def get_config(_args: dict | None = None) -> dict:
    c = _conf() or {}
    st = json.loads(_status_file().read_text()) if _status_file().exists() else {}
    return {"config": c, "public_key": ensure_key(), "status": st}


def configure(args: dict) -> dict:
    c = {
        "enabled": v.bool_(args.get("enabled", True)),
        "host": v.host(args["host"]),
        "port": v.int_range(args.get("port", 22), 1, 65535, "port"),
        "user": v.remote_user(args["user"]),
        "path": v.remote_path(args["path"]),
        "keep_daily": v.int_range(args.get("keep_daily", 7), 1, 365, "daily snapshots"),
        "keep_weekly": v.int_range(args.get("keep_weekly", 4), 0, 104, "weekly snapshots"),
        "keep_monthly": v.int_range(args.get("keep_monthly", 6), 0, 120, "monthly snapshots"),
    }
    ensure_key()
    # Pin host key (TOFU). Admin should compare the fingerprint shown in the panel.
    r = run(["ssh-keyscan", "-T", "10", "-p", str(c["port"]), "-t", "ed25519,ecdsa,rsa", c["host"]],
            timeout=30)
    if not r.out.strip():
        raise RuntimeError("Could not fetch the backup server's SSH host key.")
    paths.BACKUP_KNOWN_HOSTS.write_text(r.out)
    os.chmod(paths.BACKUP_KNOWN_HOSTS, 0o600)
    fp = run(["ssh-keygen", "-l", "-f", str(paths.BACKUP_KNOWN_HOSTS)], check=False).out.strip()
    tmp = paths.BACKUP_CONF.with_suffix(".tmp")
    tmp.write_text(json.dumps(c, indent=2))
    os.chmod(tmp, 0o600)
    os.replace(tmp, paths.BACKUP_CONF)
    return {"fingerprints": fp}


def test(_args: dict | None = None) -> str:
    c = _conf()
    if not c:
        raise ValueError("Backups are not configured.")

    def do(log: jobs.JobLog) -> None:
        r = _restic(c, "cat", "config", check=False, timeout=120)
        if r.ok:
            log("Repository reachable and password correct.")
            return
        if "Is there a repository at the following location?" in r.err or "does not exist" in r.err:
            log("No repository yet - initialising...")
            r2 = _restic(c, "init", timeout=300)
            log(r2.out)
            return
        raise RuntimeError(r.err[-2000:])

    return jobs.start("backup.test", None, None, do)


def _dump_databases(log: jobs.JobLog) -> None:
    paths.DUMPS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.DUMPS_DIR, 0o700)
    for spec in sites.all_specs():
        if not spec.get("db") or not spec.get("enabled", True):
            continue
        st = paths.site_state(spec["id"])
        out = paths.DUMPS_DIR / f"{spec['id']}.sql.gz"
        tmp = out.with_suffix(".tmp")
        with open(tmp, "wb") as fh:
            dump = subprocess.Popen(
                ["docker", "compose", "-f", str(st / "compose.json"), "-p", f"ms-{spec['id']}",
                 "exec", "-T", "db", "sh", "-c",
                 'exec mariadb-dump --single-transaction --routines --triggers --all-databases '
                 '-uroot -p"$MARIADB_ROOT_PASSWORD"'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            gz = subprocess.Popen(["gzip", "-6"], stdin=dump.stdout, stdout=fh)
            assert dump.stdout
            dump.stdout.close()
            gz.wait()
            err = dump.stderr.read().decode(errors="replace") if dump.stderr else ""
            rc = dump.wait()
        if rc == 0:
            os.chmod(tmp, 0o600)
            os.replace(tmp, out)
            log(f"Dumped database for site {spec['name']} ({spec['id']})")
        else:
            tmp.unlink(missing_ok=True)
            log(f"WARNING: database dump failed for {spec['id']}: {err[-500:]}")


def _record(status: str, detail: str) -> None:
    paths.STATUS_DIR.mkdir(parents=True, exist_ok=True)
    _status_file().write_text(json.dumps({"last_run": int(time.time()), "result": status,
                                          "detail": detail[-2000:]}))


def run_backup(_args: dict | None = None, sync: bool = False):
    c = _conf()
    if not c or not c.get("enabled"):
        raise ValueError("Backups are not configured or disabled.")

    def do(log: jobs.JobLog) -> None:
        try:
            _dump_databases(log)
            targets = [str(paths.PREFIX / p) for p in BACKUP_PATHS if (paths.PREFIX / p).exists()]
            excl: list[str] = []
            for e in EXCLUDES:
                excl += ["--exclude", str(paths.PREFIX / e) if not e.startswith("**") else e]
            log("Running restic backup...")
            r = _restic(c, "backup", "--tag", "muzzstack", "--one-file-system", *excl, *targets)
            log(r.out[-4000:])
            log("Applying retention policy...")
            r = _restic(c, "forget", "--tag", "muzzstack", "--prune",
                        "--keep-daily", str(c["keep_daily"]),
                        "--keep-weekly", str(c["keep_weekly"]),
                        "--keep-monthly", str(c["keep_monthly"]))
            log(r.out[-2000:])
            if time.gmtime().tm_wday == 6:  # weekly integrity check on Sundays
                log("Weekly repository check...")
                r = _restic(c, "check", "--read-data-subset=5%")
                log(r.out[-2000:])
            _record("ok", "Backup completed")
        except Exception as e:
            _record("failed", str(e))
            raise

    if sync:
        return jobs.run_sync("backup.run", do)
    return jobs.start("backup.run", None, None, do)


def snapshots(_args: dict | None = None) -> list[dict]:
    c = _conf()
    if not c:
        return []
    r = _restic(c, "snapshots", "--json", "--tag", "muzzstack", timeout=300)
    data = json.loads(r.out or "[]")
    return [{"id": s["short_id"], "time": s["time"][:19].replace("T", " "),
             "hostname": s.get("hostname")} for s in reversed(data)]


def restore_site(args: dict) -> str:
    """Restore a site's files (and DB dump) from a snapshot into a new folder
    next to the site, visible to the client over SFTP. Nothing is overwritten."""
    c = _conf()
    if not c:
        raise ValueError("Backups are not configured.")
    snap = v.snapshot(args.get("snapshot", "latest"))
    spec = sites.load(args["site_id"], None)
    home = paths.client_dir(spec["owner"])
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = home / f"{spec['name']}.restored-{stamp}"

    def do(log: jobs.JobLog) -> None:
        site_path = paths.site_dir(spec["owner"], spec["name"])
        # home is root-owned, so the client cannot pre-plant dest.
        dest.mkdir(mode=0o750)
        staging = dest / ".staging"
        dump = paths.DUMPS_DIR / f"{spec['id']}.sql.gz"
        # --include keeps absolute paths under --target; flatten afterwards.
        # (Works on older restic releases that lack snapshot:subfolder syntax.)
        r = _restic(c, "restore", snap, "--target", str(staging),
                    "--include", str(site_path), "--include", str(dump))
        log(r.out[-2000:])
        restored_files = staging / str(site_path).lstrip("/")
        if restored_files.is_dir():
            os.rename(restored_files, dest / "files")
        restored_dump = staging / str(dump).lstrip("/")
        if restored_dump.is_file():
            (dest / "database-backup").mkdir()
            os.rename(restored_dump, dest / "database-backup" / dump.name)
            log("Database dump restored to database-backup/ (all databases, gzip).")
        shutil.rmtree(staging, ignore_errors=True)
        # Hand ownership to the client; chown -R does not follow symlinks.
        run(["chown", "-R", "--no-dereference", f"{spec['uid']}:{spec['gid']}", str(dest)])
        log(f"Restored to /{dest.name} (visible over SFTP). Live files were not changed.")

    return jobs.start("backup.restore", spec["owner"], spec["id"], do)


def restic_available() -> bool:
    return shutil.which("restic") is not None
