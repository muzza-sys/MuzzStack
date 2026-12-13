"""Site lifecycle: create, update, start/stop, logs, database import/export, delete.

Every operation that takes a site id also takes the owner's panel username and
refuses to act if it does not match the stored owner (defence in depth: the web
panel already enforces ownership).
"""

from __future__ import annotations

import gzip
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..common import validate as v
from . import apptypes, caddy, jobs, paths, users
from .runner import DRY_RUN, run


class NotFound(LookupError):
    pass


_global = threading.RLock()
_site_locks: dict[str, threading.Lock] = {}


def _site_lock(site_id: str) -> threading.Lock:
    with _global:
        return _site_locks.setdefault(site_id, threading.Lock())


# ---------------------------------------------------------------- storage

def _spec_path(site_id: str) -> Path:
    return paths.site_state(site_id) / "spec.json"


def _write_private(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(p.parent, 0o700)
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, p)


def load(site_id: str, owner: str | None) -> dict:
    """owner=None is only used by internal admin/timer paths."""
    site_id = v.site_id(site_id)
    p = _spec_path(site_id)
    if not p.exists():
        raise NotFound("Site not found.")
    spec = json.loads(p.read_text())
    if owner is not None and spec["owner"] != owner:
        raise NotFound("Site not found.")
    return spec


def all_specs() -> list[dict]:
    if not paths.SITES_STATE.exists():
        return []
    out = []
    for d in sorted(paths.SITES_STATE.iterdir()):
        f = d / "spec.json"
        if f.exists():
            out.append(json.loads(f.read_text()))
    return out


def _save(spec: dict) -> None:
    st = paths.site_state(spec["id"])
    _write_private(st / "spec.json", json.dumps(spec, indent=2))
    _write_private(st / "compose.json", json.dumps(apptypes.compose(spec), indent=2))
    df = apptypes.dockerfile(spec)
    if df:
        _write_private(st / "build" / "Dockerfile", df)
    if spec["type"] == "static":
        conf = st / "nginx.conf"
        conf.write_text(apptypes.nginx_static_conf(spec))
        # Bind-mounted file: readable by the in-container client UID. The parent
        # state dir stays 0700 (host path traversal doesn't apply inside the mount).
        os.chmod(conf, 0o644)


def _compose(spec: dict, *args: str, timeout: int = 1800, check: bool = True):
    st = paths.site_state(spec["id"])
    return run(
        ["docker", "compose", "-f", str(st / "compose.json"), "-p", f"ms-{spec['id']}", *args],
        timeout=timeout, check=check, cwd=str(st),
    )


def _free_port(used: set[int]) -> int:
    lo, hi = paths.PORT_RANGE
    for port in range(lo, hi + 1):
        if port in used:
            continue
        if DRY_RUN:
            return port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("No free ports left.")


def _domains_in_use(exclude_id: str | None = None) -> set[str]:
    out: set[str] = set()
    for s in all_specs():
        if s["id"] != exclude_id:
            out.update(s["domains"])
    return out


def _clean_options(t: str, raw: dict[str, Any]) -> dict[str, Any]:
    o: dict[str, Any] = {"env": v.env(raw.get("env"))}
    if t in ("static", "php", "magento"):
        o["webroot"] = v.rel_path(raw.get("webroot", apptypes.DEFAULTS[t]["webroot"]))
    if t in ("php", "magento"):
        o["php_version"] = v.choice(raw.get("php_version") or "8.3", v.PHP_VERSIONS, "PHP version")
    if t == "node":
        o["node_version"] = v.choice(raw.get("node_version") or "22", v.NODE_VERSIONS, "Node.js version")
    if t == "python":
        o["python_version"] = v.choice(raw.get("python_version") or "3.12", v.PYTHON_VERSIONS, "Python version")
    if t in ("node", "python"):
        o["install_cmd"] = v.command(raw.get("install_cmd", apptypes.DEFAULTS[t]["install_cmd"]))
        o["start_cmd"] = v.command(raw.get("start_cmd") or apptypes.DEFAULTS[t]["start_cmd"], allow_empty=False)
    return o


def _clean_limits(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "memory_mb": v.int_range(raw.get("memory_mb", 512), 64, 65536, "Memory limit"),
        "cpus": v.float_range(raw.get("cpus", 1), 0.1, 64, "CPU limit"),
    }


def _gen_db(name: str) -> dict:
    dbname = name.replace("-", "_")[:32]
    return {
        "name": dbname,
        "user": dbname,
        "password": secrets.token_urlsafe(24),
        "root_password": secrets.token_urlsafe(32),
    }


# ---------------------------------------------------------------- operations

def create(args: dict) -> str:
    """Create a site and start a build+deploy job. Returns the job id."""
    sid = v.site_id(args["site_id"])
    owner = v.username(args["owner"])
    name = v.site_name(args["name"])
    t = v.app_type(args["type"])
    doms = v.domains(args["domains"])
    options = _clean_options(t, args.get("options") or {})
    limits = _clean_limits(args.get("limits") or {})
    want_db = t == "magento" or v.bool_(args.get("database"))

    with _global:
        if _spec_path(sid).exists():
            raise ValueError("Site id already exists.")
        clash = set(doms) & _domains_in_use()
        if clash:
            raise ValueError(f"Domain already in use on this server: {', '.join(sorted(clash))}")
        if not users.exists(owner) and not DRY_RUN:
            users.create(owner)
        uid, gid = users.ids(owner)
        used_ports = {s["port"] for s in all_specs()}
        spec = {
            "id": sid, "owner": owner, "name": name, "type": t, "domains": doms,
            "uid": uid, "gid": gid, "port": _free_port(used_ports),
            "options": options, "limits": limits,
            "db": _gen_db(name) if want_db else None,
            "created": int(time.time()), "enabled": True,
        }
        users.make_site_dirs(owner, name)
        _save(spec)
        _write_placeholder(spec)

    def deploy(log: jobs.JobLog) -> None:
        with _site_lock(sid):
            _deploy(spec, log)
            caddy.write_site(spec)
            log("Reverse proxy configured. HTTPS certificates are issued automatically "
                "once DNS points at this server.")

    return jobs.start("site.create", owner, sid, deploy)


def _write_placeholder(spec: dict) -> None:
    """Drop a welcome page so the site shows something before upload. Written
    as the client user to avoid root writing into client-controlled paths."""
    if spec["type"] not in ("static", "php"):
        return
    sdir = paths.site_dir(spec["owner"], spec["name"])
    sub = spec["options"].get("webroot") or ""
    target = sdir / "app" / sub
    fname = "index.html" if spec["type"] == "static" else "index.php"
    html = (f"<!doctype html><meta charset=utf-8><title>{spec['name']}</title>"
            "<style>body{font:16px/1.6 system-ui,sans-serif;max-width:32rem;margin:20vh auto;padding:0 1rem;color:#333}</style>"
            f"<h1>{spec['name']} is ready</h1>"
            "<p>Upload your files over SFTP to the <code>app</code> folder to replace this page.</p>")
    _as_user(spec, ["mkdir", "-p", "--", str(target)])
    _as_user(spec, ["dd", f"of={target / fname}", "status=none", "conv=excl"], input=html, check=False)


def _as_user(spec: dict, cmd: list[str], **kw):
    return run(["setpriv", f"--reuid={spec['uid']}", f"--regid={spec['gid']}", "--clear-groups",
                "--no-new-privs", "--", *cmd], **kw)


def _deploy(spec: dict, log: jobs.JobLog) -> None:
    if apptypes.dockerfile(spec):
        log("Building site image...")
        r = _compose(spec, "build", "--pull")
        log(r.out[-4000:])
    log("Pulling images...")
    r = _compose(spec, "pull", "--ignore-buildable", "--quiet", check=False)
    if r.err:
        log(r.err[-2000:])
    log("Starting containers...")
    r = _compose(spec, "up", "-d", "--remove-orphans")
    log((r.out + r.err)[-4000:])
    log("Deployed.")


def update(args: dict) -> str:
    sid = v.site_id(args["site_id"])
    owner = v.username(args["owner"])
    with _global:
        spec = load(sid, owner)
        changes = args.get("changes") or {}
        if "domains" in changes:
            doms = v.domains(changes["domains"])
            clash = set(doms) & _domains_in_use(exclude_id=sid)
            if clash:
                raise ValueError(f"Domain already in use on this server: {', '.join(sorted(clash))}")
            spec["domains"] = doms
        if "options" in changes:
            merged = {**spec["options"], **changes["options"]}
            spec["options"] = _clean_options(spec["type"], merged)
        if "limits" in changes:
            spec["limits"] = _clean_limits(changes["limits"])
        _save(spec)

    def redeploy(log: jobs.JobLog) -> None:
        with _site_lock(sid):
            if spec.get("enabled", True):
                _deploy(spec, log)
            caddy.write_site(spec)

    return jobs.start("site.update", owner, sid, redeploy)


def action(args: dict) -> str:
    sid = v.site_id(args["site_id"])
    owner = v.username(args["owner"])
    act = v.choice(args.get("action"), ("start", "stop", "restart", "rebuild"), "action")
    spec = load(sid, owner)

    def do(log: jobs.JobLog) -> None:
        with _site_lock(sid):
            if act == "stop":
                r = _compose(spec, "stop")
                spec["enabled"] = False
            elif act == "start":
                r = _compose(spec, "up", "-d")
                spec["enabled"] = True
            elif act == "restart":
                r = _compose(spec, "restart")
            else:
                _deploy(spec, log)
                spec["enabled"] = True
                r = None
            if r is not None:
                log((r.out + r.err)[-4000:])
            _write_private(_spec_path(sid), json.dumps(spec, indent=2))
            log(f"{act}: done")

    return jobs.start(f"site.{act}", owner, sid, do)


def status(args: dict) -> dict:
    spec = load(args["site_id"], v.username(args["owner"]))
    r = _compose(spec, "ps", "--all", "--format", "json", check=False, timeout=30)
    containers = []
    for line in r.out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items = json.loads(line)
        except json.JSONDecodeError:
            continue
        for c in items if isinstance(items, list) else [items]:
            containers.append({
                "service": c.get("Service"),
                "state": c.get("State"),
                "status": c.get("Status"),
                "health": c.get("Health", ""),
            })
    return {"containers": containers, "enabled": spec.get("enabled", True)}


def info(args: dict) -> dict:
    """Details shown to the site owner (includes their own DB credentials)."""
    spec = load(args["site_id"], v.username(args["owner"]))
    return {
        "id": spec["id"], "name": spec["name"], "type": spec["type"],
        "domains": spec["domains"], "options": spec["options"], "limits": spec["limits"],
        "port": spec["port"], "enabled": spec.get("enabled", True),
        "db": ({"host": "db", "port": 3306, "name": spec["db"]["name"], "user": spec["db"]["user"],
                "password": spec["db"]["password"]} if spec.get("db") else None),
        "sftp_path": f"/{spec['name']}",
    }


def logs(args: dict) -> str:
    spec = load(args["site_id"], v.username(args["owner"]))
    lines = v.int_range(args.get("lines", 200), 10, 2000, "lines")
    services = ["app", "db", "cron", "opensearch", "valkey"]
    svc = v.choice(args.get("service") or "app", tuple(services), "service")
    r = _compose(spec, "logs", "--no-color", "--timestamps", "--tail", str(lines), svc,
                 check=False, timeout=30)
    return (r.out + r.err)[-200_000:]


def db_export(args: dict) -> str:
    spec = load(args["site_id"], v.username(args["owner"]))
    if not spec.get("db"):
        raise ValueError("This site has no database.")
    fname = f"{spec['db']['name']}-{time.strftime('%Y%m%d-%H%M%S')}.sql.gz"
    target = paths.site_dir(spec["owner"], spec["name"]) / "db-exports" / fname

    def do(log: jobs.JobLog) -> None:
        st = paths.site_state(spec["id"])
        dump = subprocess.Popen(
            ["docker", "compose", "-f", str(st / "compose.json"), "-p", f"ms-{spec['id']}",
             "exec", "-T", "db", "sh", "-c",
             'exec mariadb-dump --single-transaction --routines --triggers -uroot '
             '-p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        # Written by the client UID so a planted symlink can't redirect a root write.
        writer = subprocess.Popen(
            ["setpriv", f"--reuid={spec['uid']}", f"--regid={spec['gid']}", "--clear-groups",
             "--no-new-privs", "--", "dd", f"of={target}", "status=none", "conv=excl"],
            stdin=subprocess.PIPE,
        )
        assert dump.stdout and writer.stdin
        with gzip.GzipFile(fileobj=writer.stdin, mode="wb") as gz:
            shutil.copyfileobj(dump.stdout, gz)
        writer.stdin.close()
        derr = dump.stderr.read().decode(errors="replace") if dump.stderr else ""
        if dump.wait() != 0 or writer.wait() != 0:
            raise RuntimeError(f"Export failed: {derr[-1000:]}")
        log(f"Exported to {spec['name']}/db-exports/{fname}")

    return jobs.start("db.export", spec["owner"], spec["id"], do)


def db_import(args: dict) -> str:
    spec = load(args["site_id"], v.username(args["owner"]))
    if not spec.get("db"):
        raise ValueError("This site has no database.")
    fname = v.sql_file(args["file"])
    src = paths.site_dir(spec["owner"], spec["name"]) / "db-exports" / fname

    def do(log: jobs.JobLog) -> None:
        st = paths.site_state(spec["id"])
        # Read as the client UID: a symlink to a root-only file just fails.
        reader = subprocess.Popen(
            ["setpriv", f"--reuid={spec['uid']}", f"--regid={spec['gid']}", "--clear-groups",
             "--no-new-privs", "--", "cat", "--", str(src)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        imp = subprocess.Popen(
            ["docker", "compose", "-f", str(st / "compose.json"), "-p", f"ms-{spec['id']}",
             "exec", "-T", "db", "sh", "-c",
             'exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD" "$MARIADB_DATABASE"'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert reader.stdout and imp.stdin
        src_stream = gzip.GzipFile(fileobj=reader.stdout) if fname.endswith(".gz") else reader.stdout
        try:
            shutil.copyfileobj(src_stream, imp.stdin)
        finally:
            imp.stdin.close()
        out, err = imp.communicate()
        if reader.wait() != 0:
            raise RuntimeError("Could not read the import file.")
        if imp.returncode != 0:
            raise RuntimeError(f"Import failed: {err.decode(errors='replace')[-1000:]}")
        log(f"Imported {fname}")

    return jobs.start("db.import", spec["owner"], spec["id"], do)


def delete(args: dict) -> str:
    sid = v.site_id(args["site_id"])
    owner = v.username(args["owner"])
    spec = load(sid, owner)
    keep_files = v.bool_(args.get("keep_files", False))

    def do(log: jobs.JobLog) -> None:
        with _site_lock(sid):
            caddy.disable_site(sid)
            r = _compose(spec, "down", "--volumes", "--remove-orphans", "--rmi", "local", check=False)
            log((r.out + r.err)[-2000:])
            sdir = paths.site_dir(spec["owner"], spec["name"])
            if not keep_files and sdir.exists():
                shutil.rmtree(sdir)  # rmtree does not follow symlinks
                log("Site files removed.")
            elif sdir.exists():
                archived = sdir.with_name(f"{spec['name']}.deleted-{int(time.time())}")
                os.rename(sdir, archived)
                log(f"Site files kept at {archived.name}/")
            (paths.DUMPS_DIR / f"{sid}.sql.gz").unlink(missing_ok=True)
            shutil.rmtree(paths.site_state(sid), ignore_errors=True)
            log("Site deleted.")

    return jobs.start("site.delete", owner, sid, do)


def owner_has_sites(owner: str) -> bool:
    return any(s["owner"] == owner for s in all_specs())
