"""MuzzStack root agent.

Listens on a Unix socket (root:muzzstack 0660) and executes a fixed set of
validated operations on behalf of the web panel. The web panel itself runs as
an unprivileged user with no Docker access; this is the only bridge.

Protocol: one JSON request line {"op": str, "args": {...}} -> one JSON reply line.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import socketserver
import struct
import sys
from typing import Any, Callable

from ..common.validate import ValidationError
from ..common import validate as v
from . import backup, jobs, paths, sites, system, users
from .runner import CommandError

log = logging.getLogger("muzzstack.agent")
MAX_REQUEST = 1 << 20


def _job_get(a: dict) -> dict:
    jid = v.job_id(a["job_id"])
    job = jobs.get(jid)
    owner = a.get("owner")
    if not job or (owner is not None and job["owner"] != v.username(owner)):
        raise sites.NotFound("Job not found.")
    return job


def _user_delete(a: dict) -> None:
    u = v.username(a["username"])
    if sites.owner_has_sites(u):
        raise ValueError("Delete the user's sites first.")
    users.delete(u)


OPS: dict[str, Callable[[dict], Any]] = {
    "ping": lambda a: "pong",
    # accounts
    "user.create": lambda a: users.create(a["username"]),
    "user.delete": _user_delete,
    "user.set_sftp_password": lambda a: users.set_sftp_password(a["username"], a["password"]),
    "user.disable_sftp_password": lambda a: users.disable_sftp_password(a["username"]),
    "user.set_ssh_keys": lambda a: users.set_ssh_keys(a["username"], a["keys"]),
    "user.get_ssh_keys": lambda a: users.get_ssh_keys(a["username"]),
    "user.set_enabled": lambda a: users.set_enabled(a["username"], v.bool_(a["enabled"])),
    # sites
    "site.create": sites.create,
    "site.update": sites.update,
    "site.action": sites.action,
    "site.status": sites.status,
    "site.info": sites.info,
    "site.logs": sites.logs,
    "site.delete": sites.delete,
    "site.db_export": sites.db_export,
    "site.db_import": sites.db_import,
    "job.get": _job_get,
    # system (admin)
    "system.status": system.status,
    "system.update_images": system.update_images,
    "system.os_upgrade": system.os_upgrade,
    "system.reboot": system.reboot,
    # backups (admin)
    "backup.get_config": backup.get_config,
    "backup.configure": backup.configure,
    "backup.test": backup.test,
    "backup.run": backup.run_backup,
    "backup.snapshots": backup.snapshots,
    "backup.restore_site": backup.restore_site,
}


def dispatch(req: Any) -> dict:
    if not isinstance(req, dict) or not isinstance(req.get("op"), str):
        return {"ok": False, "code": "invalid", "error": "Malformed request."}
    op = req["op"]
    args = req.get("args") or {}
    fn = OPS.get(op)
    if fn is None or not isinstance(args, dict):
        return {"ok": False, "code": "invalid", "error": "Unknown operation."}
    try:
        return {"ok": True, "result": fn(args)}
    except sites.NotFound as e:
        return {"ok": False, "code": "not_found", "error": str(e)}
    except (ValidationError, ValueError, KeyError, FileExistsError) as e:
        msg = f"Missing field: {e}" if isinstance(e, KeyError) else str(e)
        return {"ok": False, "code": "invalid", "error": msg}
    except CommandError as e:
        log.warning("op %s failed: %s", op, e)
        return {"ok": False, "code": "error", "error": "Operation failed.", "detail": str(e)[-2000:]}
    except Exception as e:  # noqa: BLE001
        log.exception("op %s crashed", op)
        return {"ok": False, "code": "error", "error": "Operation failed.", "detail": str(e)[-2000:]}


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        if uid not in self.server.allowed_uids:  # type: ignore[attr-defined]
            log.warning("rejected connection from uid %s", uid)
            return
        line = self.rfile.readline(MAX_REQUEST + 1)
        if len(line) > MAX_REQUEST:
            resp = {"ok": False, "code": "invalid", "error": "Request too large."}
        else:
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                req = None
            resp = dispatch(req)
            log.info("op=%s uid=%s ok=%s", (req or {}).get("op") if isinstance(req, dict) else "?",
                     uid, resp["ok"])
        self.wfile.write(json.dumps(resp).encode() + b"\n")


# Unix-only; the fallback just lets tests import dispatch() on other platforms.
_UnixServer = getattr(socketserver, "ThreadingUnixStreamServer", object)


class Server(_UnixServer):  # type: ignore[misc,valid-type]
    daemon_threads = True
    allowed_uids: set[int]


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s",
                        stream=sys.stdout)
    if os.geteuid() != 0:
        sys.exit("muzzstack-agent must run as root")
    os.umask(0o077)
    sock_path = paths.SOCKET_PATH
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass
    import grp
    import pwd

    srv = Server(str(sock_path), Handler)
    web_uid = pwd.getpwnam(paths.WEB_USER).pw_uid
    web_gid = grp.getgrnam(paths.WEB_USER).gr_gid
    os.chown(sock_path.parent, 0, web_gid)
    os.chmod(sock_path.parent, 0o750)
    os.chown(sock_path, 0, web_gid)
    os.chmod(sock_path, 0o660)
    srv.allowed_uids = {0, web_uid}
    users.ensure_base()
    log.info("MuzzStack agent listening on %s", sock_path)
    srv.serve_forever()


if __name__ == "__main__":
    main()
