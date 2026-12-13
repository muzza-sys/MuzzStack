"""Local UI preview with a fake agent and demo data (no Docker/root needed).

    python scripts/dev_server.py      -> http://127.0.0.1:8800
    Logins: admin / admin-password-1   client: acme / acme-password-1

Development only: it also exposes /__demo/login for screenshot automation
(see scripts/screenshots.py). Never run this on a server.
"""

import json
import os
import sys
import tempfile
import time
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="muzzstack-dev-")
os.environ.update(MUZZSTACK_DEV="1", MUZZSTACK_DB=str(Path(tmp) / "panel.db"),
                  MUZZSTACK_REQUIRE_ADMIN_2FA="0", MUZZSTACK_SERVER_IP="203.0.113.10",
                  MUZZSTACK_SFTP_HOST="panel.example.com")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import uvicorn  # noqa: E402
from fastapi.responses import RedirectResponse  # noqa: E402

from muzzstack.common import agent_client  # noqa: E402
from muzzstack.web import app as webapp, auth, db  # noqa: E402

NOW = int(time.time())
DAY = 86400

# ------------------------------------------------------------------ demo data

USERS = [  # username, role, max_sites, memory_mb, cpus, types, totp, last_login_ago
    ("admin", "admin", 3, 512, 1, "static,php,node,python,magento", 1, 600),
    ("acme", "client", 5, 4096, 2, "static,php,node,python,magento", 1, 3 * 3600),
    ("northwind", "client", 3, 1024, 1, "static,php,python", 0, 2 * DAY),
    ("bluebird", "client", 1, 512, 0.5, "static", 0, 9 * DAY),
]
SITES = [  # id, owner, name, type, domains, age_days
    ("acmeshop0001", "acme", "shop", "magento", ["shop.acme.example", "www.shop.acme.example"], 41),
    ("acmewww00002", "acme", "www", "static", ["acme.example", "www.acme.example"], 63),
    ("acmeapi00003", "acme", "api", "node", ["api.acme.example"], 12),
    ("nwblog000004", "northwind", "blog", "php", ["blog.northwind.example"], 120),
    ("nwdash000005", "northwind", "dashboard", "python", ["dash.northwind.example"], 5),
    ("bbland000006", "bluebird", "landing", "static", ["bluebird.example"], 2),
]
OPTIONS = {
    "static": {"webroot": "dist"},
    "php": {"webroot": "public", "php_version": "8.3"},
    "magento": {"webroot": "pub", "php_version": "8.3"},
    "node": {"node_version": "22", "install_cmd": "npm ci --omit=dev", "start_cmd": "node server.js"},
    "python": {"python_version": "3.12", "install_cmd": "python -m venv .venv && .venv/bin/pip install -r requirements.txt",
               "start_cmd": "gunicorn --bind 0.0.0.0:8000 --workers 2 app:app"},
}
SERVICES = {
    "static": ["app"], "php": ["app", "db"], "node": ["app"], "python": ["app", "db"],
    "magento": ["app", "cron", "db", "opensearch", "valkey"],
}
LOG = """2026-12-13T09:41:02Z app  | [notice] fpm is running, pid 1
2026-12-13T09:41:02Z app  | [notice] ready to handle connections
2026-12-13T09:41:03Z app  | nginx: start worker processes
2026-12-13T10:02:17Z app  | 172.30.4.1 - "GET / HTTP/1.1" 200 18342 "-" "Mozilla/5.0"
2026-12-13T10:02:18Z app  | 172.30.4.1 - "GET /static/version1734/frontend/Acme/default/en_US/css/styles-m.css HTTP/1.1" 200 91234
2026-12-13T10:02:19Z app  | 172.30.4.1 - "GET /customer/section/load/?sections=cart HTTP/1.1" 200 412
2026-12-13T10:05:44Z app  | 172.30.4.1 - "POST /checkout/cart/add/ HTTP/1.1" 200 96
2026-12-13T10:06:01Z app  | 172.30.4.1 - "GET /checkout/ HTTP/1.1" 200 22871
2026-12-13T10:11:30Z app  | [notice] child 211 exited with code 0 after 3600.004 seconds from start
"""
DEPLOY_LOG = """Building site image...
#1 [internal] load build definition from Dockerfile
#4 [1/3] FROM docker.io/serversideup/php:8.3-fpm-nginx
#5 [2/3] RUN install-php-extensions bcmath gd intl soap xsl sockets ftp
#6 [3/3] RUN docker-php-serversideup-set-id www-data 10001:10001
#7 exporting to image
#7 naming to docker.io/muzzstack/site-acmeshop0001:latest done
Pulling images...
Starting containers...
 Container ms-acmeshop0001-db-1          Healthy
 Container ms-acmeshop0001-opensearch-1  Started
 Container ms-acmeshop0001-valkey-1      Started
 Container ms-acmeshop0001-app-1         Started
 Container ms-acmeshop0001-cron-1        Started
Deployed.
Reverse proxy configured. HTTPS certificates are issued automatically once DNS points at this server.
"""
_jobs = [0]


def demo_agent(op, timeout=120, **a):
    if op in ("site.create", "site.update", "site.action", "site.delete", "site.db_export",
              "site.db_import", "system.update_images", "system.os_upgrade", "backup.run",
              "backup.test", "backup.restore_site"):
        _jobs[0] += 1
        return f"{_jobs[0]:016d}"
    if op == "site.info":
        r = db.one("SELECT * FROM sites WHERE id=?", a["site_id"])
        t = r["type"]
        has_db = t in ("php", "magento", "python")
        u = db.one("SELECT * FROM users WHERE id=?", r["owner_id"])
        return {"id": r["id"], "name": r["name"], "type": t, "domains": json.loads(r["domains"]),
                "options": {"env": {"APP_ENV": "production"}, **OPTIONS[t]},
                "limits": {"memory_mb": u["memory_mb"], "cpus": u["cpus"]}, "port": 20001, "enabled": True,
                "db": ({"host": "db", "port": 3306, "name": r["name"], "user": r["name"],
                        "password": "q7Vd-3kR9xLm2pWz8TnY4bHc"} if has_db else None),
                "sftp_path": f"/{r['name']}"}
    if op == "site.status":
        t = db.one("SELECT type FROM sites WHERE id=?", a["site_id"])["type"]
        return {"enabled": True, "containers": [
            {"service": s, "state": "running",
             "status": "Up 6 days" + (" (healthy)" if s == "db" else ""), "health": ""}
            for s in SERVICES[t]]}
    if op == "site.logs":
        return LOG
    if op == "job.get":
        return {"status": "ok", "log": DEPLOY_LOG, "kind": "site.create"}
    if op == "user.get_ssh_keys":
        return ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@laptop"]
    if op == "backup.get_config":
        return {"config": {"host": "u123456.your-storagebox.example", "port": 23, "user": "u123456",
                           "path": "/backups/muzzstack", "enabled": True,
                           "keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6},
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8x2cQ0pVJk3sYw6hN1mRr4dLq7tZf9uE5aG0iKjXyH muzzstack-backup",
                "status": {"last_run": NOW - 7 * 3600, "result": "ok", "detail": "Backup completed"}}
    if op == "backup.snapshots":
        return [{"id": f"{0x3fa2c1d0 + i * 977:08x}",
                 "time": time.strftime("%Y-%m-%d", time.gmtime(NOW - i * DAY)) + f" 02:3{i % 10}:00",
                 "hostname": "web-01"} for i in range(8)]
    if op == "system.status":
        return {"hostname": "web-01", "os": "Debian GNU/Linux 13 (trixie)", "kernel": "6.12.48+deb13-amd64",
                "uptime_h": 312, "load": [0.42, 0.37, 0.31], "cpus": 8, "mem_total_mb": 32000,
                "mem_avail_mb": 19850, "disk_total_gb": 240.0, "disk_free_gb": 171.4, "docker": "29.1.2",
                "containers_running": 13, "sites": 6, "pending_updates": 0, "pending_security": 0,
                "pending_list": [], "reboot_required": False,
                "last_image_update": {"last_run": NOW - 5 * 3600, "result": "ok", "detail": "All sites up to date"},
                "last_os_update": {"last_run": NOW - 3 * DAY, "result": "ok"}}
    return None


def seed() -> None:
    db.init()
    ids = {}
    for name, role, ms, mem, cpu, types, totp, ago in USERS:
        ids[name] = db.exec_(
            "INSERT INTO users (username, email, password_hash, role, max_sites, memory_mb, cpus, allowed_types,"
            " totp_enabled, created_at, last_login) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            name, f"{name}@example.com" if role == "client" else "", auth.hash_password(f"{name}-password-1"),
            role, ms, mem, cpu, types, totp, NOW - 200 * DAY, NOW - ago)
    for sid, owner, name, t, doms, age in SITES:
        db.exec_("INSERT INTO sites (id, owner_id, name, type, domains, created_at) VALUES (?,?,?,?,?,?)",
                 sid, ids[owner], name, t, json.dumps(doms), NOW - age * DAY)
    for i, (kind, ago) in enumerate([("site.create", 41 * DAY), ("site.update", 9 * DAY),
                                     ("db.export", 2 * DAY), ("site.rebuild", 3 * 3600)]):
        db.exec_("INSERT INTO jobs (id, user_id, site_id, kind, created_at) VALUES (?,?,?,?,?)",
                 f"{9000 + i:016d}", ids["acme"], "acmeshop0001", kind, NOW - ago)
    events = [
        (ids["admin"], ids["acme"], "user.create", "acme", 200 * DAY, "client"),
        (ids["acme"], ids["acme"], "site.create", "acmeshop0001", 41 * DAY, "shop (magento) shop.acme.example"),
        (ids["acme"], ids["acme"], "account.2fa_enable", None, 40 * DAY, ""),
        (ids["admin"], ids["northwind"], "user.plan", "northwind", 30 * DAY, '{"max_sites": 3}'),
        (ids["acme"], ids["acme"], "site.update", "acmeshop0001", 9 * DAY, ""),
        (ids["acme"], ids["acme"], "db.export", "acmeshop0001", 2 * DAY, ""),
        (ids["admin"], None, "backup.configure", "u123456.your-storagebox.example", DAY, ""),
        (ids["acme"], ids["acme"], "site.rebuild", "acmeshop0001", 3 * 3600, ""),
        (ids["acme"], ids["acme"], "login", None, 3 * 3600, ""),
        (ids["admin"], ids["admin"], "login", None, 600, ""),
    ]
    for actor, subject, action, target, ago, detail in events:
        db.exec_("INSERT INTO audit (ts, actor_id, subject_id, action, target, ip, detail) VALUES (?,?,?,?,?,?,?)",
                 NOW - ago, actor, subject, action, target, "198.51.100.24", detail)


agent_client.call = demo_agent
seed()


@webapp.app.get("/__demo/login")
def demo_login(user: str, next: str = "/sites", theme: str = "light"):
    """Dev-only: sign in as a seeded user so screenshots can be automated."""
    row = db.one("SELECT * FROM users WHERE username=?", user)
    if row is None or theme not in ("light", "dark", "system") or not next.startswith("/") or next.startswith("//"):
        return RedirectResponse("/login", status_code=303)
    db.exec_("UPDATE users SET theme=? WHERE id=?", theme, row["id"])
    token = auth.create_session(row["id"], True, "198.51.100.24",
                                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/146.0")
    resp = RedirectResponse(next, status_code=303)
    webapp.set_cookie(resp, token)
    return resp


# Starlette matches routes in order; move the dev route ahead of the catch-alls.
webapp.app.router.routes.insert(0, webapp.app.router.routes.pop())

if __name__ == "__main__":
    uvicorn.run(webapp.app, host="127.0.0.1", port=int(os.environ.get("PORT", 8800)), log_level="warning")
