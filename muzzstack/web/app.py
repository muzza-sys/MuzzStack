"""MuzzStack web panel.

Runs as the unprivileged `muzzstack` user, bound to 127.0.0.1 behind Caddy.
Privileged work is delegated to the root agent over a Unix socket.

Isolation rules (enforced here and re-checked by the agent):
  * every site lookup goes through `site_for()`, which returns 404 - never 403 -
    for sites the user does not own, so existence is not revealed;
  * site ids are random, not sequential, so they cannot be enumerated;
  * clients never see other users' names, sites, jobs or audit entries.
"""

from __future__ import annotations

import io
import json
import os
import secrets
import string
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

import segno
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import __version__
from ..common import agent_client
from ..common import validate as v
from ..common.agent_client import AgentError
from . import auth, db

HERE = Path(__file__).parent
PANEL_NAME = os.environ.get("MUZZSTACK_PANEL_NAME", "MuzzStack")
SERVER_IP = os.environ.get("MUZZSTACK_SERVER_IP", "")
SFTP_HOST = os.environ.get("MUZZSTACK_SFTP_HOST", "")
SFTP_PORT = os.environ.get("MUZZSTACK_SFTP_PORT", "22")
REQUIRE_ADMIN_2FA = os.environ.get("MUZZSTACK_REQUIRE_ADMIN_2FA", "1") == "1"

@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init()
    yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")
templates.env.globals.update(panel_name=PANEL_NAME, version=__version__)

TYPE_LABELS = {
    "static": "Static website (HTML/CSS/JS)",
    "php": "PHP website (WordPress, Laravel, ...)",
    "magento": "Magento 2 (PHP, MariaDB, OpenSearch, Valkey)",
    "node": "Node.js app",
    "python": "Python app (WSGI/ASGI)",
}
TYPE_NAMES = {"static": "Static", "php": "PHP", "magento": "Magento 2", "node": "Node.js", "python": "Python"}
TYPE_DESC = {
    "static": "HTML, CSS and JavaScript served by nginx.",
    "php": "PHP-FPM and nginx. WordPress, Laravel, Symfony.",
    "magento": "PHP, MariaDB, OpenSearch, Valkey and cron.",
    "node": "Any Node.js server listening on $PORT.",
    "python": "WSGI or ASGI app, installed from requirements.txt.",
}
templates.env.globals.update(TYPE_LABELS=TYPE_LABELS, TYPE_NAMES=TYPE_NAMES, TYPE_DESC=TYPE_DESC)


def _fmt_ts(ts: Any) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(ts))) if ts else "never"


templates.env.filters["dt"] = _fmt_ts

OK_MESSAGES = {
    "saved": "Changes saved.",
    "pw": "Password changed. Other sessions were signed out.",
    "2fa_on": "Two-factor authentication enabled.",
    "2fa_off": "Two-factor authentication disabled.",
    "sftp": "SFTP password updated.",
    "keys": "SSH keys updated.",
    "user": "User created.",
    "deleted": "Deleted.",
    "sessions": "Other sessions signed out.",
    "backup": "Backup settings saved.",
    "reboot": "Reboot scheduled in 1 minute.",
}


# ====================================================================== plumbing

class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


class NotFound(Exception):
    pass


class Invalid(Exception):
    def __init__(self, msg: str):
        self.msg = msg


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp: Response = await call_next(request)
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if not request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.exception_handler(Redirect)
async def _redirect(_req: Request, exc: Redirect):
    return RedirectResponse(exc.url, status_code=303)


@app.exception_handler(NotFound)
async def _nf(request: Request, _exc: NotFound):
    return templates.TemplateResponse(request, "error.html",
                                      {"sess": None, "code": 404, "message": "Not found."}, status_code=404)


@app.exception_handler(StarletteHTTPException)
async def _http(request: Request, exc: StarletteHTTPException):
    msg = {404: "Not found.", 405: "Method not allowed.", 403: "Forbidden."}.get(exc.status_code, "Error.")
    return templates.TemplateResponse(request, "error.html",
                                      {"sess": None, "code": exc.status_code, "message": msg},
                                      status_code=exc.status_code)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def get_session(request: Request, allow_pending_mfa: bool = False) -> auth.Session:
    s = auth.load_session(request.cookies.get(auth.COOKIE))
    if s is None:
        raise Redirect("/login")
    if not s.mfa_ok and not allow_pending_mfa:
        raise Redirect("/login/2fa")
    if (REQUIRE_ADMIN_2FA and s.is_admin and s.mfa_ok and not s.user["totp_enabled"]
            and not request.url.path.startswith(("/account", "/logout"))):
        raise Redirect("/account?setup=2fa")
    return s


def require_admin(s: auth.Session) -> None:
    if not s.is_admin:
        raise NotFound()


async def read_form(request: Request, s: auth.Session) -> dict[str, Any]:
    f = await request.form()
    if not auth.csrf_ok(s, f.get("csrf")):
        raise StarletteHTTPException(403)
    return {k: f.get(k) for k in f.keys()}


def render(request: Request, name: str, s: auth.Session | None, http_status: int = 200, **ctx: Any):
    ok = request.query_params.get("ok")
    ctx.setdefault("ok_msg", OK_MESSAGES.get(ok or ""))
    ctx.setdefault("error", None)
    return templates.TemplateResponse(request, name, {"sess": s, **ctx}, status_code=http_status)


def set_cookie(resp: Response, token: str) -> None:
    resp.set_cookie(auth.COOKIE, token, httponly=True, secure=not auth.DEV, samesite="strict",
                    path="/", max_age=auth.ABSOLUTE_TIMEOUT)


def agent_msg(e: AgentError, s: auth.Session) -> str:
    """Admins get diagnostic detail; clients only the safe message."""
    if s.is_admin and e.detail:
        return f"{e.message} {e.detail}"
    return e.message


def site_for(s: auth.Session, site_id: str):
    """The single authorization gate for sites. 404 for anything not owned."""
    if not isinstance(site_id, str) or not v.SITE_ID_RE.fullmatch(site_id):
        raise NotFound()
    row = db.one("SELECT s.*, u.username AS owner_name FROM sites s JOIN users u ON u.id = s.owner_id "
                 "WHERE s.id = ?", site_id)
    if row is None or (not s.is_admin and row["owner_id"] != s.user["id"]):
        raise NotFound()
    return row


def record_job(job_id: str, user_id: int | None, site_id: str | None, kind: str) -> None:
    db.exec_("INSERT INTO jobs (id, user_id, site_id, kind, created_at) VALUES (?,?,?,?,?)",
             job_id, user_id, site_id, kind, db.now())


def new_site_id() -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(12))


# ====================================================================== auth routes

@app.get("/", include_in_schema=False)
def index(request: Request):
    s = auth.load_session(request.cookies.get(auth.COOKIE))
    return RedirectResponse("/sites" if s and s.mfa_ok else "/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return render(request, "login.html", None)


@app.post("/login")
async def login(request: Request):
    f = await request.form()
    username = str(f.get("username") or "").strip().lower()[:64]
    password = str(f.get("password") or "")[:256]
    ip = client_ip(request)
    if auth.rate_limited(ip, username):
        db.audit(None, None, "login.rate_limited", username, ip)
        return render(request, "login.html", None, 429, error="Too many attempts. Try again later.")
    user = auth.verify_login(username, password)
    if user is None:
        auth.record_failure(ip, username)
        db.audit(None, None, "login.failed", username, ip)
        return render(request, "login.html", None, 401, error="Invalid username or password.")
    auth.clear_failures(username)
    token = auth.create_session(user["id"], mfa_ok=not user["totp_enabled"], ip=ip,
                                ua=request.headers.get("user-agent", ""))
    if not user["totp_enabled"]:
        db.exec_("UPDATE users SET last_login=? WHERE id=?", db.now(), user["id"])
        db.audit(user["id"], user["id"], "login", None, ip)
    resp = RedirectResponse("/login/2fa" if user["totp_enabled"] else "/sites", status_code=303)
    set_cookie(resp, token)
    return resp


@app.get("/login/2fa", response_class=HTMLResponse)
def mfa_form(request: Request):
    s = get_session(request, allow_pending_mfa=True)
    if s.mfa_ok:
        raise Redirect("/sites")
    return render(request, "login_2fa.html", s)


@app.post("/login/2fa")
async def mfa(request: Request):
    s = get_session(request, allow_pending_mfa=True)
    f = await read_form(request, s)
    ip = client_ip(request)
    uname = s.user["username"]
    if auth.rate_limited(ip, uname):
        auth.destroy_session(s.token_hash)
        raise Redirect("/login")
    if not auth.verify_totp(s.user, f.get("code") or ""):
        auth.record_failure(ip, uname)
        db.audit(s.user["id"], s.user["id"], "login.2fa_failed", None, ip)
        return render(request, "login_2fa.html", s, 401, error="Invalid code.")
    auth.clear_failures(uname)
    token = auth.upgrade_session(request.cookies.get(auth.COOKIE, ""), ip, request.headers.get("user-agent", ""))
    db.exec_("UPDATE users SET last_login=? WHERE id=?", db.now(), s.user["id"])
    db.audit(s.user["id"], s.user["id"], "login", None, ip)
    resp = RedirectResponse("/sites", status_code=303)
    set_cookie(resp, token)
    return resp


@app.post("/logout")
async def logout(request: Request):
    s = get_session(request, allow_pending_mfa=True)
    await read_form(request, s)
    auth.destroy_session(s.token_hash)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.COOKIE, path="/")
    return resp


# ====================================================================== sites

@app.get("/sites", response_class=HTMLResponse)
def sites_list(request: Request):
    s = get_session(request)
    if s.is_admin:
        rows = db.all_("SELECT s.*, u.username AS owner_name FROM sites s JOIN users u ON u.id=s.owner_id "
                       "ORDER BY u.username, s.name")
    else:
        rows = db.all_("SELECT s.*, NULL AS owner_name FROM sites s WHERE owner_id=? ORDER BY name", s.user["id"])
    sites = [dict(r, domains=json.loads(r["domains"])) for r in rows]
    return render(request, "sites.html", s, sites=sites)


def _site_form_ctx(s: auth.Session) -> dict:
    owners = (db.all_("SELECT id, username, allowed_types, max_sites FROM users "
                      "WHERE role='client' AND disabled=0 ORDER BY username") if s.is_admin else [])
    allowed = v.APP_TYPES if s.is_admin else tuple(s.user["allowed_types"].split(","))
    return {"owners": owners, "allowed_types": allowed, "v": v, "server_ip": SERVER_IP}


@app.get("/sites/new", response_class=HTMLResponse)
def site_new_form(request: Request):
    s = get_session(request)
    return render(request, "site_new.html", s, form={}, **_site_form_ctx(s))


@app.post("/sites/new")
async def site_new(request: Request):
    s = get_session(request)
    f = await read_form(request, s)
    try:
        if s.is_admin:
            owner = db.one("SELECT * FROM users WHERE id=? AND role='client' AND disabled=0",
                           int(f.get("owner_id") or 0))
            if owner is None:
                raise Invalid("Choose a client to own this site.")
        else:
            owner = s.user
        name = v.site_name((f.get("name") or "").strip().lower())
        t = v.app_type(f.get("type"))
        if t not in owner["allowed_types"].split(","):
            raise Invalid("This application type is not enabled for the account.")
        doms = v.domains(f.get("domains") or "")
        if t == "magento" and owner["memory_mb"] < 2048:
            raise Invalid("Magento needs a plan with at least 2048 MB memory.")
        count = db.one("SELECT COUNT(*) n FROM sites WHERE owner_id=?", owner["id"])["n"]
        if count >= owner["max_sites"]:
            raise Invalid(f"Site limit reached ({owner['max_sites']}).")
        if db.one("SELECT 1 FROM sites WHERE owner_id=? AND name=?", owner["id"], name):
            raise Invalid("A site with that name already exists.")
        options = {
            "webroot": f.get("webroot"),
            "php_version": f.get("php_version"),
            "node_version": f.get("node_version"),
            "python_version": f.get("python_version"),
            "start_cmd": f.get("start_cmd"),
            "env": v.env(f.get("env") or ""),
        }
        if f.get("install_cmd") is not None:
            options["install_cmd"] = f.get("install_cmd")
        options = {k: val for k, val in options.items() if val not in (None, "")}
    except (v.ValidationError, Invalid) as e:
        return render(request, "site_new.html", s, 400, form=f, error=getattr(e, "msg", str(e)),
                      **_site_form_ctx(s))

    sid = new_site_id()
    db.exec_("INSERT INTO sites (id, owner_id, name, type, domains, created_at) VALUES (?,?,?,?,?,?)",
             sid, owner["id"], name, t, json.dumps(doms), db.now())
    try:
        jid = agent_client.call(
            "site.create", site_id=sid, owner=owner["username"], name=name, type=t, domains=doms,
            options=options, database=v.bool_(f.get("database")),
            limits={"memory_mb": owner["memory_mb"], "cpus": owner["cpus"]},
        )
    except AgentError as e:
        db.exec_("DELETE FROM sites WHERE id=?", sid)
        return render(request, "site_new.html", s, 400, form=f, error=agent_msg(e, s), **_site_form_ctx(s))
    record_job(jid, owner["id"], sid, "site.create")
    db.audit(s.user["id"], owner["id"], "site.create", sid, client_ip(request), f"{name} ({t}) {' '.join(doms)}")
    raise Redirect(f"/jobs/{jid}")


@app.get("/sites/{site_id}", response_class=HTMLResponse)
def site_detail(request: Request, site_id: str):
    s = get_session(request)
    row = site_for(s, site_id)
    info, status, err = None, None, None
    try:
        info = agent_client.call("site.info", site_id=row["id"], owner=row["owner_name"])
        status = agent_client.call("site.status", site_id=row["id"], owner=row["owner_name"], timeout=40)
    except AgentError as e:
        err = agent_msg(e, s)
    jobs = db.all_("SELECT * FROM jobs WHERE site_id=? ORDER BY created_at DESC LIMIT 10", row["id"])
    return render(request, "site_detail.html", s, site=row, info=info, status=status, jobs=jobs,
                  error=err, v=v, server_ip=SERVER_IP, sftp_host=SFTP_HOST, sftp_port=SFTP_PORT,
                  env_text="\n".join(f"{k}={val}" for k, val in ((info or {}).get("options", {}).get("env") or {}).items()))


@app.post("/sites/{site_id}/action")
async def site_action(request: Request, site_id: str):
    s = get_session(request)
    row = site_for(s, site_id)
    f = await read_form(request, s)
    act = f.get("action")
    if act not in ("start", "stop", "restart", "rebuild"):
        raise NotFound()
    try:
        jid = agent_client.call("site.action", site_id=row["id"], owner=row["owner_name"], action=act)
    except AgentError as e:
        return render(request, "error.html", s, 400, code=400, message=agent_msg(e, s))
    record_job(jid, row["owner_id"], row["id"], f"site.{act}")
    db.audit(s.user["id"], row["owner_id"], f"site.{act}", row["id"], client_ip(request))
    raise Redirect(f"/jobs/{jid}")


@app.post("/sites/{site_id}/settings")
async def site_settings(request: Request, site_id: str):
    s = get_session(request)
    row = site_for(s, site_id)
    f = await read_form(request, s)
    try:
        doms = v.domains(f.get("domains") or "")
        options: dict[str, Any] = {"env": v.env(f.get("env") or "")}
        for k in ("webroot", "php_version", "node_version", "python_version", "start_cmd", "install_cmd"):
            if f.get(k) is not None:
                options[k] = f.get(k)
        changes: dict[str, Any] = {"domains": doms, "options": options}
        if s.is_admin and f.get("memory_mb"):
            changes["limits"] = {"memory_mb": v.int_range(f.get("memory_mb"), 64, 65536, "Memory"),
                                 "cpus": v.float_range(f.get("cpus"), 0.1, 64, "CPUs")}
        jid = agent_client.call("site.update", site_id=row["id"], owner=row["owner_name"], changes=changes)
    except v.ValidationError as e:
        return render(request, "error.html", s, 400, code=400, message=str(e))
    except AgentError as e:
        return render(request, "error.html", s, 400, code=400, message=agent_msg(e, s))
    db.exec_("UPDATE sites SET domains=? WHERE id=?", json.dumps(doms), row["id"])
    record_job(jid, row["owner_id"], row["id"], "site.update")
    db.audit(s.user["id"], row["owner_id"], "site.update", row["id"], client_ip(request))
    raise Redirect(f"/jobs/{jid}")


@app.get("/sites/{site_id}/logs", response_class=HTMLResponse)
def site_logs(request: Request, site_id: str, service: str = "app", lines: int = 200):
    s = get_session(request)
    row = site_for(s, site_id)
    try:
        text = agent_client.call("site.logs", site_id=row["id"], owner=row["owner_name"],
                                 service=service, lines=max(10, min(lines, 2000)), timeout=40)
    except AgentError as e:
        text = agent_msg(e, s)
    services = ["app"] + (["db"] if row["type"] in ("php", "node", "python", "magento") else []) + \
        (["cron", "opensearch", "valkey"] if row["type"] == "magento" else [])
    return render(request, "site_logs.html", s, site=row, logs=text, service=service, services=services)


@app.post("/sites/{site_id}/db/{what}")
async def site_db(request: Request, site_id: str, what: str):
    s = get_session(request)
    row = site_for(s, site_id)
    f = await read_form(request, s)
    if what not in ("export", "import"):
        raise NotFound()
    try:
        if what == "export":
            jid = agent_client.call("site.db_export", site_id=row["id"], owner=row["owner_name"])
        else:
            jid = agent_client.call("site.db_import", site_id=row["id"], owner=row["owner_name"],
                                    file=v.sql_file((f.get("file") or "").strip()))
    except v.ValidationError as e:
        return render(request, "error.html", s, 400, code=400, message=str(e))
    except AgentError as e:
        return render(request, "error.html", s, 400, code=400, message=agent_msg(e, s))
    record_job(jid, row["owner_id"], row["id"], f"db.{what}")
    db.audit(s.user["id"], row["owner_id"], f"db.{what}", row["id"], client_ip(request))
    raise Redirect(f"/jobs/{jid}")


@app.post("/sites/{site_id}/delete")
async def site_delete(request: Request, site_id: str):
    s = get_session(request)
    row = site_for(s, site_id)
    f = await read_form(request, s)
    if (f.get("confirm") or "").strip() != row["name"]:
        return render(request, "error.html", s, 400, code=400,
                      message="Type the site name exactly to confirm deletion.")
    try:
        jid = agent_client.call("site.delete", site_id=row["id"], owner=row["owner_name"],
                                keep_files=v.bool_(f.get("keep_files")))
    except AgentError as e:
        return render(request, "error.html", s, 400, code=400, message=agent_msg(e, s))
    db.exec_("DELETE FROM sites WHERE id=?", row["id"])
    record_job(jid, row["owner_id"], row["id"], "site.delete")
    db.audit(s.user["id"], row["owner_id"], "site.delete", row["id"], client_ip(request), row["name"])
    raise Redirect(f"/jobs/{jid}")


# ====================================================================== jobs

@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_view(request: Request, job_id: str):
    s = get_session(request)
    if not v.JOB_ID_RE.fullmatch(job_id):
        raise NotFound()
    row = db.one("SELECT * FROM jobs WHERE id=?", job_id)
    if row is None or (not s.is_admin and row["user_id"] != s.user["id"]):
        raise NotFound()
    try:
        job = agent_client.call("job.get", job_id=job_id,
                                owner=None if s.is_admin else s.user["username"])
    except AgentError as e:
        if e.code == "not_found":
            job = {"status": "unknown", "log": "Job details are no longer available (agent restarted).",
                   "kind": row["kind"]}
        else:
            job = {"status": "unknown", "log": agent_msg(e, s), "kind": row["kind"]}
    site = None
    if row["site_id"]:
        site = db.one("SELECT id, name FROM sites WHERE id=?", row["site_id"])
    return render(request, "job.html", s, job=job, row=row, site=site)


# ====================================================================== account

def _qr_data_uri(uri: str) -> str:
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=2)
    return "data:image/svg+xml;utf8," + quote(buf.getvalue().decode())


def _account_ctx(s: auth.Session, request: Request) -> dict:
    sessions = db.all_("SELECT token_hash, created_at, last_seen, ip, user_agent FROM sessions "
                       "WHERE user_id=? AND mfa_ok=1 ORDER BY last_seen DESC", s.user["id"])
    keys: list[str] = []
    if not s.is_admin:
        try:
            keys = agent_client.call("user.get_ssh_keys", username=s.user["username"])
        except AgentError:
            pass
    pending_secret = None
    qr = None
    if not s.user["totp_enabled"]:
        # Show a stable pending secret until confirmed.
        pending_secret = s.user["totp_secret"]
        if not pending_secret:
            pending_secret = auth.new_totp_secret()
            db.exec_("UPDATE users SET totp_secret=? WHERE id=?", pending_secret, s.user["id"])
        qr = _qr_data_uri(auth.totp_uri(s.user, pending_secret, PANEL_NAME))
    return {"sessions": sessions, "keys": "\n".join(keys), "totp_secret": pending_secret, "qr": qr,
            "setup_2fa": request.query_params.get("setup") == "2fa",
            "sftp_host": SFTP_HOST, "sftp_port": SFTP_PORT,
            "linux_user": f"ms-{s.user['username']}"}


@app.get("/account", response_class=HTMLResponse)
def account(request: Request):
    s = get_session(request)
    return render(request, "account.html", s, **_account_ctx(s, request))


@app.post("/account/theme")
async def account_theme(request: Request):
    s = get_session(request)
    f = await read_form(request, s)
    theme = f.get("theme")
    if theme not in ("light", "dark", "system"):
        raise NotFound()
    db.exec_("UPDATE users SET theme=? WHERE id=?", theme, s.user["id"])
    back = f.get("back") or "/sites"
    # Only same-site relative paths (no open redirect).
    if not isinstance(back, str) or not back.startswith("/") or back.startswith("//") or "\\" in back:
        back = "/sites"
    raise Redirect(back)


@app.post("/account/{what}")
async def account_post(request: Request, what: str):
    s = get_session(request)
    f = await read_form(request, s)
    uid = s.user["id"]
    ip = client_ip(request)
    err = None
    ok = None
    try:
        if what == "password":
            if auth.verify_login(s.user["username"], f.get("current") or "") is None:
                raise Invalid("Current password is incorrect.")
            new = f.get("new") or ""
            if new != (f.get("confirm") or ""):
                raise Invalid("Passwords do not match.")
            if (msg := auth.check_password_policy(new, s.user["username"])):
                raise Invalid(msg)
            db.exec_("UPDATE users SET password_hash=? WHERE id=?", auth.hash_password(new), uid)
            auth.destroy_user_sessions(uid, except_hash=s.token_hash)
            db.audit(uid, uid, "account.password", None, ip)
            ok = "pw"
        elif what == "2fa-enable":
            if s.user["totp_enabled"]:
                raise Invalid("Already enabled.")
            if not auth.verify_totp(s.user, f.get("code") or ""):
                raise Invalid("Invalid code - check your authenticator app's clock.")
            db.exec_("UPDATE users SET totp_enabled=1 WHERE id=?", uid)
            auth.destroy_user_sessions(uid, except_hash=s.token_hash)
            db.audit(uid, uid, "account.2fa_enable", None, ip)
            ok = "2fa_on"
        elif what == "2fa-disable":
            if s.is_admin and REQUIRE_ADMIN_2FA:
                raise Invalid("Two-factor authentication is mandatory for administrators.")
            if auth.verify_login(s.user["username"], f.get("password") or "") is None or \
                    not auth.verify_totp(s.user, f.get("code") or ""):
                raise Invalid("Password or code incorrect.")
            db.exec_("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", uid)
            db.audit(uid, uid, "account.2fa_disable", None, ip)
            ok = "2fa_off"
        elif what == "sftp-password" and not s.is_admin:
            pw = f.get("password") or ""
            if pw != (f.get("confirm") or ""):
                raise Invalid("Passwords do not match.")
            agent_client.call("user.set_sftp_password", username=s.user["username"],
                              password=v.sftp_password(pw))
            db.audit(uid, uid, "account.sftp_password", None, ip)
            ok = "sftp"
        elif what == "sftp-disable" and not s.is_admin:
            agent_client.call("user.disable_sftp_password", username=s.user["username"])
            db.audit(uid, uid, "account.sftp_password_disable", None, ip)
            ok = "sftp"
        elif what == "ssh-keys" and not s.is_admin:
            agent_client.call("user.set_ssh_keys", username=s.user["username"],
                              keys=v.ssh_keys(f.get("keys") or ""))
            db.audit(uid, uid, "account.ssh_keys", None, ip)
            ok = "keys"
        elif what == "sessions":
            auth.destroy_user_sessions(uid, except_hash=s.token_hash)
            db.audit(uid, uid, "account.sessions_revoke", None, ip)
            ok = "sessions"
        else:
            raise NotFound()
    except (Invalid, v.ValidationError) as e:
        err = getattr(e, "msg", str(e))
    except AgentError as e:
        err = agent_msg(e, s)
    if err:
        s = get_session(request)
        return render(request, "account.html", s, 400, error=err, **_account_ctx(s, request))
    raise Redirect(f"/account?ok={ok}")


@app.get("/audit", response_class=HTMLResponse)
def audit_view(request: Request):
    s = get_session(request)
    if s.is_admin:
        rows = db.all_("SELECT a.*, ua.username AS actor, us.username AS subject FROM audit a "
                       "LEFT JOIN users ua ON ua.id=a.actor_id LEFT JOIN users us ON us.id=a.subject_id "
                       "ORDER BY a.id DESC LIMIT 500")
    else:
        # A client sees only events about their own account; admin identities are masked.
        rows = db.all_("SELECT a.ts, a.action, a.target, a.ip, a.detail, "
                       "CASE WHEN a.actor_id=? THEN 'you' ELSE 'administrator' END AS actor, "
                       "NULL AS subject FROM audit a WHERE a.subject_id=? ORDER BY a.id DESC LIMIT 200",
                       s.user["id"], s.user["id"])
    return render(request, "audit.html", s, rows=rows)


# ====================================================================== admin: users

@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request):
    s = get_session(request)
    require_admin(s)
    users = db.all_("SELECT u.*, (SELECT COUNT(*) FROM sites WHERE owner_id=u.id) AS n_sites "
                    "FROM users u ORDER BY role, username")
    return render(request, "admin_users.html", s, users=users, form={}, v=v)


def _plan_fields(f: dict) -> dict:
    types = [t for t in v.APP_TYPES if f.get(f"type_{t}")]
    return {
        "max_sites": v.int_range(f.get("max_sites") or 3, 0, 1000, "Max sites"),
        "memory_mb": v.int_range(f.get("memory_mb") or 512, 64, 65536, "Memory per site"),
        "cpus": v.float_range(f.get("cpus") or 1, 0.1, 64, "CPUs per site"),
        "allowed_types": ",".join(types),
    }


@app.post("/admin/users")
async def admin_user_create(request: Request):
    s = get_session(request)
    require_admin(s)
    f = await read_form(request, s)
    try:
        username = v.username((f.get("username") or "").strip().lower())
        role = v.choice(f.get("role"), ("admin", "client"), "role")
        pw = f.get("password") or ""
        if (msg := auth.check_password_policy(pw, username)):
            raise Invalid(msg)
        plan = _plan_fields(f)
        if db.one("SELECT 1 FROM users WHERE username=?", username):
            raise Invalid("Username already exists.")
        if role == "client":
            agent_client.call("user.create", username=username)
        uid = db.exec_(
            "INSERT INTO users (username, email, password_hash, role, max_sites, memory_mb, cpus, allowed_types,"
            " created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            username, (f.get("email") or "")[:200], auth.hash_password(pw), role,
            plan["max_sites"], plan["memory_mb"], plan["cpus"], plan["allowed_types"], db.now())
        db.audit(s.user["id"], uid, "user.create", username, client_ip(request), role)
    except (Invalid, v.ValidationError) as e:
        users = db.all_("SELECT u.*, (SELECT COUNT(*) FROM sites WHERE owner_id=u.id) AS n_sites FROM users u "
                        "ORDER BY role, username")
        return render(request, "admin_users.html", s, 400, users=users, form=f, v=v,
                      error=getattr(e, "msg", str(e)))
    except AgentError as e:
        users = db.all_("SELECT u.*, 0 AS n_sites FROM users u ORDER BY role, username")
        return render(request, "admin_users.html", s, 400, users=users, form=f, v=v, error=agent_msg(e, s))
    raise Redirect("/admin/users?ok=user")


def _admin_user(user_id: int):
    u = db.one("SELECT * FROM users WHERE id=?", user_id)
    if u is None:
        raise NotFound()
    return u


@app.get("/admin/users/{user_id}", response_class=HTMLResponse)
def admin_user_edit(request: Request, user_id: int):
    s = get_session(request)
    require_admin(s)
    u = _admin_user(user_id)
    sites = db.all_("SELECT * FROM sites WHERE owner_id=? ORDER BY name", u["id"])
    return render(request, "admin_user.html", s, u=u, sites=sites, v=v)


@app.post("/admin/users/{user_id}/{what}")
async def admin_user_post(request: Request, user_id: int, what: str):
    s = get_session(request)
    require_admin(s)
    f = await read_form(request, s)
    u = _admin_user(user_id)
    ip = client_ip(request)
    is_self = u["id"] == s.user["id"]
    try:
        if what == "plan":
            p = _plan_fields(f)
            db.exec_("UPDATE users SET email=?, max_sites=?, memory_mb=?, cpus=?, allowed_types=? WHERE id=?",
                     (f.get("email") or "")[:200], p["max_sites"], p["memory_mb"], p["cpus"],
                     p["allowed_types"], u["id"])
            db.audit(s.user["id"], u["id"], "user.plan", u["username"], ip, json.dumps(p))
        elif what == "password":
            pw = f.get("password") or ""
            if (msg := auth.check_password_policy(pw, u["username"])):
                raise Invalid(msg)
            db.exec_("UPDATE users SET password_hash=? WHERE id=?", auth.hash_password(pw), u["id"])
            auth.destroy_user_sessions(u["id"])
            db.audit(s.user["id"], u["id"], "user.password_reset", u["username"], ip)
        elif what == "reset-2fa":
            db.exec_("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", u["id"])
            auth.destroy_user_sessions(u["id"])
            db.audit(s.user["id"], u["id"], "user.2fa_reset", u["username"], ip)
        elif what in ("disable", "enable"):
            if is_self:
                raise Invalid("You cannot disable your own account.")
            disabled = what == "disable"
            if u["role"] == "client":
                agent_client.call("user.set_enabled", username=u["username"], enabled=not disabled)
            db.exec_("UPDATE users SET disabled=? WHERE id=?", int(disabled), u["id"])
            if disabled:
                auth.destroy_user_sessions(u["id"])
            db.audit(s.user["id"], u["id"], f"user.{what}", u["username"], ip)
        elif what == "delete":
            if is_self:
                raise Invalid("You cannot delete your own account.")
            if (f.get("confirm") or "") != u["username"]:
                raise Invalid("Type the username to confirm.")
            if db.one("SELECT 1 FROM sites WHERE owner_id=?", u["id"]):
                raise Invalid("Delete this user's sites first.")
            if u["role"] == "admin" and db.one("SELECT COUNT(*) n FROM users WHERE role='admin'")["n"] <= 1:
                raise Invalid("Cannot delete the last administrator.")
            if u["role"] == "client":
                agent_client.call("user.delete", username=u["username"])
            db.exec_("DELETE FROM sessions WHERE user_id=?", u["id"])
            db.exec_("UPDATE jobs SET user_id=NULL WHERE user_id=?", u["id"])
            db.exec_("DELETE FROM users WHERE id=?", u["id"])
            db.audit(s.user["id"], None, "user.delete", u["username"], ip)
            raise Redirect("/admin/users?ok=deleted")
        else:
            raise NotFound()
    except (Invalid, v.ValidationError) as e:
        sites = db.all_("SELECT * FROM sites WHERE owner_id=? ORDER BY name", u["id"])
        return render(request, "admin_user.html", s, 400, u=u, sites=sites, v=v, error=getattr(e, "msg", str(e)))
    except AgentError as e:
        sites = db.all_("SELECT * FROM sites WHERE owner_id=? ORDER BY name", u["id"])
        return render(request, "admin_user.html", s, 400, u=u, sites=sites, v=v, error=agent_msg(e, s))
    raise Redirect(f"/admin/users/{u['id']}?ok=saved")


# ====================================================================== admin: system

@app.get("/admin/system", response_class=HTMLResponse)
def admin_system(request: Request):
    s = get_session(request)
    require_admin(s)
    st, err = None, None
    try:
        st = agent_client.call("system.status", timeout=150)
    except AgentError as e:
        err = agent_msg(e, s)
    jobs = db.all_("SELECT * FROM jobs WHERE site_id IS NULL ORDER BY created_at DESC LIMIT 15")
    return render(request, "admin_system.html", s, st=st, error=err, jobs=jobs)


@app.post("/admin/system/{what}")
async def admin_system_post(request: Request, what: str):
    s = get_session(request)
    require_admin(s)
    await read_form(request, s)
    op = {"update-images": "system.update_images", "os-upgrade": "system.os_upgrade",
          "reboot": "system.reboot"}.get(what)
    if op is None:
        raise NotFound()
    try:
        res = agent_client.call(op)
    except AgentError as e:
        return render(request, "error.html", s, 400, code=400, message=agent_msg(e, s))
    db.audit(s.user["id"], None, op, None, client_ip(request))
    if what == "reboot":
        raise Redirect("/admin/system?ok=reboot")
    record_job(res, None, None, op)
    raise Redirect(f"/jobs/{res}")


# ====================================================================== admin: backups

@app.get("/admin/backups", response_class=HTMLResponse)
def admin_backups(request: Request):
    s = get_session(request)
    require_admin(s)
    cfg, snaps, err = None, [], None
    try:
        cfg = agent_client.call("backup.get_config") or {}
        if cfg.get("config"):
            snaps = agent_client.call("backup.snapshots", timeout=320)
    except AgentError as e:
        err = agent_msg(e, s)
    sites = db.all_("SELECT s.id, s.name, u.username AS owner_name FROM sites s JOIN users u ON u.id=s.owner_id "
                    "ORDER BY u.username, s.name")
    jobs = db.all_("SELECT * FROM jobs WHERE kind LIKE 'backup.%' ORDER BY created_at DESC LIMIT 10")
    return render(request, "admin_backups.html", s, cfg=cfg, snaps=snaps, sites=sites, jobs=jobs, error=err,
                  fingerprints=request.query_params.get("fp"))


@app.post("/admin/backups/{what}")
async def admin_backups_post(request: Request, what: str):
    s = get_session(request)
    require_admin(s)
    f = await read_form(request, s)
    ip = client_ip(request)
    try:
        if what == "configure":
            res = agent_client.call(
                "backup.configure", timeout=60, enabled=v.bool_(f.get("enabled")),
                host=v.host((f.get("host") or "").strip()),
                port=v.int_range(f.get("port") or 22, 1, 65535, "port"),
                user=v.remote_user((f.get("user") or "").strip()),
                path=v.remote_path((f.get("path") or "").strip()),
                keep_daily=f.get("keep_daily") or 7, keep_weekly=f.get("keep_weekly") or 4,
                keep_monthly=f.get("keep_monthly") or 6,
            )
            db.audit(s.user["id"], None, "backup.configure", f.get("host"), ip)
            raise Redirect("/admin/backups?ok=backup&fp=" + quote(res.get("fingerprints", "")[:600]))
        op = {"test": "backup.test", "run": "backup.run", "restore": "backup.restore_site"}.get(what)
        if op is None:
            raise NotFound()
        args: dict[str, Any] = {}
        site_row = None
        if what == "restore":
            site_row = db.one("SELECT * FROM sites WHERE id=?", v.site_id(f.get("site_id")))
            if site_row is None:
                raise NotFound()
            args = {"site_id": site_row["id"], "snapshot": v.snapshot(f.get("snapshot") or "latest")}
        jid = agent_client.call(op, **args)
    except v.ValidationError as e:
        return render(request, "error.html", s, 400, code=400, message=str(e))
    except AgentError as e:
        return render(request, "error.html", s, 400, code=400, message=agent_msg(e, s))
    record_job(jid, site_row["owner_id"] if site_row else None, site_row["id"] if site_row else None, op)
    db.audit(s.user["id"], site_row["owner_id"] if site_row else None, op,
             site_row["id"] if site_row else None, ip)
    raise Redirect(f"/jobs/{jid}")


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"ok": True}
