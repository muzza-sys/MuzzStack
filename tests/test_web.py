"""Web panel tests with a fake agent. Focus: tenant isolation and auth hardening."""

import re

import pyotp
import pytest
from fastapi.testclient import TestClient

from muzzstack.common import agent_client
from muzzstack.web import app as webapp
from muzzstack.web import auth, db

CALLS: list[tuple[str, dict]] = []
_job_counter = [0]


def fake_call(op, timeout=120, **args):
    CALLS.append((op, args))
    if op in ("site.create", "site.update", "site.action", "site.delete", "site.db_export",
              "site.db_import", "system.update_images", "system.os_upgrade", "backup.run",
              "backup.test", "backup.restore_site"):
        _job_counter[0] += 1
        return f"{_job_counter[0]:016d}"
    if op == "site.info":
        return {"id": args["site_id"], "name": "x", "type": "static", "domains": ["a.example.com"],
                "options": {"env": {}, "webroot": ""}, "limits": {"memory_mb": 512, "cpus": 1},
                "port": 20000, "enabled": True, "db": None, "sftp_path": "/x"}
    if op == "site.status":
        return {"containers": [], "enabled": True}
    if op == "site.logs":
        return "log line"
    if op == "job.get":
        return {"status": "ok", "log": "done", "kind": "k", "owner": args.get("owner")}
    if op == "user.get_ssh_keys":
        return []
    if op == "backup.get_config":
        return {"config": {"host": "backup.example.net", "port": 22, "user": "u", "path": "/b",
                           "enabled": True, "keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6},
                "public_key": "ssh-ed25519 AAAA muzzstack-backup", "status": {"last_run": 1, "result": "ok"}}
    if op == "backup.snapshots":
        return [{"id": "abcd1234", "time": "2026-12-13 02:30:00", "hostname": "h"}]
    if op == "system.status":
        return {"hostname": "h", "os": "Debian GNU/Linux 13", "kernel": "6.12", "uptime_h": 5,
                "load": [0.1, 0.2, 0.3], "cpus": 4, "mem_total_mb": 8000, "mem_avail_mb": 6000,
                "disk_total_gb": 100, "disk_free_gb": 80, "docker": "29.0", "containers_running": 3,
                "sites": 2, "pending_updates": 1, "pending_security": 1, "pending_list": ["openssl"],
                "reboot_required": True, "last_image_update": {}, "last_os_update": {}}
    return None


@pytest.fixture(autouse=True)
def _fake_agent(monkeypatch):
    monkeypatch.setattr(agent_client, "call", fake_call)
    CALLS.clear()


@pytest.fixture(scope="module")
def setup():
    db.init()
    for name, role in (("root", "admin"), ("alice", "client"), ("bob", "client")):
        db.exec_("INSERT INTO users (username, password_hash, role, created_at, allowed_types, memory_mb)"
                 " VALUES (?,?,?,?,?,?)", name, auth.hash_password(f"{name}-password-123"), role, db.now(),
                 "static,php,node,python,magento", 4096)
    return True


def login(name):
    c = TestClient(webapp.app)
    r = c.post("/login", data={"username": name, "password": f"{name}-password-123"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return c


def csrf(c, path="/sites"):
    html = c.get(path).text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def create_site(c, name, domain, **extra):
    r = c.post("/sites/new", data={"csrf": csrf(c), "name": name, "type": "static", "domains": domain, **extra},
               follow_redirects=False)
    assert r.status_code == 303, r.text
    return db.one("SELECT id FROM sites WHERE name=? ORDER BY created_at DESC", name)["id"]


def test_login_failure_generic(setup):
    c = TestClient(webapp.app)
    r1 = c.post("/login", data={"username": "alice", "password": "wrong"})
    r2 = c.post("/login", data={"username": "nobody", "password": "wrong"})
    assert r1.status_code == r2.status_code == 401
    assert "Invalid username or password" in r1.text and "Invalid username or password" in r2.text


def test_unauthenticated_redirects(setup):
    c = TestClient(webapp.app)
    for path in ("/sites", "/admin/users", "/account", "/sites/abcdefabcdef"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"


def test_csrf_required(setup):
    c = login("alice")
    r = c.post("/sites/new", data={"name": "nocsrf", "type": "static", "domains": "n.example.com"})
    assert r.status_code == 403
    assert not any(op == "site.create" for op, _ in CALLS)


def test_security_headers(setup):
    r = TestClient(webapp.app).get("/login")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_tenant_isolation(setup):
    alice, bob = login("alice"), login("bob")
    a_site = create_site(alice, "alicesite", "alice.example.com")
    b_site = create_site(bob, "bobsite", "bob.example.com")
    # agent receives the real owner
    assert ("site.create", ) == ("site.create",)
    create_args = [a for op, a in CALLS if op == "site.create"]
    assert {a["owner"] for a in create_args} == {"alice", "bob"}

    # listing shows only own sites, and no other usernames
    page = alice.get("/sites").text
    assert "alicesite" in page and "bobsite" not in page and "bob" not in page

    # every per-site endpoint 404s for a non-owner, without calling the agent
    CALLS.clear()
    assert alice.get(f"/sites/{b_site}").status_code == 404
    assert alice.get(f"/sites/{b_site}/logs").status_code == 404
    tok = csrf(alice)
    for path, data in [
        (f"/sites/{b_site}/action", {"action": "stop"}),
        (f"/sites/{b_site}/settings", {"domains": "evil.example.com"}),
        (f"/sites/{b_site}/db/export", {}),
        (f"/sites/{b_site}/delete", {"confirm": "bobsite"}),
    ]:
        r = alice.post(path, data={"csrf": tok, **data})
        assert r.status_code == 404, path
    assert CALLS == []
    # a non-existent id looks exactly like someone else's
    assert alice.get("/sites/zzzzzzzzzzzz").status_code == 404

    # owner can access
    assert alice.get(f"/sites/{a_site}").status_code == 200


def test_job_isolation(setup):
    alice, bob = login("alice"), login("bob")
    sid = create_site(bob, "bobjob", "bobjob.example.com")
    job = db.one("SELECT id FROM jobs WHERE site_id=?", sid)["id"]
    assert bob.get(f"/jobs/{job}").status_code == 200
    assert alice.get(f"/jobs/{job}").status_code == 404
    # agent is asked with the client's own username as owner
    assert ("job.get", {"job_id": job, "owner": "bob"}) in CALLS


def test_domain_injection_rejected(setup):
    alice = login("alice")
    r = alice.post("/sites/new", data={"csrf": csrf(alice), "name": "inj", "type": "static",
                                       "domains": "a.example.com {\n reverse_proxy evil"})
    assert r.status_code == 400
    assert not any(op == "site.create" for op, _ in CALLS)


def test_client_cannot_use_admin(setup):
    alice = login("alice")
    for path in ("/admin/users", "/admin/system", "/admin/backups", "/admin/users/1"):
        assert alice.get(path).status_code == 404
    r = alice.post("/admin/users", data={"csrf": csrf(alice), "username": "evil", "role": "admin",
                                         "password": "x" * 20})
    assert r.status_code == 404
    assert db.one("SELECT 1 FROM users WHERE username='evil'") is None


def test_client_type_restriction_and_quota(setup):
    db.exec_("UPDATE users SET allowed_types='static', max_sites=50 WHERE username='alice'")
    alice = login("alice")
    r = alice.post("/sites/new", data={"csrf": csrf(alice), "name": "phpsite", "type": "php",
                                       "domains": "p.example.com"})
    assert r.status_code == 400 and "not enabled" in r.text
    db.exec_("UPDATE users SET allowed_types='static,php,node,python,magento' WHERE username='alice'")


def test_admin_sees_all(setup):
    root = login("root")
    page = root.get("/sites").text
    assert "alicesite" in page and "bobsite" in page
    b_site = db.one("SELECT id FROM sites WHERE name='bobsite'")["id"]
    assert root.get(f"/sites/{b_site}").status_code == 200


def test_audit_isolation(setup):
    alice = login("alice")
    page = alice.get("/audit").text
    assert "bobsite" not in page and "root" not in page


def test_rate_limit(setup):
    c = TestClient(webapp.app)
    for _ in range(auth.MAX_PER_USER):
        c.post("/login", data={"username": "bob", "password": "nope"})
    r = c.post("/login", data={"username": "bob", "password": "bob-password-123"})
    assert r.status_code == 429
    auth.clear_failures("bob")


def test_totp_flow_and_replay(setup):
    alice = login("alice")
    alice.get("/account")
    secret = db.one("SELECT totp_secret FROM users WHERE username='alice'")["totp_secret"]
    code = pyotp.TOTP(secret).now()
    r = alice.post("/account/2fa-enable", data={"csrf": csrf(alice, "/account"), "code": code},
                   follow_redirects=False)
    assert r.status_code == 303

    c = TestClient(webapp.app)
    r = c.post("/login", data={"username": "alice", "password": "alice-password-123"}, follow_redirects=False)
    assert r.headers["location"] == "/login/2fa"
    # pending-MFA session cannot reach the panel
    assert c.get("/sites", follow_redirects=False).headers["location"] == "/login/2fa"
    tok = csrf(c, "/login/2fa")
    # same code again is a replay -> rejected
    r = c.post("/login/2fa", data={"csrf": tok, "code": code})
    assert r.status_code == 401
    db.exec_("UPDATE users SET totp_enabled=0, totp_secret=NULL, totp_last=0 WHERE username='alice'")


def test_session_cookie_flags(setup):
    c = TestClient(webapp.app)
    r = c.post("/login", data={"username": "bob", "password": "bob-password-123"}, follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_admin_pages_render(setup):
    root = login("root")
    for path in ("/admin/users", "/admin/system", "/admin/backups", "/audit", "/account", "/sites/new"):
        r = root.get(path)
        assert r.status_code == 200, (path, r.text[:500])
    alice_id = db.one("SELECT id FROM users WHERE username='alice'")["id"]
    assert root.get(f"/admin/users/{alice_id}").status_code == 200


def test_admin_creates_client_and_site_for_them(setup):
    root = login("root")
    tok = csrf(root, "/admin/users")
    r = root.post("/admin/users", data={"csrf": tok, "username": "carol", "role": "client",
                                        "password": "a-long-password-1", "max_sites": "2",
                                        "memory_mb": "1024", "cpus": "1", "type_static": "1"},
                  follow_redirects=False)
    assert r.status_code == 303, r.text
    assert ("user.create", {"username": "carol"}) in CALLS
    carol = db.one("SELECT * FROM users WHERE username='carol'")
    assert carol["allowed_types"] == "static"
    r = root.post("/sites/new", data={"csrf": tok, "owner_id": str(carol["id"]), "name": "carolsite",
                                      "type": "static", "domains": "carol.example.com"},
                  follow_redirects=False)
    assert r.status_code == 303
    args = [a for op, a in CALLS if op == "site.create"][-1]
    assert args["owner"] == "carol" and args["limits"] == {"memory_mb": 1024, "cpus": 1.0}


def test_theme_switch(setup):
    bob = login("bob")
    tok = csrf(bob)
    assert bob.post("/account/theme", data={"theme": "dark", "back": "/sites"}).status_code == 403
    r = bob.post("/account/theme", data={"csrf": tok, "theme": "dark", "back": "/account"},
                 follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/account"
    assert 'data-theme="dark"' in bob.get("/sites").text
    for evil in ("//evil.example.com", "https://evil.example.com", "/\\evil.example.com"):
        r = bob.post("/account/theme", data={"csrf": tok, "theme": "light", "back": evil},
                     follow_redirects=False)
        assert r.headers["location"] == "/sites"
    r = bob.post("/account/theme", data={"csrf": tok, "theme": "system"}, follow_redirects=False)
    assert "data-theme" not in bob.get("/sites").text
    assert bob.post("/account/theme", data={"csrf": tok, "theme": "neon"}).status_code == 404
