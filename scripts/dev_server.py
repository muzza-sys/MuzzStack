"""Local UI preview with a fake agent (no Docker/root needed).

    python scripts/dev_server.py      -> http://127.0.0.1:8800
    Logins: admin / admin-password-1   client: alice / alice-password-1
"""

import os
import sys
import tempfile
from pathlib import Path

tmp = tempfile.mkdtemp(prefix="muzzstack-dev-")
os.environ.update(MUZZSTACK_DEV="1", MUZZSTACK_DB=str(Path(tmp) / "panel.db"),
                  MUZZSTACK_REQUIRE_ADMIN_2FA="0", MUZZSTACK_SERVER_IP="203.0.113.10",
                  MUZZSTACK_SFTP_HOST="panel.example.com")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

import uvicorn  # noqa: E402

from muzzstack.common import agent_client  # noqa: E402
from muzzstack.web import app as webapp, auth, db  # noqa: E402
from test_web import fake_call  # noqa: E402

agent_client.call = fake_call
db.init()
for name, role in (("admin", "admin"), ("alice", "client")):
    db.exec_("INSERT INTO users (username, password_hash, role, created_at, allowed_types, memory_mb)"
             " VALUES (?,?,?,?,?,?)", name, auth.hash_password(f"{name}-password-1"), role, db.now(),
             "static,php,node,python,magento", 2048)

if __name__ == "__main__":
    uvicorn.run(webapp.app, host="127.0.0.1", port=int(os.environ.get("PORT", 8800)))
