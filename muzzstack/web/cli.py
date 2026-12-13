"""Panel maintenance CLI, run as the `muzzstack` user:

    sudo -u muzzstack /opt/muzzstack/venv/bin/muzzstack-panel create-admin <username>
    sudo -u muzzstack /opt/muzzstack/venv/bin/muzzstack-panel reset-2fa <username>
"""

from __future__ import annotations

import getpass
import sys

from ..common import validate as v
from . import auth, db


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] not in ("create-admin", "reset-2fa", "reset-password"):
        sys.exit(__doc__)
    cmd, username = sys.argv[1], sys.argv[2]
    try:
        username = v.username(username)
    except v.ValidationError as e:
        sys.exit(str(e))
    db.init()
    row = db.one("SELECT * FROM users WHERE username=?", username)

    if cmd == "reset-2fa":
        if row is None:
            sys.exit("No such user.")
        db.exec_("UPDATE users SET totp_enabled=0, totp_secret=NULL WHERE id=?", row["id"])
        auth.destroy_user_sessions(row["id"])
        db.audit(None, row["id"], "cli.reset_2fa", username)
        print("2FA reset. The user must set it up again at next login.")
        return

    if cmd == "create-admin" and row is not None:
        sys.exit("User already exists.")
    if cmd == "reset-password" and row is None:
        sys.exit("No such user.")
    pw = getpass.getpass("Password (12+ chars): ")
    if (msg := auth.check_password_policy(pw, username)):
        sys.exit(msg)
    if getpass.getpass("Confirm: ") != pw:
        sys.exit("Passwords do not match.")
    if cmd == "create-admin":
        uid = db.exec_("INSERT INTO users (username, password_hash, role, created_at) VALUES (?,?,'admin',?)",
                       username, auth.hash_password(pw), db.now())
        db.audit(None, uid, "cli.create_admin", username)
        print(f"Admin '{username}' created. You will be asked to set up 2FA on first login.")
    else:
        db.exec_("UPDATE users SET password_hash=? WHERE id=?", auth.hash_password(pw), row["id"])
        auth.destroy_user_sessions(row["id"])
        db.audit(None, row["id"], "cli.reset_password", username)
        print("Password updated.")


if __name__ == "__main__":
    main()
