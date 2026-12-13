"""Linux accounts for clients: one locked-down, SFTP-only user per client.

Layout:
  /srv/muzzstack/clients/            root:root 0711 (no listing)
  /srv/muzzstack/clients/ms-<user>/  root:ms-<user> 0750 (chroot, sshd requires root ownership)
  /srv/muzzstack/clients/ms-<user>/<site>/   ms-<user> 0750 (client-writable)
"""

from __future__ import annotations

import os
from pathlib import Path

from ..common import validate as v
from . import paths
from .runner import DRY_RUN, run


def ensure_base() -> None:
    paths.CLIENTS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.CLIENTS_DIR, 0o711)
    paths.SSH_KEYS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.SSH_KEYS_DIR, 0o755)


def ids(username: str) -> tuple[int, int]:
    if DRY_RUN:
        return (10000, 10000)
    import pwd

    pw = pwd.getpwnam(paths.linux_user(username))
    return pw.pw_uid, pw.pw_gid


def exists(username: str) -> bool:
    if DRY_RUN:
        return False
    import pwd

    try:
        pwd.getpwnam(paths.linux_user(username))
        return True
    except KeyError:
        return False


def _chown(p: Path, uid: int, gid: int) -> None:
    if not DRY_RUN:
        os.lchown(p, uid, gid)


def create(username: str) -> dict:
    username = v.username(username)
    ensure_base()
    lu = paths.linux_user(username)
    home = paths.client_dir(username)
    if not exists(username):
        run([
            "useradd", "--user-group", "--no-create-home",
            "--home-dir", str(home), "--shell", "/usr/sbin/nologin",
            "--groups", paths.SFTP_GROUP, "--comment", "MuzzStack client", lu,
        ])
        # Locked password until the client sets one in the panel.
        run(["usermod", "--lock", lu])
    uid, gid = ids(username)
    home.mkdir(parents=True, exist_ok=True)
    _chown(home, 0, gid)
    os.chmod(home, 0o750)
    keyfile = paths.SSH_KEYS_DIR / lu
    if not keyfile.exists():
        keyfile.write_text("")
    _chown(keyfile, 0, 0)
    os.chmod(keyfile, 0o644)
    return {"uid": uid, "gid": gid}


def make_site_dirs(username: str, site_name: str) -> Path:
    """Create a fresh site directory. The parent (client home) is root-owned,
    so the client cannot pre-plant a symlink at this path."""
    uid, gid = ids(username)
    sdir = paths.site_dir(username, site_name)
    if sdir.is_symlink() or sdir.exists():
        raise FileExistsError(f"Site directory already exists: {site_name}")
    for d in (sdir, sdir / "app", sdir / "db-exports"):
        d.mkdir(mode=0o750)
        if not DRY_RUN:
            os.lchown(d, uid, gid)
        os.chmod(d, 0o750)
    return sdir


def set_sftp_password(username: str, password: str) -> None:
    username = v.username(username)
    password = v.sftp_password(password)
    lu = paths.linux_user(username)
    run(["chpasswd"], input=f"{lu}:{password}\n")
    run(["usermod", "--unlock", lu])


def disable_sftp_password(username: str) -> None:
    run(["usermod", "--lock", paths.linux_user(v.username(username))])


def set_ssh_keys(username: str, keys: list[str]) -> None:
    username = v.username(username)
    keys = v.ssh_keys(keys)
    keyfile = paths.SSH_KEYS_DIR / paths.linux_user(username)
    # restrict: no forwarding/pty even if sshd config is later loosened.
    lines = [f"restrict {k}" for k in keys]
    tmp = keyfile.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + ("\n" if lines else ""))
    os.chmod(tmp, 0o644)
    os.replace(tmp, keyfile)


def get_ssh_keys(username: str) -> list[str]:
    keyfile = paths.SSH_KEYS_DIR / paths.linux_user(v.username(username))
    if not keyfile.exists():
        return []
    return [l.removeprefix("restrict ").strip() for l in keyfile.read_text().splitlines() if l.strip()]


def set_enabled(username: str, enabled: bool) -> None:
    lu = paths.linux_user(v.username(username))
    # Expire the account to block all SSH/SFTP auth (password and keys).
    run(["usermod", "--expiredate", "" if enabled else "1", lu])


def delete(username: str) -> None:
    username = v.username(username)
    lu = paths.linux_user(username)
    if exists(username):
        run(["pkill", "-KILL", "-u", lu], check=False)
        run(["userdel", lu])
    keyfile = paths.SSH_KEYS_DIR / lu
    keyfile.unlink(missing_ok=True)
    # Client files are removed only after all sites are deleted (see sites.delete).
    home = paths.client_dir(username)
    if home.exists() and not any(home.iterdir()):
        home.rmdir()
