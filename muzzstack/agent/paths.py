"""Filesystem layout used by the root agent.

MUZZSTACK_PREFIX lets tests run the agent logic against a temp directory.
"""

from __future__ import annotations

import os
from pathlib import Path

PREFIX = Path(os.environ.get("MUZZSTACK_PREFIX", "/"))

# Root-only agent state: site specs, generated compose files, DB dumps, jobs.
STATE_DIR = PREFIX / "var/lib/muzzstack"
SITES_STATE = STATE_DIR / "sites"
DUMPS_DIR = STATE_DIR / "dumps"
JOBS_DIR = STATE_DIR / "jobs"
STATUS_DIR = STATE_DIR / "status"

# Client files, exposed through chrooted SFTP.
CLIENTS_DIR = PREFIX / "srv/muzzstack/clients"

# Config owned by root.
ETC_DIR = PREFIX / "etc/muzzstack"
BACKUP_CONF = ETC_DIR / "backup.json"
RESTIC_PASS = ETC_DIR / "restic.pass"
BACKUP_KEY = ETC_DIR / "backup_ed25519"
BACKUP_KNOWN_HOSTS = ETC_DIR / "backup_known_hosts"
SSH_KEYS_DIR = PREFIX / "etc/ssh/muzzstack_keys"

CADDY_SITES_DIR = PREFIX / "etc/caddy/muzzstack"
CADDY_MAIN = PREFIX / "etc/caddy/Caddyfile"

SOCKET_PATH = Path(os.environ.get("MUZZSTACK_SOCKET", "/run/muzzstack/agent.sock"))

# Linux names
SFTP_GROUP = "muzzstack-sftp"
WEB_USER = "muzzstack"
LINUX_USER_PREFIX = "ms-"

PORT_RANGE = (20000, 29999)


def linux_user(panel_username: str) -> str:
    return f"{LINUX_USER_PREFIX}{panel_username}"


def client_dir(panel_username: str) -> Path:
    return CLIENTS_DIR / linux_user(panel_username)


def site_dir(panel_username: str, site_name: str) -> Path:
    return client_dir(panel_username) / site_name


def site_state(site_id: str) -> Path:
    return SITES_STATE / site_id
