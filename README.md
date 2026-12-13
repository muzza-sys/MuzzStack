# MuzzStack

A lightweight, security-first hosting panel for Debian servers. Host client
applications in isolated Docker containers with automatic HTTPS, chrooted SFTP,
automatic updates and encrypted off-site backups.

![Site overview](docs/screenshots/site-detail.png)

## Screenshots

| | |
|---|---|
| ![All sites](docs/screenshots/sites.png) **Sites:** every site on the server (admin view) | ![New site](docs/screenshots/new-site.png) **New site:** pick a type, add domains, done |
| ![Server](docs/screenshots/server-dark.png) **Server:** health and OS/container updates (dark theme) | ![Backups](docs/screenshots/backups-dark.png) **Backups:** off-site SFTP destination, snapshots and restore |
| ![Users](docs/screenshots/users.png) **Users:** clients, plans and 2FA status | ![Deployment log](docs/screenshots/job-dark.png) **Jobs:** live output of deployments and backups |

Screenshots use demo data. Regenerate them with `python scripts/dev_server.py`, then `python scripts/screenshots.py`.

| Supported apps | Stack |
|---|---|
| Static sites | nginx (unprivileged, read-only) |
| PHP (WordPress, Laravel, …) | PHP 8.2–8.4 FPM + nginx, optional MariaDB |
| Magento 2 | PHP-FPM + nginx, MariaDB 11.4, OpenSearch 2, Valkey, cron worker |
| Node.js | Node 20/22/24, optional MariaDB |
| Python | Python 3.11–3.13 (gunicorn/uvicorn, …), optional MariaDB |

## Features

- **Two roles**:
  - **Admins** manage everything: clients, plans, every site, server updates and backups.
  - **Clients** see and manage only their own sites. They cannot see other clients' sites, names, jobs or activity.
- **Isolation by design**:
  - Each client is a separate Linux user. Their containers run under that user's UID.
  - Each site gets its own Docker networks, and its database is not reachable from the internet.
  - Clients get SFTP only, jailed (chrooted) to their own folder. No shell.
- **Privilege separation**:
  - The web panel runs unprivileged in a systemd sandbox, with no Docker access.
  - A small root agent performs a fixed, re-validated set of operations over a Unix socket.
- **Automatic HTTPS** with Caddy (Let's Encrypt / ZeroSSL).
- **Always updated**:
  - `unattended-upgrades` installs Debian, Docker and Caddy updates nightly, with an optional automatic reboot.
  - Container images are pulled and rebuilt nightly. Only containers whose image changed are recreated.
  - Admins can trigger either update from the panel.
- **Hardened host**:
  - nftables firewall
  - fail2ban
  - hardened sshd
  - Docker daemon hardening (`no-new-privileges`, log limits, `live-restore`)
  - kernel sysctl hardening
- **Backups to external SFTP** with restic:
  - Encrypted and deduplicated.
  - Nightly, after database dumps.
  - Retention policy, plus a weekly integrity check.
  - Restore a site into a separate folder from the panel.
- **Panel security**:
  - Argon2id password hashing
  - TOTP two-factor authentication, mandatory for admins
  - Login rate limiting
  - Server-side sessions with idle and absolute timeouts
  - CSRF tokens and a strict Content Security Policy
  - Audit log

## Install

On a fresh Debian 12 or 13 server with a DNS record for the panel pointing at it:

```bash
git clone https://github.com/muzza-sys/MuzzStack.git
cd MuzzStack
sudo bash install.sh --panel-domain panel.example.com --email you@example.com --admin admin
```

Then:

1. Open `https://panel.example.com`, sign in and set up 2FA.
2. **Save the backup encryption password**: `sudo cat /etc/muzzstack/restic.pass`.
3. Under **Backups**, enter your SFTP backup server and add the shown public key to the backup server's `authorized_keys`. Click **Test / initialise repository**.
4. Under **Users**, create clients and choose their plans and allowed app types.
5. Create sites, either as admin for a client or as the client. Point each domain's DNS at the server.

Installer options: `--ssh-port`, `--panel-allow "CIDR ..."` (restrict panel access by IP),
`--no-auto-reboot`, `--ssh-passwords yes|no`, `--skip-firewall`. Re-run `install.sh` to upgrade.

## Using a site (clients)

1. Set an SFTP password or SSH key under **Account**.
2. Connect with `sftp ms-<username>@panel.example.com`. Upload code into `/<site>/app/`:
   - **Static:** files in `app/`, or a configured sub-folder such as `dist`.
   - **PHP:** the web root is `app/public` by default.
   - **Magento:** the web root is `app/pub`. Database, OpenSearch (`opensearch:9200`) and Valkey (`valkey:6379`) hostnames are passed as environment variables.
   - **Node.js:** `npm ci && npm start`. Listen on `$PORT` (3000).
   - **Python:** a virtualenv is created from `requirements.txt`. The default start command is `gunicorn ... app:app` on `$PORT` (8000).
3. Use **Restart** or **Rebuild** on the site page. Check **Logs** for output.
4. Database dumps are written to `/<site>/db-exports/`. Upload `.sql` or `.sql.gz` files there to import them.

## Layout on the server

| Path | Purpose |
|---|---|
| `/opt/muzzstack` | Application and Python venv (root-owned, read-only to services) |
| `/srv/muzzstack/clients/ms-<user>/<site>/` | Client files (`app/`, `db-exports/`), SFTP chroot |
| `/var/lib/muzzstack/` | Agent state: site specs, generated compose files, DB dumps (root 0700) |
| `/var/lib/muzzstack-web/panel.db` | Panel database (users, sessions, audit) |
| `/etc/muzzstack/` | Backup config, SSH key, restic password, panel env (root 0700) |
| `/etc/caddy/muzzstack/*.caddy` | Generated vhosts |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SECURITY.md](docs/SECURITY.md).

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[test]"
.venv/bin/pytest
```

Tests run the panel against a fake agent and the agent in dry-run mode, so they work on any OS.

## License

GPL-3.0
