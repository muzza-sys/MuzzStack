# Architecture

```
                 Internet
                    │ 80/443 (tcp+udp)               22 (SFTP, chrooted)
             ┌──────┴──────┐                         ┌────────────┐
             │    Caddy    │  auto HTTPS              │   sshd     │
             └──┬───────┬──┘                         └─────┬──────┘
   panel domain │       │ client domains                   │ /srv/muzzstack/clients/ms-<user>
                ▼       ▼                                   ▼
  127.0.0.1:8800     127.0.0.1:20000-29999  ──►  per-site Docker Compose projects
 ┌───────────────┐                                ┌──────────────────────────────┐
 │ muzzstack-web │  (user: muzzstack, sandboxed)  │ app  (client UID, cap_drop)  │
 │ FastAPI+SQLite│                                │ db   (internal network only) │
 └──────┬────────┘                                │ …    (opensearch/valkey/cron)│
        │ Unix socket /run/muzzstack/agent.sock   └──────────────────────────────┘
        ▼ (root:muzzstack 0660, SO_PEERCRED check)           ▲
 ┌──────────────────┐   docker compose / useradd / caddy     │
 │ muzzstack-agent  │────────────────────────────────────────┘
 │ (root)           │──► restic ──SFTP──► external backup server
 └──────────────────┘
```

## Components

**Web panel (`muzzstack.web`)**
- FastAPI app with server-rendered Jinja templates and no JavaScript.
- Runs as the `muzzstack` user under a strict systemd sandbox:
  - `ProtectSystem=strict`, with write access only to `/var/lib/muzzstack-web`
  - no capabilities
  - a syscall filter
- It is not in the `docker` group and cannot touch Docker or the host.
- It owns authentication, authorization (who may act on what), quotas and the audit log.

**Agent (`muzzstack.agent`)**
- A root daemon listening on a Unix socket.
- It accepts only connections from root or the `muzzstack` user, checked with `SO_PEERCRED`.
- It exposes a fixed table of operations (`site.create`, `site.logs`, `backup.run`, and so on). It never runs arbitrary commands and never uses a shell.
- Every argument is re-validated with the same strict validators the web panel uses.
- Every site operation also carries the owner's username. The agent refuses if it doesn't match the stored owner.
- Long operations run as background jobs. The panel shows them as live logs.

**Sites**
- Each site is a Docker Compose project, `ms-<site_id>`. The compose file is generated as JSON from a validated spec.
- The spec and compose file are stored in root-only `/var/lib/muzzstack/sites/<id>/`. Clients cannot edit them.
- App containers:
  - run as the client's UID (PHP images are rebuilt per site so `www-data` maps to the client's UID)
  - have `cap_drop: ALL` and `no-new-privileges`
  - have memory, CPU and PID limits
  - publish only on `127.0.0.1`
- Databases and other back-end services sit on an `internal: true` network with no internet route and no published ports.
- Caddy terminates TLS and proxies to the site's loopback port.

**SFTP**
- One Linux account per client, `ms-<user>`, with a `nologin` shell, in group `muzzstack-sftp`.
- sshd forces `internal-sftp` and chroots the account to `/srv/muzzstack/clients/ms-<user>`. Forwarding, TTY and tunnels are all disabled.
- Keys live in root-owned `/etc/ssh/muzzstack_keys/ms-<user>` with the `restrict` option.

**Updates**
- `unattended-upgrades` covers Debian, Debian-Security, Docker CE and Caddy origins. With `--no-auto-reboot` it doesn't reboot. Otherwise it reboots at 04:30 when an update requires it.
- `needrestart` restarts affected services automatically.
- Docker `live-restore` keeps containers running across Docker daemon upgrades.
- The `muzzstack-images.timer` runs nightly at 04:00, after backups. For every enabled site it:
  1. Rebuilds per-site images with `--pull`.
  2. Pulls newer base images.
  3. Runs `compose up -d`, which recreates only containers whose image changed.
  4. Prunes dangling images.

**Backups**
- The `muzzstack-backup.timer` runs nightly at 02:30:
  1. `mariadb-dump --single-transaction` for every site that has a database.
  2. `restic backup` of client files, database dumps, agent and panel state, `/etc/muzzstack` and `/etc/caddy`.
  3. `restic forget --prune` using the configured retention.
  4. Every Sunday, a `restic check` that reads a 5% sample of the data.
- The repository is on an external SFTP server, accessed with a dedicated ed25519 key. The host key is pinned when the destination is configured.
- Backups are encrypted client-side, with the password in `/etc/muzzstack/restic.pass`.
- Restores go into `<site>.restored-<timestamp>/` in the client's SFTP root, with files under `files/` and the database dump under `database-backup/`. Live data is never overwritten.
