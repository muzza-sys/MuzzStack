# Security model

## Threats considered and mitigations

| Threat | Mitigation |
|---|---|
| Client sees another client's data in the panel | Every site lookup goes through one gate (`site_for`). Non-owned and non-existent sites both return **404**, so existence isn't revealed. Site ids are random 12-character strings, not sequential. Lists, jobs and activity are filtered by owner. Admin identities are masked as "administrator" in a client's activity log. The agent re-checks ownership independently. |
| Client reads another client's files over SFTP | Chroot to the client's own root-owned home. `/srv/muzzstack/clients` is `0711` (no listing). Client homes are `0750 root:ms-<user>`. |
| Client container reads the host or other sites | Each container runs as the client's UID with `cap_drop: ALL` and `no-new-privileges`. The only bind mount is the client's own site directory, whose path is entirely root-controlled. A client can't swap it for a symlink to `/` (see below). Each site has separate Docker networks. Inter-network traffic is isolated by Docker. Containers can't open connections to the host (nftables drops input from `docker0`/`br-*`). |
| Symlink attacks on root operations | The agent never writes to or reads from client-controlled paths as root. Database export/import and placeholder files run under the client's UID via `setpriv`. Directories are created inside root-owned parents, with `lchown`. `rmtree` doesn't follow symlinks. Restores go to a fresh directory inside the root-owned home and are handed over with `chown --no-dereference`. |
| Client escalates via the compose file | Clients never edit compose files. They're generated as JSON from validated fields and stored root-only. Nothing a client provides can add volumes, devices, privileges or host networking. |
| Config injection into Caddy / Compose | Domains, paths, env names, commands and versions are validated against strict allow-lists and regexes (`muzzstack/common/validate.py`) in both the panel and the agent. Compose is emitted as JSON, so values can't break out of their field. |
| Web panel compromise → root | The panel runs unprivileged in a systemd sandbox with no Docker group and no capabilities. It can only ask the agent for fixed operations. The agent re-validates every argument and rejects unknown operations. |
| Credential stuffing / brute force | Argon2id hashing. Rate limits per IP and per username. Unknown usernames take the same time as wrong passwords. fail2ban protects SSH. |
| Session theft / CSRF / clickjacking | Random 256-bit session tokens, stored hashed server-side. `__Host-` cookie with `Secure`, `HttpOnly` and `SameSite=Strict`. A fresh token after the 2FA step. 30-minute idle and 12-hour absolute timeouts. A per-session CSRF token on every POST. CSP with `frame-ancestors 'none'` and `script-src 'self'` (the panel ships no scripts). `X-Frame-Options: DENY`. |
| Account takeover of admins | TOTP is mandatory for admins (`MUZZSTACK_REQUIRE_ADMIN_2FA=1`). TOTP codes can't be replayed. Password changes revoke other sessions. Everything is recorded in the audit log. Optional IP allow-list for the panel (`--panel-allow`). |
| Unpatched software | Nightly unattended upgrades (Debian, Docker, Caddy) with automatic service restarts and optional auto-reboot. Nightly container image refresh. |
| Data loss / ransomware on the server | Encrypted off-site restic backups over SFTP with a dedicated key, retention, and weekly verification. Use an append-only or restricted account on the backup server so a compromised host can't delete history. For example, use `rrsync`, or a Hetzner Storage Box / rsync.net account with snapshots. |

## Operational recommendations

- Keep a copy of `/etc/muzzstack/restic.pass` off the server. Test a restore regularly.
- Use SSH keys for admin access and run the installer with `--ssh-passwords no`.
- Restrict the panel with `--panel-allow` if admins have fixed IPs.
- Check the **Server** page weekly for pending reboots and failed image updates.
- Give clients the minimum plan they need (app types, memory, CPU, site count).

## Known limitations

- Client apps share the host kernel. This is container isolation, not VM isolation. If you need stronger isolation for untrusted code, run Docker with gVisor (`runsc`) or give those clients separate VMs.
- The panel trusts the clock for TOTP. Keep `systemd-timesyncd` running.
- Database ports aren't exposed. Clients use export/import files, or an app-level tool inside their site.

## Reporting

Please report vulnerabilities privately to the maintainers rather than opening a public issue.
