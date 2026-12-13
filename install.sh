#!/usr/bin/env bash
# MuzzStack installer for Debian 12 (bookworm) and 13 (trixie).
#
#   sudo ./install.sh --panel-domain panel.example.com --email you@example.com --admin admin
#
# Re-running the script upgrades MuzzStack in place and re-applies the
# hardening configuration. It is safe to run repeatedly.
set -euo pipefail

PANEL_DOMAIN=""
EMAIL=""
ADMIN_USER=""
SSH_PORT=""
PANEL_ALLOW=""
AUTO_REBOOT="true"
SSH_PASSWORDS="auto"
SKIP_FIREWALL="no"

usage() {
  cat <<USAGE
Usage: sudo ./install.sh --panel-domain DOMAIN --email EMAIL [options]

Required:
  --panel-domain DOMAIN   Hostname for the panel (DNS must point here), e.g. panel.example.com
  --email EMAIL           Contact email for Let's Encrypt certificates

Options:
  --admin USERNAME        Create the first administrator (prompts for password)
  --ssh-port PORT         SSH/SFTP port (default: detected from sshd, usually 22)
  --panel-allow CIDRS     Only allow these source ranges to reach the panel,
                          e.g. "203.0.113.0/24 2001:db8::/32"
  --no-auto-reboot        Don't reboot automatically at 04:30 when updates require it
  --ssh-passwords yes|no  Allow password SSH for non-client accounts (default: auto -
                          disabled only if an authorized_keys file is found for root/sudoers)
  --skip-firewall         Don't install the nftables firewall
USAGE
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --panel-domain) PANEL_DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --admin) ADMIN_USER="${2:-}"; shift 2 ;;
    --ssh-port) SSH_PORT="${2:-}"; shift 2 ;;
    --panel-allow) PANEL_ALLOW="${2:-}"; shift 2 ;;
    --no-auto-reboot) AUTO_REBOOT="false"; shift ;;
    --ssh-passwords) SSH_PASSWORDS="${2:-}"; shift 2 ;;
    --skip-firewall) SKIP_FIREWALL="yes"; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1"; usage ;;
  esac
done

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARNING:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root (sudo)."
[[ -n "$PANEL_DOMAIN" && -n "$EMAIL" ]] || usage
[[ "$PANEL_DOMAIN" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ && "$PANEL_DOMAIN" == *.* ]] || die "Invalid --panel-domain"
[[ "$EMAIL" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || die "Invalid --email"
if [[ -n "$ADMIN_USER" && ! "$ADMIN_USER" =~ ^[a-z][a-z0-9]{2,23}$ ]]; then
  die "Admin username must be 3-24 lowercase letters/digits, starting with a letter."
fi
if [[ -n "$PANEL_ALLOW" && ! "$PANEL_ALLOW" =~ ^[0-9a-fA-F:./\ ]+$ ]]; then
  die "Invalid --panel-allow"
fi

. /etc/os-release
[[ "${ID:-}" == "debian" ]] || die "Only Debian is supported (found ${ID:-unknown})."
[[ "${VERSION_ID:-0}" -ge 12 ]] || die "Debian 12 or newer is required."
CODENAME="$VERSION_CODENAME"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG="$SRC_DIR/deploy/config"

if [[ -z "$SSH_PORT" ]]; then
  SSH_PORT="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')" || true
  SSH_PORT="${SSH_PORT:-22}"
fi
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "Invalid SSH port."

export DEBIAN_FRONTEND=noninteractive

# --------------------------------------------------------------------------- packages
log "Updating the system"
apt-get update -q
apt-get -y -q -o Dpkg::Options::="--force-confold" full-upgrade
apt-get -y -q install ca-certificates curl gnupg debian-keyring debian-archive-keyring apt-transport-https \
  python3 python3-venv python3-pip openssh-server sudo util-linux gzip \
  unattended-upgrades apt-listchanges needrestart nftables fail2ban restic

log "Installing Docker Engine (official repository)"
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $CODENAME stable" \
  > /etc/apt/sources.list.d/docker.list

log "Installing Caddy (official repository)"
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' -o /etc/apt/sources.list.d/caddy-stable.list
chmod a+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list

apt-get update -q
apt-get -y -q install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin caddy

# --------------------------------------------------------------------------- accounts & dirs
log "Creating service accounts and directories"
getent group muzzstack-sftp >/dev/null || groupadd --system muzzstack-sftp
if ! id muzzstack >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/muzzstack-web --shell /usr/sbin/nologin muzzstack
fi
# The web user must never be able to talk to Docker.
if id -nG muzzstack | tr ' ' '\n' | grep -qx docker; then gpasswd -d muzzstack docker; fi

install -d -m 0755 -o root -g root /srv/muzzstack
install -d -m 0711 -o root -g root /srv/muzzstack/clients
install -d -m 0700 -o root -g root /var/lib/muzzstack /var/lib/muzzstack/sites /var/lib/muzzstack/dumps \
  /var/lib/muzzstack/jobs /var/lib/muzzstack/status
install -d -m 0700 -o muzzstack -g muzzstack /var/lib/muzzstack-web
install -d -m 0700 -o root -g root /etc/muzzstack
install -d -m 0755 -o root -g root /etc/ssh/muzzstack_keys
install -d -m 0755 -o root -g root /etc/caddy/muzzstack
install -d -m 0755 -o caddy -g caddy /var/log/caddy

# --------------------------------------------------------------------------- application
log "Installing MuzzStack to /opt/muzzstack"
install -d -m 0755 -o root -g root /opt/muzzstack
rm -rf /opt/muzzstack/src
mkdir -p /opt/muzzstack/src
cp -a "$SRC_DIR/muzzstack" "$SRC_DIR/pyproject.toml" "$SRC_DIR/README.md" "$SRC_DIR/LICENSE" /opt/muzzstack/src/
[[ -d /opt/muzzstack/venv ]] || python3 -m venv /opt/muzzstack/venv
/opt/muzzstack/venv/bin/pip install -q --upgrade pip
/opt/muzzstack/venv/bin/pip install -q --no-cache-dir --upgrade /opt/muzzstack/src
chown -R root:root /opt/muzzstack
chmod -R go-w /opt/muzzstack

SERVER_IP="$(curl -4fsS --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
if [[ ! -f /etc/muzzstack/panel.env ]]; then
  cat > /etc/muzzstack/panel.env <<ENV
MUZZSTACK_DB=/var/lib/muzzstack-web/panel.db
MUZZSTACK_PANEL_NAME=MuzzStack
MUZZSTACK_SERVER_IP=$SERVER_IP
MUZZSTACK_SFTP_HOST=$PANEL_DOMAIN
MUZZSTACK_SFTP_PORT=$SSH_PORT
MUZZSTACK_REQUIRE_ADMIN_2FA=1
ENV
  chmod 0600 /etc/muzzstack/panel.env
fi

# --------------------------------------------------------------------------- hardening
log "Applying Docker daemon hardening"
install -d /etc/docker
install -m 0644 "$CFG/daemon.json" /etc/docker/daemon.json

log "Configuring kernel/sysctl hardening"
install -m 0644 "$CFG/sysctl-muzzstack.conf" /etc/sysctl.d/90-muzzstack.conf
sysctl --system >/dev/null

log "Configuring SSH (SFTP chroot for clients)"
if [[ "$SSH_PASSWORDS" == "auto" ]]; then
  SSH_PASSWORDS="yes"
  for home in /root $(getent group sudo | cut -d: -f4 | tr ',' '\n' | xargs -r -I{} getent passwd {} | cut -d: -f6); do
    if [[ -s "$home/.ssh/authorized_keys" ]]; then SSH_PASSWORDS="no"; break; fi
  done
  [[ "$SSH_PASSWORDS" == "yes" ]] && warn "No SSH keys found for root/sudo users - leaving SSH password login ENABLED. Add a key and re-run with --ssh-passwords no."
fi
[[ "$SSH_PASSWORDS" =~ ^(yes|no)$ ]] || die "--ssh-passwords must be yes or no"
sed -e "s/__SSH_PASSWORDS__/$SSH_PASSWORDS/" "$CFG/sshd-muzzstack.conf" > /etc/ssh/sshd_config.d/10-muzzstack.conf
chmod 0644 /etc/ssh/sshd_config.d/10-muzzstack.conf
sshd -t || die "sshd config test failed - not reloading."
systemctl reload ssh || systemctl reload sshd

if [[ "$SKIP_FIREWALL" == "no" ]]; then
  log "Configuring nftables firewall (SSH $SSH_PORT, HTTP, HTTPS)"
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q active; then
    warn "ufw is active - disabling it in favour of the MuzzStack nftables table."
    ufw disable || true
  fi
  sed -e "s/__SSH_PORT__/$SSH_PORT/" "$CFG/nftables.conf" > /etc/nftables.conf
  chmod 0755 /etc/nftables.conf
  nft -c -f /etc/nftables.conf || die "nftables config test failed."
  systemctl enable nftables
  nft -f /etc/nftables.conf
fi

log "Configuring fail2ban"
sed -e "s/__SSH_PORT__/$SSH_PORT/" "$CFG/fail2ban-muzzstack.conf" > /etc/fail2ban/jail.d/muzzstack.conf
systemctl enable fail2ban
systemctl restart fail2ban

log "Enabling automatic security updates"
sed -e "s/__AUTO_REBOOT__/$AUTO_REBOOT/" "$CFG/unattended-upgrades.conf" > /etc/apt/apt.conf.d/52muzzstack-unattended-upgrades
install -m 0644 "$CFG/20auto-upgrades" /etc/apt/apt.conf.d/20auto-upgrades
install -d /etc/needrestart/conf.d
install -m 0644 "$CFG/needrestart-muzzstack.conf" /etc/needrestart/conf.d/muzzstack.conf
systemctl enable --now unattended-upgrades

# --------------------------------------------------------------------------- caddy
log "Configuring Caddy for $PANEL_DOMAIN"
ALLOW_BLOCK=""
if [[ -n "$PANEL_ALLOW" ]]; then
  ALLOW_BLOCK=$'\t@denied not remote_ip '"$PANEL_ALLOW"$'\n\trespond @denied 404'
fi
python3 - "$CFG/Caddyfile" "$PANEL_DOMAIN" "$EMAIL" "$ALLOW_BLOCK" > /etc/caddy/Caddyfile <<'PY'
import sys
tpl, domain, email, allow = sys.argv[1:5]
print(open(tpl).read().replace("__PANEL_DOMAIN__", domain).replace("__EMAIL__", email)
      .replace("__PANEL_ALLOW__\n", allow + ("\n" if allow else "")), end="")
PY
caddy validate --adapter caddyfile --config /etc/caddy/Caddyfile >/dev/null

# --------------------------------------------------------------------------- services
log "Installing systemd units"
install -m 0644 "$SRC_DIR"/deploy/systemd/*.service "$SRC_DIR"/deploy/systemd/*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable docker caddy
systemctl restart docker
systemctl reload-or-restart caddy
systemctl enable muzzstack-agent muzzstack-web muzzstack-backup.timer muzzstack-images.timer
systemctl restart muzzstack-agent
systemctl restart muzzstack-web
systemctl start muzzstack-backup.timer muzzstack-images.timer

# Generate the backup key and repository password now so they can be saved.
/opt/muzzstack/venv/bin/python -c "from muzzstack.agent import backup; backup.ensure_key()"

if [[ -n "$ADMIN_USER" ]]; then
  log "Creating administrator '$ADMIN_USER'"
  runuser -u muzzstack -- env MUZZSTACK_DB=/var/lib/muzzstack-web/panel.db \
    /opt/muzzstack/venv/bin/muzzstack-panel create-admin "$ADMIN_USER" || warn "Admin not created (already exists?)"
fi

cat <<DONE

$(printf '\033[1;32m')MuzzStack is installed.$(printf '\033[0m')

  Panel:        https://$PANEL_DOMAIN   (point its DNS A/AAAA record to $SERVER_IP)
  SFTP:         port $SSH_PORT, users are named ms-<username>
  Backups:      configure the SFTP destination under Backups in the panel

  IMPORTANT - save the backup encryption password somewhere safe (password manager):
      sudo cat /etc/muzzstack/restic.pass
  Without it, off-site backups cannot be restored.

  Create another admin later with:
      sudo runuser -u muzzstack -- env MUZZSTACK_DB=/var/lib/muzzstack-web/panel.db \\
        /opt/muzzstack/venv/bin/muzzstack-panel create-admin <name>
DONE
