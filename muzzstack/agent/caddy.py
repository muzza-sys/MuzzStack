"""Caddy reverse-proxy configuration (automatic HTTPS via Let's Encrypt/ZeroSSL)."""

from __future__ import annotations

import os
import threading

from . import paths
from .apptypes import caddy_block
from .runner import CommandError, run

_lock = threading.Lock()


def _validate_and_reload() -> None:
    run(["caddy", "validate", "--adapter", "caddyfile", "--config", str(paths.CADDY_MAIN)], timeout=60)
    run(["systemctl", "reload", "caddy"], timeout=60)


def write_site(spec: dict) -> None:
    paths.CADDY_SITES_DIR.mkdir(parents=True, exist_ok=True)
    f = paths.CADDY_SITES_DIR / f"{spec['id']}.caddy"
    with _lock:
        old = f.read_text() if f.exists() else None
        f.write_text(caddy_block(spec))
        os.chmod(f, 0o644)
        try:
            _validate_and_reload()
        except CommandError:
            if old is None:
                f.unlink(missing_ok=True)
            else:
                f.write_text(old)
            raise


def disable_site(site_id: str) -> None:
    """Remove the vhost (used when a site is stopped or deleted)."""
    f = paths.CADDY_SITES_DIR / f"{site_id}.caddy"
    with _lock:
        if f.exists():
            f.unlink()
            _validate_and_reload()
