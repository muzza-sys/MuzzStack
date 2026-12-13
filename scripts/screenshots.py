"""Regenerate docs/screenshots/*.png from the demo dev server.

    python scripts/dev_server.py &        # in another terminal
    python scripts/screenshots.py [path-to-chrome-or-edge]
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

BASE = os.environ.get("MUZZSTACK_URL", "http://127.0.0.1:8800")
OUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
SIZE = "1440,960"

SHOTS = [  # file, user (None = signed out), theme, path
    ("login.png", None, "light", "/login"),
    ("sites.png", "admin", "light", "/sites"),
    ("site-detail.png", "acme", "light", "/sites/acmeshop0001"),
    ("new-site.png", "acme", "light", "/sites/new"),
    ("server-dark.png", "admin", "dark", "/admin/system"),
    ("backups-dark.png", "admin", "dark", "/admin/backups"),
    ("users.png", "admin", "light", "/admin/users"),
    ("job-dark.png", "acme", "dark", "/jobs/0000000000009000"),
]

CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "google-chrome", "chromium", "chromium-browser", "microsoft-edge",
]


def browser() -> str:
    if len(sys.argv) > 1:
        return sys.argv[1]
    for c in CANDIDATES:
        if Path(c).exists() or shutil.which(c):
            return c
    sys.exit("No Chrome/Edge found; pass its path as an argument.")


def main() -> None:
    exe = browser()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, user, theme, path in SHOTS:
        url = BASE + path if user is None else (
            f"{BASE}/__demo/login?user={user}&theme={theme}&next={quote(path)}")
        with tempfile.TemporaryDirectory() as profile:
            subprocess.run([
                exe, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
                "--no-default-browser-check", f"--user-data-dir={profile}", f"--window-size={SIZE}",
                "--force-device-scale-factor=1", "--virtual-time-budget=3000",
                f"--screenshot={OUT / name}", url,
            ], check=True, capture_output=True, timeout=60)
        print("wrote", OUT / name)


if __name__ == "__main__":
    main()
