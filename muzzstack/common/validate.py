"""Strict input validation shared by the web panel and the root agent.

Everything that ends up in a filesystem path, a Linux account, a Docker
Compose file or a Caddy config passes through here. The agent re-validates
every argument it receives, even though the web panel already did, so a bug
or compromise in the web layer cannot inject arbitrary values into root
operations.
"""

from __future__ import annotations

import re
from typing import Any

USERNAME_RE = re.compile(r"^[a-z][a-z0-9]{2,23}$")
SITE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$")
SITE_ID_RE = re.compile(r"^[a-z0-9]{12}$")
JOB_ID_RE = re.compile(r"^[a-z0-9]{16}$")
ENV_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
PATH_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
SSH_KEY_RE = re.compile(
    r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa|sk-ssh-ed25519@openssh\.com)"
    r" [A-Za-z0-9+/=]{40,8192}( [ -~]{0,200})?$"
)
SNAPSHOT_RE = re.compile(r"^(latest|[a-f0-9]{8,64})$")
SQL_FILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}\.sql(\.gz)?$")

APP_TYPES = ("static", "php", "magento", "node", "python")
PHP_VERSIONS = ("8.2", "8.3", "8.4")
NODE_VERSIONS = ("20", "22", "24")
PYTHON_VERSIONS = ("3.11", "3.12", "3.13")

MAX_DOMAINS = 10
MAX_ENV = 50
MAX_CMD = 500
MAX_ENV_VALUE = 4096


class ValidationError(ValueError):
    pass


def username(v: Any) -> str:
    if not isinstance(v, str) or not USERNAME_RE.fullmatch(v):
        raise ValidationError(
            "Username must be 3-24 chars, lowercase letters/digits, starting with a letter."
        )
    return v


def site_name(v: Any) -> str:
    if not isinstance(v, str) or not SITE_NAME_RE.fullmatch(v):
        raise ValidationError(
            "Site name must be 2-32 chars: lowercase letters, digits and hyphens."
        )
    return v


def site_id(v: Any) -> str:
    if not isinstance(v, str) or not SITE_ID_RE.fullmatch(v):
        raise ValidationError("Invalid site id.")
    return v


def job_id(v: Any) -> str:
    if not isinstance(v, str) or not JOB_ID_RE.fullmatch(v):
        raise ValidationError("Invalid job id.")
    return v


def app_type(v: Any) -> str:
    if v not in APP_TYPES:
        raise ValidationError("Unknown application type.")
    return v


def domain(v: Any) -> str:
    if not isinstance(v, str):
        raise ValidationError("Invalid domain.")
    d = v.strip().lower().rstrip(".")
    if len(d) > 253 or "." not in d:
        raise ValidationError(f"Invalid domain: {v!r}")
    labels = d.split(".")
    if not all(LABEL_RE.fullmatch(l) for l in labels):
        raise ValidationError(f"Invalid domain: {v!r}")
    if labels[-1].isdigit():
        raise ValidationError("IP addresses are not allowed as domains.")
    return d


def domains(v: Any) -> list[str]:
    if isinstance(v, str):
        v = [x for x in re.split(r"[\s,]+", v) if x]
    if not isinstance(v, list) or not v:
        raise ValidationError("At least one domain is required.")
    if len(v) > MAX_DOMAINS:
        raise ValidationError(f"At most {MAX_DOMAINS} domains per site.")
    out: list[str] = []
    for d in v:
        d = domain(d)
        if d not in out:
            out.append(d)
    return out


def rel_path(v: Any) -> str:
    """A relative sub-path inside a site (e.g. web root 'public' or 'pub')."""
    if v is None or v == "":
        return ""
    if not isinstance(v, str) or len(v) > 200:
        raise ValidationError("Invalid path.")
    parts = v.strip("/").split("/")
    for p in parts:
        if p in (".", "..") or not PATH_PART_RE.fullmatch(p):
            raise ValidationError("Invalid path.")
    return "/".join(parts)


def command(v: Any, allow_empty: bool = True) -> str:
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ValidationError("Invalid command.")
    v = v.strip()
    if not v and not allow_empty:
        raise ValidationError("Command is required.")
    if len(v) > MAX_CMD or any(c in v for c in "\x00\r\n"):
        raise ValidationError("Command must be a single line under 500 characters.")
    return v


def env(v: Any) -> dict[str, str]:
    """Accepts a dict or KEY=VALUE lines."""
    if v is None or v == "":
        return {}
    if isinstance(v, str):
        d: dict[str, str] = {}
        for line in v.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValidationError(f"Invalid env line (expected KEY=VALUE): {line[:40]!r}")
            k, val = line.split("=", 1)
            d[k.strip()] = val
        v = d
    if not isinstance(v, dict) or len(v) > MAX_ENV:
        raise ValidationError(f"At most {MAX_ENV} environment variables.")
    out: dict[str, str] = {}
    for k, val in v.items():
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k):
            raise ValidationError(f"Invalid env name: {k!r} (use A-Z, 0-9, _).")
        if not isinstance(val, str) or len(val) > MAX_ENV_VALUE or "\x00" in val:
            raise ValidationError(f"Invalid value for {k}.")
        out[k] = val
    return out


def choice(v: Any, options: tuple[str, ...], what: str) -> str:
    if v not in options:
        raise ValidationError(f"Invalid {what}.")
    return v


def int_range(v: Any, lo: int, hi: int, what: str) -> int:
    try:
        i = int(v)
    except (TypeError, ValueError):
        raise ValidationError(f"Invalid {what}.") from None
    if not lo <= i <= hi:
        raise ValidationError(f"{what} must be between {lo} and {hi}.")
    return i


def float_range(v: Any, lo: float, hi: float, what: str) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise ValidationError(f"Invalid {what}.") from None
    if not lo <= f <= hi:
        raise ValidationError(f"{what} must be between {lo} and {hi}.")
    return round(f, 2)


def bool_(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).lower() in ("1", "true", "on", "yes")


def ssh_keys(v: Any) -> list[str]:
    if v is None or v == "":
        return []
    if isinstance(v, str):
        v = [l.strip() for l in v.splitlines() if l.strip()]
    if not isinstance(v, list) or len(v) > 20:
        raise ValidationError("At most 20 SSH keys.")
    for k in v:
        if not isinstance(k, str) or not SSH_KEY_RE.fullmatch(k):
            raise ValidationError("Invalid SSH public key (one OpenSSH key per line).")
    return v


def sftp_password(v: Any) -> str:
    if not isinstance(v, str) or not 12 <= len(v) <= 128:
        raise ValidationError("SFTP password must be 12-128 characters.")
    if any(ord(c) < 32 or c == ":" for c in v):
        raise ValidationError("SFTP password contains invalid characters.")
    return v


def host(v: Any) -> str:
    if not isinstance(v, str) or not HOST_RE.fullmatch(v) or v.startswith("-"):
        raise ValidationError("Invalid host.")
    return v


def remote_user(v: Any) -> str:
    if not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,63}", v):
        raise ValidationError("Invalid remote user.")
    return v


def remote_path(v: Any) -> str:
    if not isinstance(v, str) or not re.fullmatch(r"/?[A-Za-z0-9._/-]{1,250}", v) or ".." in v:
        raise ValidationError("Invalid remote path.")
    return v


def snapshot(v: Any) -> str:
    if not isinstance(v, str) or not SNAPSHOT_RE.fullmatch(v):
        raise ValidationError("Invalid snapshot id.")
    return v


def sql_file(v: Any) -> str:
    if not isinstance(v, str) or not SQL_FILE_RE.fullmatch(v):
        raise ValidationError("SQL file name must end in .sql or .sql.gz.")
    return v
