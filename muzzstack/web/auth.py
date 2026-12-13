"""Authentication: Argon2id passwords, server-side sessions, CSRF, TOTP, rate limits."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
from dataclasses import dataclass

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import db

ph = PasswordHasher()  # Argon2id, library defaults (RFC 9106 low-memory profile)
_DUMMY_HASH = ph.hash(secrets.token_hex(16))

DEV = os.environ.get("MUZZSTACK_DEV") == "1"
COOKIE = "ms_session" if DEV else "__Host-ms_session"
IDLE_TIMEOUT = 30 * 60
ABSOLUTE_TIMEOUT = 12 * 3600
MFA_PENDING_TIMEOUT = 5 * 60

RATE_WINDOW = 15 * 60
MAX_PER_IP = 30
MAX_PER_USER = 8


@dataclass
class Session:
    token_hash: str
    user: sqlite3.Row
    csrf: str
    mfa_ok: bool

    @property
    def is_admin(self) -> bool:
        return self.user["role"] == "admin"


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------ passwords

def hash_password(pw: str) -> str:
    return ph.hash(pw)


def check_password_policy(pw: str, username: str) -> str | None:
    if len(pw) < 12:
        return "Password must be at least 12 characters."
    if len(pw) > 256:
        return "Password is too long."
    if username and username.lower() in pw.lower():
        return "Password must not contain the username."
    return None


def verify_login(username: str, password: str) -> sqlite3.Row | None:
    """Constant-ish time: unknown users still cost one Argon2 verification."""
    row = db.one("SELECT * FROM users WHERE username = ?", username)
    try:
        if row is None:
            ph.verify(_DUMMY_HASH, password)
            return None
        ph.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return None
    if ph.check_needs_rehash(row["password_hash"]):
        db.exec_("UPDATE users SET password_hash=? WHERE id=?", ph.hash(password), row["id"])
    if row["disabled"]:
        return None
    return row


# ------------------------------------------------------------------ rate limits

def rate_limited(ip: str, username: str) -> bool:
    cutoff = db.now() - RATE_WINDOW
    db.exec_("DELETE FROM login_attempts WHERE ts < ?", cutoff)
    n_ip = db.one("SELECT COUNT(*) n FROM login_attempts WHERE key=? AND ts>=?", f"ip:{ip}", cutoff)["n"]
    n_user = db.one("SELECT COUNT(*) n FROM login_attempts WHERE key=? AND ts>=?", f"user:{username}", cutoff)["n"]
    return n_ip >= MAX_PER_IP or n_user >= MAX_PER_USER


def record_failure(ip: str, username: str) -> None:
    t = db.now()
    db.exec_("INSERT INTO login_attempts (key, ts) VALUES (?, ?), (?, ?)",
             f"ip:{ip}", t, f"user:{username}", t)


def clear_failures(username: str) -> None:
    db.exec_("DELETE FROM login_attempts WHERE key=?", f"user:{username}")


# ------------------------------------------------------------------ sessions

def create_session(user_id: int, mfa_ok: bool, ip: str, ua: str) -> str:
    token = secrets.token_urlsafe(32)
    t = db.now()
    db.exec_(
        "INSERT INTO sessions (token_hash, user_id, csrf, mfa_ok, created_at, last_seen, ip, user_agent)"
        " VALUES (?,?,?,?,?,?,?,?)",
        _h(token), user_id, secrets.token_urlsafe(32), int(mfa_ok), t, t, ip, ua[:200],
    )
    return token


def load_session(token: str | None) -> Session | None:
    if not token or len(token) > 100:
        return None
    th = _h(token)
    row = db.one("SELECT * FROM sessions WHERE token_hash=?", th)
    if row is None:
        return None
    t = db.now()
    idle = MFA_PENDING_TIMEOUT if not row["mfa_ok"] else IDLE_TIMEOUT
    if t - row["last_seen"] > idle or t - row["created_at"] > ABSOLUTE_TIMEOUT:
        db.exec_("DELETE FROM sessions WHERE token_hash=?", th)
        return None
    user = db.one("SELECT * FROM users WHERE id=?", row["user_id"])
    if user is None or user["disabled"]:
        db.exec_("DELETE FROM sessions WHERE token_hash=?", th)
        return None
    if t - row["last_seen"] > 30:
        db.exec_("UPDATE sessions SET last_seen=? WHERE token_hash=?", t, th)
    return Session(th, user, row["csrf"], bool(row["mfa_ok"]))


def upgrade_session(token: str, ip: str, ua: str) -> str:
    """After MFA: replace the pre-auth session with a fresh token (no fixation)."""
    th = _h(token)
    row = db.one("SELECT user_id FROM sessions WHERE token_hash=?", th)
    db.exec_("DELETE FROM sessions WHERE token_hash=?", th)
    return create_session(row["user_id"], True, ip, ua)


def destroy_session(token_hash: str) -> None:
    db.exec_("DELETE FROM sessions WHERE token_hash=?", token_hash)


def destroy_user_sessions(user_id: int, except_hash: str | None = None) -> None:
    db.exec_("DELETE FROM sessions WHERE user_id=? AND token_hash != ?", user_id, except_hash or "")


def csrf_ok(session: Session, submitted: str | None) -> bool:
    return bool(submitted) and hmac.compare_digest(session.csrf, submitted or "")


# ------------------------------------------------------------------ TOTP

def new_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp(user: sqlite3.Row, code: str, secret: str | None = None) -> bool:
    secret = secret or user["totp_secret"]
    code = (code or "").replace(" ", "")
    if not secret or not code.isdigit() or len(code) != 6:
        return False
    totp = pyotp.TOTP(secret)
    now = db.now()
    for offset in (-1, 0, 1):
        counter = (now // 30) + offset
        if hmac.compare_digest(totp.at(counter * 30), code):
            # Reject replay of an already-used code.
            if counter <= user["totp_last"]:
                return False
            db.exec_("UPDATE users SET totp_last=? WHERE id=?", counter, user["id"])
            return True
    return False


def totp_uri(user: sqlite3.Row, secret: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name=issuer)
