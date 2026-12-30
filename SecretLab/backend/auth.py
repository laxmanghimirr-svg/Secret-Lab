"""Local-first administrator authentication and session management (stdlib only)."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import (
    get_admin_password_env,
    get_admin_username_env,
    get_session_ttl_hours,
)
from .db import get_connection

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,40}$")
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SALT_BYTES = 16

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

_COMMON_WEAK_PASSWORDS = frozenset({
    "password123",
    "password1234",
    "admin12345",
    "admin123456",
    "secretlab1",
    "secretlab123",
    "qwerty12345",
    "letmein1234",
    "welcome1234",
    "changeme123",
})


class AuthError(Exception):
    """Typed authentication exception returned with a safe error envelope."""

    def __init__(self, message: str, status_code: int = 401, code: str = "AUTH_REQUIRED") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        if n <= 0 or r <= 0 or p <= 0 or not salt or not expected:
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError, MemoryError):
        return False


def validate_username(username: str) -> str:
    cleaned = (username or "").strip()
    if not _USERNAME_RE.match(cleaned):
        raise AuthError(
            "Username must be 3-40 characters using letters, numbers, dots, underscores, or hyphens.",
            status_code=400,
            code="VALIDATION_ERROR",
        )
    return cleaned


def validate_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 10 or len(password) > 128:
        raise AuthError(
            "Password must be between 10 and 128 characters long.",
            status_code=400,
            code="WEAK_PASSWORD",
        )
    if password.strip() != password or not password.strip():
        raise AuthError(
            "Password cannot be blank or start/end with whitespace.",
            status_code=400,
            code="WEAK_PASSWORD",
        )
    if password.lower() in _COMMON_WEAK_PASSWORDS:
        raise AuthError(
            "Please choose a stronger, less predictable password.",
            status_code=400,
            code="WEAK_PASSWORD",
        )
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    if not (has_upper and has_lower and has_digit):
        raise AuthError(
            "Password must include at least one uppercase letter, one lowercase letter, and one digit.",
            status_code=400,
            code="WEAK_PASSWORD",
        )
    return password


def _attempt_key(username: str, client_ip: str) -> str:
    raw = f"{(client_ip or 'unknown').strip().lower()}::{username.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _prune_expired_sessions(conn: sqlite3.Connection, now_iso: str) -> None:
    conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now_iso,))


def _issue_session(conn: sqlite3.Connection, user_id: str, username: str) -> tuple[str, str]:
    now = _now_utc()
    expires = now + timedelta(hours=get_session_ttl_hours())
    token = secrets.token_urlsafe(32)
    conn.execute(
        """
        INSERT INTO auth_sessions (token_hash, user_id, username, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (hash_token(token), user_id, username, _iso(now), _iso(expires)),
    )
    return token, _iso(expires)


def _check_lockout(conn: sqlite3.Connection, key: str, now: datetime) -> None:
    row = conn.execute(
        "SELECT failures, locked_until FROM auth_attempts WHERE attempt_key = ?",
        (key,),
    ).fetchone()
    if not row:
        return
    locked_until = _parse_iso(row["locked_until"])
    if locked_until and locked_until > now:
        remaining = max(1, int((locked_until - now).total_seconds() // 60) + 1)
        raise AuthError(
            f"Too many failed sign-in attempts. Try again in about {remaining} minute(s).",
            status_code=429,
            code="ACCOUNT_LOCKED",
        )


def _record_failed_attempt(conn: sqlite3.Connection, key: str, now: datetime) -> None:
    row = conn.execute(
        "SELECT failures, locked_until FROM auth_attempts WHERE attempt_key = ?",
        (key,),
    ).fetchone()
    prev_locked = _parse_iso(row["locked_until"]) if row else None
    if row and (not prev_locked or prev_locked <= now):
        failures = int(row["failures"]) + 1
    else:
        failures = 1
    if prev_locked and prev_locked <= now:
        failures = 1
    locked_until: str | None = None
    if failures >= MAX_FAILED_ATTEMPTS:
        locked_until = _iso(now + timedelta(minutes=LOCKOUT_MINUTES))
    conn.execute(
        """
        INSERT INTO auth_attempts (attempt_key, failures, locked_until, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(attempt_key) DO UPDATE SET
          failures = excluded.failures,
          locked_until = excluded.locked_until,
          updated_at = excluded.updated_at
        """,
        (key, failures, locked_until, _iso(now)),
    )


def _clear_attempts(conn: sqlite3.Connection, key: str) -> None:
    conn.execute("DELETE FROM auth_attempts WHERE attempt_key = ?", (key,))


def _ensure_env_admin_user(conn: sqlite3.Connection, username: str) -> dict[str, Any]:
    """Ensure a stable user row exists for session FK when SECRET_LAB_ADMIN_PASSWORD is active."""
    row = conn.execute(
        "SELECT id, username, role FROM auth_users WHERE username = ? COLLATE NOCASE",
        (username,),
    ).fetchone()
    if row:
        return {"id": row["id"], "username": row["username"], "role": row["role"]}
    now_iso = _iso(_now_utc())
    user_id = f"usr-env-{uuid.uuid4().hex[:12]}"
    # Store a random unguessable hash so the DB row cannot be logged into if the env var is later removed
    # without setting up or changing the password via a valid session.
    placeholder_hash = hash_password(secrets.token_urlsafe(32))
    conn.execute(
        """
        INSERT INTO auth_users (id, username, password_hash, role, created_at, updated_at)
        VALUES (?, ?, ?, 'admin', ?, ?)
        """,
        (user_id, username, placeholder_hash, now_iso, now_iso),
    )
    return {"id": user_id, "username": username, "role": "admin"}


def get_auth_status() -> dict[str, Any]:
    env_password_active = bool(get_admin_password_env())
    env_username = get_admin_username_env()
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM auth_users").fetchone()
        user_count = int(row["cnt"]) if row else 0
        first_user = None
        if user_count > 0:
            urow = conn.execute("SELECT username FROM auth_users ORDER BY created_at ASC LIMIT 1").fetchone()
            first_user = urow["username"] if urow else None
    setup_required = (not env_password_active) and (user_count == 0)
    return {
        "authEnabled": True,
        "setupRequired": setup_required,
        "envPasswordActive": env_password_active,
        "userCount": user_count,
        "username": env_username if env_password_active else first_user,
        "sessionTtlHours": get_session_ttl_hours(),
    }


def is_setup_required() -> bool:
    if get_admin_password_env():
        return False
    with get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM auth_users").fetchone()
        return int(row["cnt"]) == 0 if row else True


def setup_first_admin(username: str, password: str) -> dict[str, Any]:
    if get_admin_password_env():
        raise AuthError(
            "Initial setup is disabled because SECRET_LAB_ADMIN_PASSWORD is set in the environment.",
            status_code=403,
            code="SETUP_ALREADY_COMPLETED",
        )
    clean_username = validate_username(username)
    clean_password = validate_password(password)
    password_hash = hash_password(clean_password)
    user_id = f"usr-{uuid.uuid4().hex[:16]}"
    now_iso = _iso(_now_utc())

    with get_connection() as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM auth_users").fetchone()
            if row and int(row["cnt"]) > 0:
                conn.execute("ROLLBACK")
                raise AuthError(
                    "Administrator setup has already been completed. Please sign in.",
                    status_code=403,
                    code="SETUP_ALREADY_COMPLETED",
                )
            conn.execute(
                """
                INSERT INTO auth_users (id, username, password_hash, role, created_at, updated_at)
                VALUES (?, ?, ?, 'admin', ?, ?)
                """,
                (user_id, clean_username, password_hash, now_iso, now_iso),
            )
            _prune_expired_sessions(conn, now_iso)
            token, expires_at = _issue_session(conn, user_id, clean_username)
            conn.execute("COMMIT")
        except AuthError:
            raise
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    return {
        "token": token,
        "expiresAt": expires_at,
        "user": {"id": user_id, "username": clean_username, "role": "admin"},
    }


def authenticate_user(username: str, password: str, client_ip: str = "127.0.0.1") -> dict[str, Any]:
    clean_username = (username or "").strip()
    if not clean_username or not isinstance(password, str) or not password:
        raise AuthError("Invalid username or password.", status_code=401, code="INVALID_CREDENTIALS")

    now = _now_utc()
    now_iso = _iso(now)
    key = _attempt_key(clean_username, client_ip)
    env_password = get_admin_password_env()
    env_username = get_admin_username_env()

    with get_connection() as conn:
        _prune_expired_sessions(conn, now_iso)
        _check_lockout(conn, key, now)

        authenticated_user: dict[str, Any] | None = None

        if env_password:
            user_match = hmac.compare_digest(clean_username.lower(), env_username.lower())
            pass_match = hmac.compare_digest(password.encode("utf-8"), env_password.encode("utf-8"))
            if user_match and pass_match:
                authenticated_user = _ensure_env_admin_user(conn, env_username)
        else:
            row = conn.execute(
                "SELECT id, username, password_hash, role FROM auth_users WHERE username = ? COLLATE NOCASE",
                (clean_username,),
            ).fetchone()
            if row and verify_password(password, row["password_hash"]):
                authenticated_user = {
                    "id": row["id"],
                    "username": row["username"],
                    "role": row["role"],
                }

        if not authenticated_user:
            _record_failed_attempt(conn, key, now)
            conn.commit()
            raise AuthError(
                "Invalid username or password.",
                status_code=401,
                code="INVALID_CREDENTIALS",
            )

        _clear_attempts(conn, key)
        token, expires_at = _issue_session(conn, authenticated_user["id"], authenticated_user["username"])
        conn.commit()

    return {
        "token": token,
        "expiresAt": expires_at,
        "user": authenticated_user,
    }


def extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    if len(token) < 16 or len(token) > 256:
        return None
    return token


def get_session_user(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    now_iso = _iso(_now_utc())
    token_digest = hash_token(token)
    with get_connection() as conn:
        _prune_expired_sessions(conn, now_iso)
        row = conn.execute(
            """
            SELECT s.user_id, s.username, s.expires_at, u.role
            FROM auth_sessions s
            JOIN auth_users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_digest, now_iso),
        ).fetchone()
        conn.commit()
    if not row:
        return None
    return {
        "id": row["user_id"],
        "username": row["username"],
        "role": row["role"],
        "expiresAt": row["expires_at"],
    }


def logout_session(token: str | None) -> bool:
    if not token:
        return False
    token_digest = hash_token(token)
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_digest,))
        conn.commit()
        return cur.rowcount > 0


def change_password(
    user_id: str,
    current_password: str,
    new_password: str,
    keep_token: str | None = None,
) -> dict[str, Any]:
    if get_admin_password_env():
        raise AuthError(
            "Password cannot be changed here while SECRET_LAB_ADMIN_PASSWORD is set in the environment.",
            status_code=403,
            code="ENV_PASSWORD_ACTIVE",
        )
    clean_new = validate_password(new_password)
    if hmac.compare_digest((current_password or "").encode("utf-8"), clean_new.encode("utf-8")):
        raise AuthError(
            "New password must be different from your current password.",
            status_code=400,
            code="VALIDATION_ERROR",
        )

    now_iso = _iso(_now_utc())
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash FROM auth_users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not row:
            raise AuthError("Account not found.", status_code=404, code="NOT_FOUND")
        if not verify_password(current_password or "", row["password_hash"]):
            raise AuthError(
                "Current password is incorrect.",
                status_code=401,
                code="INVALID_CREDENTIALS",
            )
        new_hash = hash_password(clean_new)
        conn.execute(
            "UPDATE auth_users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (new_hash, now_iso, user_id),
        )
        if keep_token:
            conn.execute(
                "DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?",
                (user_id, hash_token(keep_token)),
            )
        else:
            conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        conn.commit()

    return {"updated": True, "username": row["username"], "updatedAt": now_iso}
