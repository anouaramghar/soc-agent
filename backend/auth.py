"""Analyst accounts and sessions for the web app (T36).

Accounts live in the api's SQLite database with scrypt password hashes.
A session is a random token in an HttpOnly, SameSite=Strict cookie; the
database keeps only its SHA-256, so a copy of the database cannot be replayed
as a login. SOC_APPROVER_TOKEN keeps working as the password of the built-in
`approver` account, so the live demo setup does not change.
"""

import hashlib
import hmac
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

SESSION_COOKIE = "soc_session"
SESSION_TTL = timedelta(hours=8)
APPROVER = "approver"
ROLES = ("analyst", "viewer")  # analyst decides; viewer only reads

# scrypt cost: n=2**14, r=8, p=1 uses 16 MiB and ~50 ms, fine for a login form.
_SCRYPT = {"n": 2**14, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024, "dklen": 32}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('analyst', 'viewer')),
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    role       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class User:
    username: str
    role: str

    @property
    def can_decide(self) -> bool:
        return self.role == "analyst"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt, digest = stored.split("$")
    except ValueError:
        return False
    if scheme != "scrypt":
        return False
    candidate = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **_SCRYPT)
    return hmac.compare_digest(candidate, bytes.fromhex(digest))


# A fixed hash to compare against when the user does not exist, so a wrong
# username costs the same time as a wrong password.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def connect(path: Path, timeout: float = 2.0, *, init: bool = True) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=timeout)
    connection.row_factory = sqlite3.Row
    if init:
        connection.executescript(SCHEMA)
    return connection


def add_user(
    path: Path, username: str, password: str, role: str = "analyst", timeout: float = 2.0
) -> None:
    username = username.strip()
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    if not username or any(c.isspace() for c in username):
        raise ValueError("username must be non-empty and contain no whitespace")
    if username == APPROVER:
        raise ValueError(f"{APPROVER!r} is the built-in account: pick another name")
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    with closing(connect(path, timeout)) as conn, conn:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), role, datetime.now(UTC).isoformat()),
        )


def authenticate(
    path: Path,
    username: str,
    password: str,
    approver_secret: str,
    timeout: float = 2.0,
) -> User | None:
    """The user these credentials belong to, or None. Constant work either way."""
    if username == APPROVER:
        ok = bool(approver_secret) and hmac.compare_digest(
            password.encode(), approver_secret.encode()
        )
        verify_password(password, _DUMMY_HASH)  # same cost as a database account
        return User(APPROVER, "analyst") if ok else None
    try:
        with closing(connect(path, timeout, init=False)) as conn:
            row = conn.execute(
                "SELECT password_hash, role FROM users WHERE username = ?", (username,)
            ).fetchone()
    except sqlite3.OperationalError as error:
        if "no such table" not in str(error):
            raise
        row = None
    if row is None:
        verify_password(password, _DUMMY_HASH)
        return None
    return User(username, row["role"]) if verify_password(password, row["password_hash"]) else None


def create_session(
    path: Path, user: User, now: datetime | None = None, timeout: float = 2.0
) -> str:
    now = now or datetime.now(UTC)
    token = secrets.token_urlsafe(32)
    with closing(connect(path, timeout)) as conn, conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now.isoformat(),))
        conn.execute(
            "INSERT INTO sessions (token_hash, username, role, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                _token_hash(token),
                user.username,
                user.role,
                now.isoformat(),
                (now + SESSION_TTL).isoformat(),
            ),
        )
    return token


def session_user(
    path: Path, token: str | None, now: datetime | None = None, timeout: float = 2.0
) -> User | None:
    if not token:
        return None
    now = now or datetime.now(UTC)
    try:
        with closing(connect(path, timeout, init=False)) as conn:
            row = conn.execute(
                "SELECT username, role, expires_at FROM sessions WHERE token_hash = ?",
                (_token_hash(token),),
            ).fetchone()
    except sqlite3.OperationalError as error:
        if "no such table" not in str(error):
            raise
        return None
    if row is None or datetime.fromisoformat(row["expires_at"]) <= now:
        return None
    return User(row["username"], row["role"])


def end_session(path: Path, token: str | None, timeout: float = 2.0) -> None:
    if not token:
        return
    try:
        with closing(connect(path, timeout, init=False)) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
    except sqlite3.OperationalError as error:
        if "no such table" not in str(error):
            raise


class LoginThrottle:
    """At most `limit` failed logins per client within `window` seconds."""

    def __init__(self, limit: int = 5, window: float = 300, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _recent(self, client: str) -> deque[float]:
        failures, now = self._failures[client], self.clock()
        while failures and now - failures[0] >= self.window:
            failures.popleft()
        return failures

    def blocked(self, client: str) -> bool:
        if client not in self._failures:
            return False
        failures = self._recent(client)
        if not failures:
            self._failures.pop(client, None)
            return False
        return len(failures) >= self.limit

    def failed(self, client: str) -> None:
        self._recent(client).append(self.clock())

    def succeeded(self, client: str) -> None:
        self._failures.pop(client, None)
