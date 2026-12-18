"""Password hashing, sessions, rate limiting and security headers."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import time
from collections import defaultdict, deque

import bcrypt

SESSION_COOKIE = "satark_session"
SESSION_TTL = int(os.environ.get("SATARK_SESSION_HOURS", "12")) * 3600
COOKIE_SECURE = os.environ.get("SATARK_COOKIE_SECURE", "1") != "0"  # set 0 only for local http testing
MAX_FAILED = 5
LOCK_SECONDS = 15 * 60
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")

# A short list of very common passwords; a real deployment should also check a breach list.
COMMON = {"password", "password123", "12345678", "123456789", "1234567890", "qwerty123", "iloveyou", "admin123", "welcome123"}


def password_problem(pw: str, email: str) -> str | None:
    if len(pw) < 10:
        return "Use at least 10 characters."
    if len(pw.encode()) > 72:
        return "Use at most 72 bytes."  # bcrypt limit
    if pw.lower() in COMMON or pw.lower() == email.lower().split("@")[0]:
        return "This password is too easy to guess."
    if not (re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)):
        return "Use both letters and numbers."
    return None


def hash_password(pw: str) -> bytes:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12))


def check_password(pw: str, hashed: bytes) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed)
    except ValueError:
        return False


# Used to spend the same time on unknown e-mails as on known ones.
DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt(rounds=12))


def new_session_token() -> tuple[str, str]:
    """Return (token for the cookie, SHA-256 hash stored in the database)."""
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class RateLimiter:
    """Sliding-window limiter kept in memory (use Redis or similar when running several workers)."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}
