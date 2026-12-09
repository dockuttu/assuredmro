"""Passwords (Argon2 hashes only), sign-in lockout, signed session cookies, CSRF, setup links."""
import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .db import DB_PATH

_ph = PasswordHasher()
COOKIE = "amro_portal"
SESSION_SECONDS = 8 * 3600
MAX_FAILS = 5
LOCK_MINUTES = 15
SETUP_HOURS = 72


def _secret() -> bytes:
    env = os.environ.get("PORTAL_SECRET")
    if env:
        return env.encode()
    path = os.path.join(os.path.dirname(DB_PATH) or ".", "secret.key")
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(path, 0o600)
    with open(path) as f:
        return f.read().strip().encode()


SECRET = _secret()
_ser = URLSafeTimedSerializer(SECRET, salt="amro-portal-session")


def hash_pw(pw: str) -> str:
    return _ph.hash(pw)


def check_pw(h: str | None, pw: str) -> bool:
    if not h or not pw:
        return False
    try:
        return _ph.verify(h, pw)
    except Exception:
        return False


def password_problem(pw: str, confirm: str | None = None) -> str | None:
    if len(pw or "") < 10:
        return "Your password needs at least 10 characters."
    if confirm is not None and pw != confirm:
        return "The two passwords don't match."
    if pw.lower() in ("password123", "assuredmro1", "1234567890"):
        return "Please pick a less common password."
    return None


def valid_email(s: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", (s or "").strip()))


# ---------- lockout ----------
def is_locked(u) -> bool:
    return bool(u["locked_until"]) and datetime.fromisoformat(u["locked_until"]) > datetime.now(timezone.utc)


def record_fail(c, u):
    fails = u["failed_attempts"] + 1
    locked = None
    if fails >= MAX_FAILS:
        locked = (datetime.now(timezone.utc) + timedelta(minutes=LOCK_MINUTES)).replace(microsecond=0).isoformat()
        fails = 0
    c.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?", (fails, locked, u["id"]))


def record_success(c, u):
    c.execute("UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=? WHERE id=?",
              (datetime.now(timezone.utc).replace(microsecond=0).isoformat(), u["id"]))


# ---------- sessions ----------
def make_session(u) -> str:
    return _ser.dumps({"u": u["id"], "v": u["session_version"], "n": secrets.token_urlsafe(16)})


def read_session(token: str | None):
    if not token:
        return None
    try:
        return _ser.loads(token, max_age=SESSION_SECONDS)
    except (BadSignature, SignatureExpired):
        return None


def csrf_token(sess: dict | None) -> str:
    n = (sess or {}).get("n", "anon")
    return hmac.new(SECRET, f"csrf:{n}".encode(), hashlib.sha256).hexdigest()[:32]


def check_csrf(sess: dict | None, token: str | None) -> bool:
    return bool(token) and hmac.compare_digest(csrf_token(sess), token)


# ---------- one-time setup / reset links ----------
def new_link_token() -> tuple[str, str, str]:
    """Returns (token for the link, its hash to store, expiry)."""
    tok = secrets.token_urlsafe(32)
    exp = (datetime.now(timezone.utc) + timedelta(hours=SETUP_HOURS)).replace(microsecond=0).isoformat()
    return tok, token_hash(tok), exp


def token_hash(tok: str) -> str:
    return hashlib.sha256((tok or "").encode()).hexdigest()


def link_expired(exp: str | None) -> bool:
    return not exp or datetime.fromisoformat(exp) < datetime.now(timezone.utc)


def bootstrap_ok(code: str) -> bool:
    """First-admin setup: the code's SHA-256 is in PORTAL_BOOTSTRAP_SHA256. Only works while no admin exists."""
    expected = os.environ.get("PORTAL_BOOTSTRAP_SHA256", "").strip().lower()
    if not expected or not code:
        return False
    got = hashlib.sha256(re.sub(r"[\s-]", "", code).upper().encode()).hexdigest()
    return hmac.compare_digest(expected, got)
