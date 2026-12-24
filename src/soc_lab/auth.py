"""Local analyst password hashing, signed sessions and bearer token verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .config import Settings

PBKDF2_ITERATIONS = 210_000
SESSION_TTL_SECONDS = 8 * 3600
COOKIE_NAME = "soc_session"
CSRF_COOKIE_NAME = "soc_csrf"
CSRF_HEADER = "X-CSRF-Token"


@dataclass(frozen=True)
class Principal:
    username: str
    display_name: str
    role: str
    via: str  # "session" or "token"

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def hash_password(password: str) -> tuple[str, str]:
    """Return (hex pbkdf2 hash, hex salt) using PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or len(password) < 8 or len(password) > 256:
        raise ValueError("Password must be between 8 and 256 characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return digest.hex(), salt.hex()


def verify_password(password: str, stored_hash: str, salt_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(stored_hash)
    except ValueError:
        return False
    computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(computed, expected)


def _signing_key(settings: Settings) -> bytes:
    return hashlib.sha256(("soc-lab-session:" + settings.api_token).encode("utf-8")).digest()


def create_session(username: str, display_name: str, role: str, settings: Settings) -> tuple[str, str]:
    """Create (signed_session_token, csrf_token). Session is valid for SESSION_TTL_SECONDS."""
    csrf = secrets.token_hex(24)
    payload = {
        "u": username,
        "n": display_name,
        "r": role,
        "c": csrf,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
        "nonce": secrets.token_hex(8),
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
    mac = hmac.new(_signing_key(settings), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{mac}", csrf


def verify_session(token: str, settings: Settings) -> Principal | None:
    """Verify HMAC signature and expiry; return Principal or None."""
    if not token or "." not in token:
        return None
    encoded, mac = token.rsplit(".", 1)
    expected = hmac.new(_signing_key(settings), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected):
        return None
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return Principal(
            username=str(payload["u"]),
            display_name=str(payload["n"]),
            role=str(payload["r"]),
            via="session",
        )
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None


def session_csrf_token(token: str, settings: Settings) -> str | None:
    principal = verify_session(token, settings)
    if principal is None:
        return None
    # Re-derive csrf claim from the verified token body.
    encoded = token.rsplit(".", 1)[0]
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        payload: dict[str, Any] = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        return str(payload.get("c", ""))
    except (ValueError, UnicodeDecodeError):
        return None


def verify_bearer(header_value: str | None, settings: Settings) -> bool:
    if not header_value:
        return False
    token = header_value[7:].strip() if header_value.lower().startswith("bearer ") else header_value.strip()
    return bool(token) and hmac.compare_digest(token, settings.api_token)
