"""Password hashing and session tokens: the only place these security primitives are used.

Passwords:
- `hash_password` / `verify_password` use bcrypt (12 rounds) with a random salt per password.
  The password is first hashed with SHA-256 and base64-encoded, because bcrypt only reads the
  first 72 bytes and would otherwise silently cut long passphrases.
- `verify_password` returns False (never raises) for a malformed stored hash.
- `DUMMY_HASH` is a throwaway hash. The login code checks against it when the account does not
  exist so that unknown and known accounts take the same time (this avoids revealing which
  usernames exist).

Session tokens:
- `create_access_token` makes a signed JWT (HS256) holding the user id, issue time, expiry and
  a random token id. The signing key is AUTH_SECRET_KEY and the lifetime is
  AUTH_ACCESS_TOKEN_MINUTES.
- `decode_access_token` returns the user id, or None for anything invalid, expired, unsigned
  or without the required `sub` and `exp` claims. Only the expected algorithm is accepted.

Used by `AuthService`. Passwords and tokens are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
import uuid

import bcrypt
import jwt

from app.core.config import AuthSettings

ALGORITHM = "HS256"


def _prehash(password: str) -> bytes:
    # bcrypt only reads 72 bytes; pre-hashing avoids silent truncation of long passphrases.
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(password), password_hash.encode("ascii"))
    except ValueError:
        return False


# Used to spend the same time on unknown accounts as on real ones.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def create_access_token(user_id: str, settings: AuthSettings) -> str:
    now = int(time.time())
    payload = {
        "sub": user_id,
        "iat": now,
        "exp": now + settings.access_token_minutes * 60,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def decode_access_token(token: str, settings: AuthSettings) -> str | None:
    """Return the user id, or None for any invalid/expired token."""
    try:
        payload = jwt.decode(
            token, settings.secret_key, algorithms=[ALGORITHM], options={"require": ["sub", "exp"]}
        )
    except jwt.PyJWTError:
        return None
    sub = payload.get("sub")
    return sub if isinstance(sub, str) else None
