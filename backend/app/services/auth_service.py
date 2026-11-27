"""Business logic for sign-up, sign-in and resolving a session token to a user.

- `register`: refuses when sign-up is disabled (AUTH_ALLOW_REGISTRATION) or the password is
  shorter than AUTH_MIN_PASSWORD_LENGTH, stores the user with a bcrypt hash, and returns the
  public user plus a session token. A duplicate email gives `email_taken`.
- `login`: looks the user up by email and always performs one password verification, using a
  dummy hash when the email is unknown, so response time does not reveal which emails have
  accounts. Wrong email and wrong password give the same `invalid_credentials` error.
- `user_from_token`: returns the public user for a valid, unexpired token, or None.

`public_user` keeps only the user id, name, email and role, so the password hash never leaves
this service. The cryptography itself lives in `app/core/security.py`; storage is in
`UserRepository`. Used by the auth endpoints and the `CurrentUser` dependency.
"""

from __future__ import annotations

from app.core.config import AuthSettings
from app.core.errors import AppError
from app.core.security import (
    DUMMY_HASH,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.repositories.user_repository import EmailTaken, UserRepository
from app.schemas.user import LoginIn, RegisterIn


def public_user(doc: dict) -> dict:
    return {k: doc[k] for k in ("user_id", "name", "email", "role")}


class AuthService:
    def __init__(self, users: UserRepository, settings: AuthSettings) -> None:
        self._users = users
        self._s = settings

    async def register(self, data: RegisterIn) -> tuple[dict, str]:
        if not self._s.allow_registration:
            raise AppError("registration_disabled", 403, "Sign-up is disabled on this server")
        if len(data.password) < self._s.min_password_length:
            raise AppError(
                "weak_password",
                422,
                f"Password must be at least {self._s.min_password_length} characters",
            )
        try:
            user = await self._users.create(
                name=data.name, email=data.email, password_hash=hash_password(data.password)
            )
        except EmailTaken:
            raise AppError("email_taken", 409, "An account with this email already exists") from None
        return public_user(user), create_access_token(user["user_id"], self._s)

    async def login(self, data: LoginIn) -> tuple[dict, str]:
        user = await self._users.get_by_email(data.email)
        # Always run one bcrypt verification so timing doesn't reveal which emails exist.
        valid = verify_password(data.password, user["password_hash"] if user else DUMMY_HASH)
        if not user or not valid:
            raise AppError("invalid_credentials", 401, "Incorrect email or password")
        return public_user(user), create_access_token(user["user_id"], self._s)

    async def user_from_token(self, token: str | None) -> dict | None:
        if not token:
            return None
        user_id = decode_access_token(token, self._s)
        if not user_id:
            return None
        user = await self._users.get_by_id(user_id)
        return public_user(user) if user else None
