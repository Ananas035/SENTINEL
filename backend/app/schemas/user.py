"""Models for sign-up, sign-in and the user data returned by the API.

- `RegisterIn`: name (1 to 80 characters), email and password (at most 256 characters). The
  name is trimmed and must not be empty. The email is trimmed, lower-cased and checked for a
  basic valid shape and a length limit. The minimum password length comes from AUTH_ settings
  and is checked by the auth service.
- `LoginIn`: email (trimmed and lower-cased) and password.
- `UserOut`: what the API returns about a user: id, name, email and role. It has no password
  hash.

Request models reject unknown fields. Used by the auth endpoints and `AuthService`.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _normalize_email(value: str) -> str:
    value = value.strip().lower()
    local, _, domain = value.partition("@")
    if not local or "." not in domain or " " in value or len(value) > 254:
        raise ValueError("invalid email address")
    return value


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)
    email: str
    password: str = Field(max_length=256)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return _normalize_email(v)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name is required")
        return v


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str
    password: str = Field(max_length=256)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return v.strip().lower()


class UserOut(BaseModel):
    user_id: str
    name: str
    email: str
    role: str
