"""Database access for user accounts (the `users` collection).

Stores a user id (random hex, separate from the database's own id), name, email, password hash,
role and creation time. It never sees a plain-text password: the caller passes in a bcrypt hash.

- `create`: inserts a user and raises `EmailTaken` if the email already exists. The check is
  done by the database's unique email index, so two simultaneous sign-ups cannot both succeed.
- `get_by_email`, `get_by_id`: return the stored document including the password hash, for the
  auth service. API responses use `UserOut`, which leaves the hash out.

Used by `AuthService`. Emails are expected to arrive already lower-cased and validated by the
request schemas.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from pymongo.errors import DuplicateKeyError

from app.db import collections as c

_PUBLIC = {"_id": 0}


class EmailTaken(Exception):
    pass


class UserRepository:
    def __init__(self, db) -> None:
        self._col = db[c.USERS]

    async def create(self, *, name: str, email: str, password_hash: str, role: str = "analyst") -> dict:
        doc = {
            "user_id": uuid.uuid4().hex,
            "name": name,
            "email": email,
            "password_hash": password_hash,
            "role": role,
            "created_at": datetime.now(UTC),
        }
        try:
            await self._col.insert_one(dict(doc))
        except DuplicateKeyError as exc:
            raise EmailTaken from exc
        return doc

    async def get_by_email(self, email: str) -> dict | None:
        return await self._col.find_one({"email": email}, _PUBLIC)

    async def get_by_id(self, user_id: str) -> dict | None:
        return await self._col.find_one({"user_id": user_id}, _PUBLIC)
