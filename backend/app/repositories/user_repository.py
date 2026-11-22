"""Persistence for user accounts."""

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
