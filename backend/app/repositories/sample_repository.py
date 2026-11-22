"""Persistence for uploaded samples, keyed by SHA-256."""

from __future__ import annotations

from datetime import UTC, datetime

from app.db import collections as c


class SampleRepository:
    """One document per unique byte sequence (SHA-256). Analyses reference it by sha256."""

    def __init__(self, db) -> None:
        self._col = db[c.SAMPLES]

    async def upsert(self, *, hashes: dict[str, str], size: int, file_type: str) -> dict:
        now = datetime.now(UTC)
        await self._col.update_one(
            {"sha256": hashes["sha256"]},
            {
                "$setOnInsert": {
                    "sha256": hashes["sha256"],
                    "md5": hashes["md5"],
                    "sha1": hashes["sha1"],
                    "size": size,
                    "file_type": file_type,
                    "first_seen_at": now,
                },
                "$set": {"last_seen_at": now},
                "$inc": {"submission_count": 1},
            },
            upsert=True,
        )
        return await self._col.find_one({"sha256": hashes["sha256"]}, {"_id": 0})
