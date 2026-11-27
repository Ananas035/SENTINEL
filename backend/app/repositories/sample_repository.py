"""Database access for uploaded samples (the `samples` collection), keyed by SHA-256.

One document per unique file content. If the same bytes are uploaded again, `upsert` does not
create a second document: it updates `last_seen_at` and adds one to `submission_count`, and
keeps the first-seen time, hashes, size and file type from the first upload. Each analysis run
then points to the sample by its sha256. The unique index on sha256 (see `db/indexes.py`)
guarantees no duplicates even with concurrent uploads.

This stores only metadata (hashes, size, type, counters). The file itself is saved on disk by
`SampleStorage`. Used by the analysis service.
"""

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
