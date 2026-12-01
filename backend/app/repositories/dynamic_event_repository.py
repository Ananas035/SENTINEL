"""Database access for normalized guest telemetry events (the `dynamic_events` collection).

Each document is one normalized event from the guest export (see engines/dynamic/telemetry.py):
its category, the stable `event_key`, the normalized fields, and the original raw record under
`raw`, so a later phase can re-read fields without collecting again. The unique
(`analysis_id`, `event_key`) index makes `store` idempotent: re-importing the same export adds
nothing and never overwrites the first record.

The collection is separate from `dynamic_results` so a result stays small and raw events can be
queried by a later report. It never stores a host path or the guest password.
"""

from __future__ import annotations

from typing import Any

from app.db import collections as c


class DynamicEventRepository:
    def __init__(self, db) -> None:
        self._col = db[c.DYNAMIC_EVENTS]

    async def store(self, analysis_id: str, events: list[dict[str, Any]]) -> int:
        """Upsert events for a run by `event_key`. Returns the number of new documents.

        Re-importing the same export is a no-op (the unique index and the filter both key on
        `event_key`). An event that is already stored is left untouched.
        """
        inserted = 0
        for event in events:
            key = event.get("event_key")
            if not key:
                continue
            result = await self._col.update_one(
                {"analysis_id": analysis_id, "event_key": key},
                {"$setOnInsert": {**event, "analysis_id": analysis_id}},
                upsert=True,
            )
            if getattr(result, "upserted_id", None) is not None:
                inserted += 1
        return inserted

    async def list_for_analysis(
        self, analysis_id: str, *, category: str | None = None, limit: int | None = None
    ) -> list[dict[str, Any]]:
        """Events for a run, newest first, with the internal `_id` removed."""
        query: dict[str, Any] = {"analysis_id": analysis_id}
        if category:
            query["category"] = category
        cursor = self._col.find(query, {"_id": 0}).sort("time", -1)
        if limit is not None:
            cursor = cursor.limit(limit)
        return await cursor.to_list(length=limit)

    async def count_for_analysis(self, analysis_id: str) -> int:
        return await self._col.count_documents({"analysis_id": analysis_id})
