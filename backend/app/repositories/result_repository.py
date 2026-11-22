"""Persistence for revisioned static and dynamic results."""

from __future__ import annotations

from app.db import collections as c


class ResultRepository:
    """Latest-revision lookups for static results, dynamic results and reports.

    Writers (phases 2-4) insert a new revision; nothing here overwrites.
    """

    def __init__(self, db) -> None:
        self._static = db[c.STATIC_RESULTS]
        self._dynamic = db[c.DYNAMIC_RESULTS]
        self._reports = db[c.REPORTS]

    @staticmethod
    async def _latest(col, analysis_id: str, revision_field: str) -> dict | None:
        cursor = col.find({"analysis_id": analysis_id}, {"_id": 0}).sort(revision_field, -1).limit(1)
        rows = await cursor.to_list(length=1)
        return rows[0] if rows else None

    async def insert_static(self, doc: dict) -> None:
        """Adds a revision; never overwrites (unique analysis_id + result_revision)."""
        await self._static.insert_one(doc)

    async def latest_static(self, analysis_id: str) -> dict | None:
        return await self._latest(self._static, analysis_id, "result_revision")

    async def latest_dynamic(self, analysis_id: str) -> dict | None:
        return await self._latest(self._dynamic, analysis_id, "result_revision")

    async def latest_report(self, analysis_id: str) -> dict | None:
        return await self._latest(self._reports, analysis_id, "report_revision")
