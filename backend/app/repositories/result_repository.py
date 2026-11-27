"""Database access for stored results: static results, dynamic results and reports.

Each result is stored as its own document with a revision number, in separate collections
from the analysis run itself. Reprocessing a run adds a new revision and never overwrites an
older one (the database enforces this with a unique index on analysis id plus revision).

Methods:
- `insert_static`: saves a static result (called by the static engine). If the save fails the
  error propagates, so a run is never reported complete without a stored result.
- `latest_static`, `latest_dynamic`, `latest_report`: return the highest revision for a run, or
  None when there is none. The internal `_id` field is removed.

- `insert_dynamic`: saves a dynamic result (called by the dynamic engine), same rule as above.
Reports are only read here; their writer arrives in phase 4.
Used by the analysis service (to attach results to a run) and by the static engine.
"""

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

    async def insert_dynamic(self, doc: dict) -> None:
        """Adds a revision; never overwrites (unique analysis_id + result_revision)."""
        await self._dynamic.insert_one(doc)

    async def insert_report(self, doc: dict) -> None:
        """Adds a report revision; never overwrites (unique analysis_id + report_revision)."""
        await self._reports.insert_one(doc)

    async def next_report_revision(self, analysis_id: str) -> int:
        latest = await self.latest_report(analysis_id)
        return int(latest.get("report_revision", 0)) + 1 if latest else 1

    async def latest_static(self, analysis_id: str) -> dict | None:
        return await self._latest(self._static, analysis_id, "result_revision")

    async def latest_dynamic(self, analysis_id: str) -> dict | None:
        return await self._latest(self._dynamic, analysis_id, "result_revision")

    async def latest_report(self, analysis_id: str) -> dict | None:
        return await self._latest(self._reports, analysis_id, "report_revision")