"""Database access for analysis runs (the `analyses` collection).

One document per run. This class creates runs, reads them, and moves them through their status
(queued, running, completed, failed) and their progress stage. It is the only code that reads
or writes this collection; services and the job pipeline call it instead of using MongoDB.

Main methods:
- `create`, `get_for_owner`, `list_for_owner`: used by the API side. These reads hide internal
  fields (`_id`, the stored file path and the owner id), and `get_for_owner` and
  `list_for_owner` filter by owner, so a user can never read another user's runs.
- `get_internal`: unfiltered read for the job pipeline, which needs the stored file path.
- `set_running`, `set_stage`, `set_completed`, `set_failed`: status changes. Error text is cut
  to 2000 characters.
- `fail_unfinished`: at startup, marks runs still queued or running as failed, because a run
  whose process died can never finish. This prevents runs that hang forever.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.db import collections as c
from app.schemas.common import AnalysisStatus

_HIDE = {"_id": 0, "storage_path": 0, "owner_id": 0}


class AnalysisRepository:
    def __init__(self, db) -> None:
        self._col = db[c.ANALYSES]

    async def create(self, doc: dict[str, Any]) -> None:
        await self._col.insert_one(dict(doc))

    async def get_for_owner(self, analysis_id: str, owner_id: str) -> dict | None:
        return await self._col.find_one({"analysis_id": analysis_id, "owner_id": owner_id}, _HIDE)

    async def get_internal(self, analysis_id: str) -> dict | None:
        """Unfiltered view for the job pipeline (includes owner and paths)."""
        return await self._col.find_one({"analysis_id": analysis_id}, {"_id": 0})

    async def list_for_owner(self, owner_id: str, limit: int) -> list[dict]:
        cursor = self._col.find({"owner_id": owner_id}, _HIDE).sort("created_at", -1).limit(limit)
        return await cursor.to_list(length=limit)

    async def set_running(self, analysis_id: str, stage: str) -> None:
        await self._col.update_one(
            {"analysis_id": analysis_id},
            {"$set": {"status": AnalysisStatus.RUNNING, "stage": stage, "started_at": datetime.now(UTC)}},
        )

    async def set_stage(self, analysis_id: str, stage: str) -> None:
        await self._col.update_one({"analysis_id": analysis_id}, {"$set": {"stage": stage}})

    async def set_failed(self, analysis_id: str, error: str, stage: str = "failed") -> None:
        await self._col.update_one(
            {"analysis_id": analysis_id},
            {
                "$set": {
                    "status": AnalysisStatus.FAILED,
                    "stage": stage,
                    "error": error[:2000],
                    "completed_at": datetime.now(UTC),
                }
            },
        )

    async def set_completed(self, analysis_id: str) -> None:
        await self._col.update_one(
            {"analysis_id": analysis_id},
            {
                "$set": {
                    "status": AnalysisStatus.COMPLETED,
                    "stage": "completed",
                    "error": None,
                    "completed_at": datetime.now(UTC),
                }
            },
        )

    async def fail_unfinished(self, reason: str) -> int:
        """Startup recovery: runs left queued/running by a dead process can never finish."""
        result = await self._col.update_many(
            {"status": {"$in": [AnalysisStatus.QUEUED, AnalysisStatus.RUNNING]}},
            {
                "$set": {
                    "status": AnalysisStatus.FAILED,
                    "stage": "failed",
                    "error": reason,
                    "completed_at": datetime.now(UTC),
                }
            },
        )
        return result.modified_count
