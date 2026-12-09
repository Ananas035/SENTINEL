"""Database access for the one sandbox VM's state (the `dynamic_vm_state` collection).

The dynamic engine already serialises runs in-process with a lock, but the VM's state must
survive a backend restart: a manual inspection window can be open when the process dies, and a
quarantine must keep blocking later runs until an operator recovers the VM. That state cannot
live only in memory, so it is stored here as a single document.

States:
- `idle`: nothing is open and the VM is not quarantined.
- `inspecting`: the sample is staged, the VM is running, and the inspection window is open.
- `cleaning`: the window ended and cleanup is running (also written before cleanup starts, so a
  crash during cleanup is detected on the next startup).
- `quarantined`: the VM must not be used for another run until the stop-VM action recovers it.

The document also keeps the analysis id and guest path so recovery knows which staged sample to
try to delete. It never stores a host path or the guest password.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.db import collections as c

_ID = "windows"


class DynamicVmRepository:
    def __init__(self, db) -> None:
        self._col = db[c.DYNAMIC_VM_STATE]

    async def get(self) -> dict[str, Any] | None:
        """The current VM state, or None when no state has been written yet."""
        doc = await self._col.find_one({"_id": _ID})
        if doc is not None:
            doc.pop("_id", None)
        return doc

    async def _set(self, **fields: Any) -> None:
        fields["updated_at"] = datetime.now(UTC)
        await self._col.update_one({"_id": _ID}, {"$set": fields}, upsert=True)

    async def begin_inspection(
        self,
        analysis_id: str,
        guest_path: str,
        started_at: datetime,
        expires_at: datetime,
    ) -> None:
        await self._set(
            state="inspecting",
            analysis_id=analysis_id,
            guest_path=guest_path,
            inspection_phase="pre_execution",
            inspection_started_at=started_at,
            inspection_expires_at=expires_at,
            execution_started_at=None,
            execution_expires_at=None,
            execution_pid=None,
            execution_process_name=None,
            cleanup_paths=None,
            quarantine_reason=None,
        )

    async def begin_post_execution_inspection(
        self,
        analysis_id: str,
        guest_path: str,
        started_at: datetime,
        expires_at: datetime,
        *,
        cleanup_paths: list[str] | None = None,
    ) -> None:
        """Open an optional inspection window after execution without losing execution evidence."""
        await self._set(
            state="inspecting",
            analysis_id=analysis_id,
            guest_path=guest_path,
            inspection_phase="post_execution",
            inspection_started_at=started_at,
            inspection_expires_at=expires_at,
            cleanup_paths=list(cleanup_paths or []),
            quarantine_reason=None,
        )

    async def begin_execution(
        self,
        analysis_id: str,
        guest_path: str,
        started_at: datetime,
        expires_at: datetime,
        *,
        pid: int | None = None,
        process_name: str | None = None,
        cleanup_paths: list[str] | None = None,
    ) -> None:
        await self._set(
            state="executing",
            analysis_id=analysis_id,
            guest_path=guest_path,
            execution_started_at=started_at,
            execution_expires_at=expires_at,
            execution_pid=pid,
            execution_process_name=process_name,
            cleanup_paths=list(cleanup_paths or []),
            inspection_phase=None,
            inspection_started_at=None,
            inspection_expires_at=None,
            quarantine_reason=None,
        )

    async def set_execution_process(self, analysis_id: str, pid: int | None, process_name: str | None) -> None:
        await self._set(
            analysis_id=analysis_id,
            execution_pid=pid,
            execution_process_name=process_name,
        )

    async def mark_cleaning(self, analysis_id: str) -> None:
        await self._set(state="cleaning", analysis_id=analysis_id)

    async def finish_inspection(self) -> None:
        await self._set(
            state="idle",
            analysis_id=None,
            guest_path=None,
            inspection_phase=None,
            inspection_started_at=None,
            inspection_expires_at=None,
            execution_started_at=None,
            execution_expires_at=None,
            execution_pid=None,
            execution_process_name=None,
            cleanup_paths=None,
            quarantine_reason=None,
        )

    async def quarantine(
        self,
        reason: str,
        guest_path: str | None = None,
        analysis_id: str | None = None,
        cleanup_paths: list[str] | None = None,
    ) -> None:
        fields: dict[str, Any] = {
            "state": "quarantined",
            "quarantine_reason": reason,
            "analysis_id": analysis_id,
            "guest_path": guest_path,
            "inspection_phase": None,
            "inspection_started_at": None,
            "inspection_expires_at": None,
            "execution_started_at": None,
            "execution_expires_at": None,
            "execution_pid": None,
            "execution_process_name": None,
        }
        if cleanup_paths is not None:
            fields["cleanup_paths"] = list(cleanup_paths)
        await self._set(**fields)

    async def clear_quarantine(self) -> None:
        await self.finish_inspection()
