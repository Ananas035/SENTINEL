"""Database access for the one sandbox VM's state (the `dynamic_vm_state` collection).

The dynamic engine already serialises runs in-process with a lock, but the VM's state must
survive a backend restart: a manual inspection window can be open when the process dies, and a
quarantine must keep blocking later runs until an operator recovers the VM. That state cannot
live only in memory, so it is stored here as a single document.

States:
- `idle`: nothing is open and the VM is not quarantined.
- `executing`: fail-closed preflight passed and the sample is being launched. While the launcher
  waits for a guest UAC decision, or after launch while the host waits for the sample's
  application window, this state stays `executing` and `execution_window_state` / `execution_uac_status`
  tell the UI which wait is active.
- `observing`: the launched sample is inside its bounded automated observation window.
- `inspecting`: automated execution finished and the single post-execution manual window is open.
- `collecting`: the manual window has ended (finish, stop, or expiry) and the engine is
  terminating the sample and running the final cumulative telemetry export/import. The window is
  closed; no finish/stop action is accepted while this state is visible.
- `cleaning`: the window ended and cleanup is running (also written before cleanup starts, so a
  crash during cleanup is detected on the next startup).
- `quarantined`: the VM must not be used for another run until the stop-VM action recovers it.

The document also keeps the analysis id and guest path so recovery knows which staged sample to
try to delete, and the launch/observation state so the UI can say whether the process exited or
was terminated. It never stores a host path or the guest password.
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
            inspection_phase="post_execution",
            inspection_started_at=started_at,
            inspection_expires_at=expires_at,
            inspection_ended_at=None,
            inspection_end_reason=None,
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
        """Open the post-execution inspection window without losing execution evidence."""
        await self._set(
            state="inspecting",
            analysis_id=analysis_id,
            guest_path=guest_path,
            inspection_phase="post_execution",
            inspection_started_at=started_at,
            inspection_expires_at=expires_at,
            inspection_ended_at=None,
            inspection_end_reason=None,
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
        privilege_mode: str | None = None,
    ) -> None:
        await self._set(
            state="executing",
            analysis_id=analysis_id,
            guest_path=guest_path,
            execution_started_at=started_at,
            execution_expires_at=expires_at,
            execution_pid=pid,
            execution_process_name=process_name,
            execution_status="launching",
            execution_process_state="launching",
            execution_termination_attempted=None,
            execution_termination_confirmed=None,
            execution_privilege_mode=privilege_mode,
            execution_uac_status="unknown",
            execution_elevation_required=None,
            execution_account_is_admin=None,
            execution_token_elevated=None,
            execution_window_state="not_checked",
            execution_window_title=None,
            execution_window_checked_at=None,
            cleanup_paths=list(cleanup_paths or []),
            inspection_phase=None,
            inspection_started_at=None,
            inspection_expires_at=None,
            quarantine_reason=None,
        )

    async def set_execution_process(
        self,
        analysis_id: str,
        pid: int | None,
        process_name: str | None,
        *,
        privilege_mode: str | None = None,
        uac_status: str | None = None,
        elevation_required: bool | None = None,
        account_is_admin: bool | None = None,
        token_elevated: bool | None = None,
    ) -> None:
        await self._set(
            analysis_id=analysis_id,
            execution_pid=pid,
            execution_process_name=process_name,
            execution_status="running",
            execution_process_state="running",
            execution_privilege_mode=privilege_mode,
            execution_uac_status=uac_status,
            execution_elevation_required=elevation_required,
            execution_account_is_admin=account_is_admin,
            execution_token_elevated=token_elevated,
        )

    async def set_execution_window_state(
        self,
        analysis_id: str,
        window_state: str,
        *,
        title: str | None = None,
        checked_at: datetime | None = None,
    ) -> None:
        """Publish whether the launched sample's interactive window is available yet."""
        fields: dict[str, Any] = {
            "analysis_id": analysis_id,
            "execution_window_state": window_state,
        }
        if title is not None:
            fields["execution_window_title"] = title
        if checked_at is not None:
            fields["execution_window_checked_at"] = checked_at
        await self._set(**fields)

    async def set_uac_state(
        self,
        analysis_id: str,
        uac_status: str,
        *,
        privilege_mode: str | None = None,
        elevation_required: bool | None = None,
        account_is_admin: bool | None = None,
        token_elevated: bool | None = None,
    ) -> None:
        """Publish a pending UAC prompt so the UI shows it while the launcher is blocked."""
        await self._set(
            analysis_id=analysis_id,
            execution_uac_status=uac_status,
            execution_privilege_mode=privilege_mode,
            execution_elevation_required=elevation_required,
            execution_account_is_admin=account_is_admin,
            execution_token_elevated=token_elevated,
        )

    async def mark_observing(self, analysis_id: str) -> None:
        await self._set(state="observing", analysis_id=analysis_id)

    async def set_execution_result(
        self,
        analysis_id: str,
        status: str,
        *,
        process_running_at_end: bool | None = None,
        process_state: str | None = None,
        termination_attempted: bool | None = None,
        termination_confirmed: bool | None = None,
    ) -> None:
        fields: dict[str, Any] = {
            "analysis_id": analysis_id,
            "execution_status": status,
            "execution_process_running": process_running_at_end,
        }
        if process_state is not None:
            fields["execution_process_state"] = process_state
        if termination_attempted is not None:
            fields["execution_termination_attempted"] = termination_attempted
        if termination_confirmed is not None:
            fields["execution_termination_confirmed"] = termination_confirmed
        await self._set(**fields)

    async def mark_collecting(
        self,
        analysis_id: str,
        *,
        ended_at: datetime,
        reason: str,
    ) -> None:
        """Close the manual window and publish the final telemetry/import phase.

        The window's expiry is kept for the result/UI history, but `state` and the persisted
        end fact make it impossible for a later summary to keep presenting an open countdown.
        """
        await self._set(
            state="collecting",
            analysis_id=analysis_id,
            inspection_ended_at=ended_at,
            inspection_end_reason=reason,
            quarantine_reason=None,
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
            inspection_ended_at=None,
            inspection_end_reason=None,
            execution_started_at=None,
            execution_expires_at=None,
            execution_pid=None,
            execution_process_name=None,
            execution_status=None,
            execution_process_state=None,
            execution_process_running=None,
            execution_termination_attempted=None,
            execution_termination_confirmed=None,
            execution_privilege_mode=None,
            execution_uac_status=None,
            execution_elevation_required=None,
            execution_account_is_admin=None,
            execution_token_elevated=None,
            execution_window_state=None,
            execution_window_title=None,
            execution_window_checked_at=None,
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
            "inspection_ended_at": None,
            "inspection_end_reason": None,
            "execution_started_at": None,
            "execution_expires_at": None,
            "execution_pid": None,
            "execution_process_name": None,
            "execution_status": None,
            "execution_process_state": None,
            "execution_process_running": None,
            "execution_termination_attempted": None,
            "execution_termination_confirmed": None,
            "execution_privilege_mode": None,
            "execution_uac_status": None,
            "execution_elevation_required": None,
            "execution_account_is_admin": None,
            "execution_token_elevated": None,
            "execution_window_state": None,
            "execution_window_title": None,
            "execution_window_checked_at": None,
        }
        if cleanup_paths is not None:
            fields["cleanup_paths"] = list(cleanup_paths)
        await self._set(**fields)

    async def clear_quarantine(self) -> None:
        await self.finish_inspection()
