"""Business logic for analysis runs: validate an upload, store it, queue the run, read it back.

This is the layer between the API endpoints and the repositories, storage and job runner.

`create` (the upload flow), in this order:
1. Parse and validate the options for the chosen mode, before touching the file.
2. Receive the upload into a temporary file, enforcing the size limit and hashing as it streams.
3. Check the detected file type is enabled (STORAGE_ALLOWED_FILE_TYPES). Dynamic runs currently
   accept Windows PE files only. A rejected file is deleted from the temporary folder.
4. Move the file into content-addressed storage, record the sample (deduplicated by SHA-256),
   create the run as queued, and hand it to the job runner. The call returns at once.

Reads and VM controls are scoped to runs that belong to the requesting user. A run owned by
someone else gives the same 404 as a run that does not exist, so ids cannot be probed.
`get` attaches the latest static result, dynamic result and report as separate fields.

Dynamic options are checked against the DYNAMIC_ limits here (enabled profile and the allowed
observation time range). The uploaded file name is sanitized before display and separately
sanitized again before being used as the guest copy's filename; file type comes from its contents.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from app.core.config import Settings
from app.core.errors import AppError
from app.engines.dynamic.engine import DynamicEngine
from app.engines.dynamic.vmware import VmwareError
from app.engines.reporting.engine import ReportingEngine
from app.engines.reporting.graph import build_evidence_graph
from app.jobs.runner import JobRunner
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.repositories.sample_repository import SampleRepository
from app.schemas.common import AnalysisMode, AnalysisStatus, FileType
from app.schemas.options import DynamicOptions, StaticOptions
from app.services.sample_storage_service import SampleStorage
from app.utils.filenames import safe_display_name


class AnalysisService:
    def __init__(
        self,
        settings: Settings,
        analyses: AnalysisRepository,
        samples: SampleRepository,
        results: ResultRepository,
        storage: SampleStorage,
        runner: JobRunner,
        dynamic_engine: DynamicEngine | None = None,
        reporting_engine: ReportingEngine | None = None,
        vm_state: DynamicVmRepository | None = None,
    ) -> None:
        self._settings = settings
        self._analyses = analyses
        self._samples = samples
        self._results = results
        self._storage = storage
        self._runner = runner
        self._dynamic_engine = dynamic_engine
        self._reporting = reporting_engine
        self._vm_state = vm_state

    # ------------------------------------------------------------------ options
    def parse_options(self, mode: AnalysisMode, raw: str | None) -> dict[str, Any]:
        try:
            payload = json.loads(raw) if raw else {}
            if not isinstance(payload, dict):
                raise ValueError("options must be a JSON object")
            if mode is AnalysisMode.STATIC:
                return StaticOptions(**payload).model_dump()
            parsed = DynamicOptions(**payload)
        except (ValueError, ValidationError) as exc:
            raise AppError("invalid_options", 422, str(exc).splitlines()[0][:300]) from None

        dyn = self._settings.dynamic
        if parsed.execution_profile not in dyn.profiles:
            raise AppError(
                "profile_unavailable", 422, f"Execution profile '{parsed.execution_profile}' is not enabled"
            )
        seconds = parsed.observation_seconds or dyn.observation_seconds_default
        if not dyn.observation_seconds_min <= seconds <= dyn.observation_seconds_max:
            raise AppError(
                "invalid_options",
                422,
                f"observation_seconds must be between {dyn.observation_seconds_min} and {dyn.observation_seconds_max}",
            )
        return {**parsed.model_dump(), "observation_seconds": seconds}

    # ------------------------------------------------------------------- create
    async def create(self, *, owner_id: str, mode: AnalysisMode, raw_options: str | None, upload) -> dict:
        options = self.parse_options(mode, raw_options)  # validate before touching the file

        received = await self._storage.receive(upload)
        try:
            ident = received.identification
            allowed = self._settings.storage.allowed_types
            if ident is None or ident.file_type.value.lower() not in allowed:
                label = ", ".join(sorted(t.upper() for t in allowed))
                raise AppError("unsupported_file_type", 415, f"Accepted file types: {label}")
            if mode is AnalysisMode.DYNAMIC and ident.file_type is not FileType.PE:
                raise AppError(
                    "unsupported_file_type", 415, "Dynamic analysis currently supports Windows PE files only"
                )
            path = self._storage.commit(received)
        except BaseException:
            self._storage.discard(received)
            raise

        sample = await self._samples.upsert(
            hashes=received.hashes, size=received.size, file_type=ident.file_type.value
        )
        analysis_id = str(uuid.uuid4())
        await self._analyses.create(
            {
                "analysis_id": analysis_id,
                "owner_id": owner_id,
                "sample_id": sample["sha256"],
                "mode": mode.value,
                "options": options,
                "original_filename": safe_display_name(getattr(upload, "filename", None)),
                "size": received.size,
                "file_type": ident.file_type.value,
                "hashes": received.hashes,
                "storage_path": str(path),
                "status": AnalysisStatus.QUEUED.value,
                "stage": "queued",
                "error": None,
                "created_at": datetime.now(UTC),
                "started_at": None,
                "completed_at": None,
            }
        )
        self._runner.submit(analysis_id)
        return {
            "analysis_id": analysis_id,
            "status": AnalysisStatus.QUEUED,
            "mode": mode,
            "sample_id": sample["sha256"],
        }

    # --------------------------------------------------------------------- read
    async def list(self, owner_id: str, limit: int) -> list[dict]:
        return await self._analyses.list_for_owner(owner_id, limit)

    async def get(self, analysis_id: str, owner_id: str) -> dict:
        doc = await self._analyses.get_for_owner(analysis_id, owner_id)
        if doc is None:  # 404 (not 403) so IDs of other users' runs aren't confirmable
            raise AppError("not_found", 404)
        static_result = await self._results.latest_static(analysis_id)
        dynamic_result = await self._results.latest_dynamic(analysis_id)
        report = await self._results.latest_report(analysis_id)
        doc["static_result"] = static_result
        doc["dynamic_result"] = dynamic_result
        doc["report"] = report
        doc["vm_inspection"], doc["vm_execution"], doc["vm_quarantined"] = await self._vm_summary(analysis_id)
        if report and report.get("graph"):
            doc["evidence_graph"] = report["graph"]
        elif static_result is not None or dynamic_result is not None:
            doc["evidence_graph"] = build_evidence_graph(
                sample_id=str(doc["sample_id"]),
                original_filename=doc.get("original_filename"),
                static_result=static_result,
                dynamic_result=dynamic_result,
            ).model_dump(by_alias=True, mode="json")
        else:
            doc["evidence_graph"] = None
        return doc

    async def _vm_summary(self, analysis_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None, bool]:
        """The live inspection/execution window for this run (if it owns one) and the VM-wide quarantine."""
        if self._vm_state is None:
            return None, None, False
        state = await self._vm_state.get()
        if not state:
            return None, None, False
        if state.get("state") == "quarantined":
            return None, None, True
        if state.get("analysis_id") != analysis_id or state.get("state") not in {
            "executing",
            "observing",
            "inspecting",
            "collecting",
            "cleaning",
        }:
            return None, None, False

        def _remaining(expires: datetime | None) -> int | None:
            if expires is None:
                return None
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            return max(0, int((expires - datetime.now(UTC)).total_seconds()))

        process_fields = {
            "process_state": state.get("execution_process_state"),
            "termination_attempted": state.get("execution_termination_attempted"),
            "termination_confirmed": state.get("execution_termination_confirmed"),
        }

        # `cleaning` only stays an execution-phase summary for legacy runs that never opened a
        # manual window. Once a window was opened, its persisted end fact is authoritative: the
        # summary keeps the ended window (zero countdown) visible during cleanup instead of
        # reviving a sample-execution countdown from `execution_expires_at`.
        if state.get("state") in {"executing", "observing"} or (
            state.get("state") == "cleaning"
            and state.get("execution_started_at") is not None
            and state.get("inspection_started_at") is None
        ):
            expires = state.get("execution_expires_at")
            return (
                None,
                {
                    "state": state["state"],
                    "vm_state": "running",
                    "cleanup_status": "pending",
                    "started_at": state.get("execution_started_at"),
                    "expires_at": expires,
                    "remaining_seconds": _remaining(expires),
                    "pid": state.get("execution_pid"),
                    "process_name": state.get("execution_process_name"),
                    "execution_status": state.get("execution_status") or "launching",
                    "process_running": state.get("execution_process_running"),
                    **process_fields,
                    "privilege_mode": state.get("execution_privilege_mode"),
                    "uac_status": state.get("execution_uac_status"),
                    "elevation_required": state.get("execution_elevation_required"),
                    "account_is_admin": state.get("execution_account_is_admin"),
                    "token_elevated": state.get("execution_token_elevated"),
                    "window_state": state.get("execution_window_state"),
                    "window_title": state.get("execution_window_title"),
                    "window_checked_at": state.get("execution_window_checked_at"),
                },
                False,
            )

        expires = state.get("inspection_expires_at")
        ended_at = state.get("inspection_ended_at")
        # The window is only open while the persisted state says so and no end fact exists.
        # Once finish/stop/expiry closes it, the countdown must report zero even while the final
        # export/import is still running.
        window_open = state.get("state") == "inspecting" and ended_at is None
        return (
            {
                "state": state["state"],
                "vm_state": "running",
                "cleanup_status": "pending",
                "started_at": state.get("inspection_started_at"),
                "expires_at": expires,
                "ended_at": ended_at,
                "ended_reason": state.get("inspection_end_reason"),
                "window_open": window_open,
                "remaining_seconds": _remaining(expires) if window_open else 0,
                "phase": state.get("inspection_phase") or "post_execution",
                # In the new flow the window is always post-execution, so the engine always
                # has the context needed to clean up. The legacy fields are kept so old UI
                # clients still render a consistent state.
                "execution_enabled": False,
                "auto_execute_after_inspection": False,
                "execution_status": state.get("execution_status"),
                "execution_pid": state.get("execution_pid"),
                "execution_process_name": state.get("execution_process_name"),
                "process_running": state.get("execution_process_running"),
                **process_fields,
                "privilege_mode": state.get("execution_privilege_mode"),
                "uac_status": state.get("execution_uac_status"),
                "elevation_required": state.get("execution_elevation_required"),
                "account_is_admin": state.get("execution_account_is_admin"),
                "token_elevated": state.get("execution_token_elevated"),
                "window_state": state.get("execution_window_state"),
                "window_title": state.get("execution_window_title"),
                "window_checked_at": state.get("execution_window_checked_at"),
            },
            None,
            False,
        )

    async def get_report(self, analysis_id: str, owner_id: str) -> dict:
        doc = await self._analyses.get_for_owner(analysis_id, owner_id)
        if doc is None:
            raise AppError("not_found", 404)
        report = await self._results.latest_report(analysis_id)
        if report is None:
            raise AppError(
                "report_not_ready",
                409,
                doc.get("error") or f"status={doc['status']} stage={doc['stage']}",
            )
        return report

    async def generate_report(self, analysis_id: str, owner_id: str) -> dict:
        doc = await self._analyses.get_for_owner(analysis_id, owner_id)
        if doc is None:
            raise AppError("not_found", 404)
        if doc["status"] != AnalysisStatus.COMPLETED.value:
            raise AppError("analysis_not_completed", 409, f"Cannot generate report while status={doc['status']}")
        if self._reporting is None:
            raise AppError("reporting_unavailable", 503, "Reporting engine is not available")
        report = await self._reporting.generate_for_analysis(doc)
        if report is None:
            raise AppError("no_results_for_report", 409, "No static or dynamic result exists for this analysis")
        return report

    async def stop_vm(self, analysis_id: str, owner_id: str) -> dict:
        analysis = await self._analyses.get_for_owner(analysis_id, owner_id)
        if analysis is None:
            raise AppError("not_found", 404)
        if analysis["mode"] != AnalysisMode.DYNAMIC.value:
            raise AppError("not_dynamic", 409, "Only a dynamic analysis uses the sandbox VM")
        if analysis["status"] in {AnalysisStatus.QUEUED.value, AnalysisStatus.RUNNING.value}:
            # An active inspection or controlled execution session is the running state where
            # stopping the VM is expected: the run task owns termination and cleanup.
            session_active = False
            if self._vm_state is not None:
                state = await self._vm_state.get()
                session_active = bool(
                    state
                    and state.get("analysis_id") == analysis_id
                    and state.get("state") in {"executing", "observing", "inspecting", "cleaning"}
                )
            if not session_active:
                raise AppError(
                    "analysis_in_progress", 409, "Wait for the dynamic run to finish before stopping the VM"
                )
        if self._dynamic_engine is None:
            raise AppError("dynamic_not_available", 503, "The dynamic VM controller is not available")

        try:
            stopped = await self._dynamic_engine.stop_vm()
        except VmwareError as exc:
            error = str(exc)
            if error.startswith("dynamic_vm_busy:"):
                raise AppError("vm_busy", 409, error) from None
            if error.startswith("vm_stop_not_configured:"):
                raise AppError("vm_stop_not_configured", 503, error) from None
            raise AppError("vm_stop_failed", 502, error) from None
        return {"status": "stopped" if stopped else "already_stopped"}

    async def finish_inspection(self, analysis_id: str, owner_id: str) -> dict:
        """End the post-execution manual inspection window and advance to final telemetry and cleanup."""
        analysis = await self._analyses.get_for_owner(analysis_id, owner_id)
        if analysis is None:
            raise AppError("not_found", 404)
        if analysis["mode"] != AnalysisMode.DYNAMIC.value:
            raise AppError("not_dynamic", 409, "Only a dynamic analysis uses the sandbox VM")
        if analysis["status"] not in {AnalysisStatus.QUEUED.value, AnalysisStatus.RUNNING.value}:
            raise AppError(
                "analysis_not_running", 409, "The dynamic run has already finished; there is nothing to finish"
            )
        state = await self._vm_state.get() if self._vm_state is not None else None
        if not (
            state
            and state.get("analysis_id") == analysis_id
            and state.get("state") == "inspecting"
        ):
            raise AppError(
                "not_inspecting", 409, "The run is not in a manual inspection window"
            )
        if self._dynamic_engine is None:
            raise AppError("dynamic_not_available", 503, "The dynamic VM controller is not available")

        try:
            await self._dynamic_engine.finish_inspection()
        except VmwareError as exc:
            error = str(exc)
            if error.startswith("dynamic_vm_busy:"):
                raise AppError("vm_busy", 409, error) from None
            raise AppError("vm_finish_unavailable", 409, error) from None
        return {"status": "finishing"}

    async def continue_vm(self, analysis_id: str, owner_id: str) -> dict:
        """Legacy alias kept for old UI clients. Delegates to finish_inspection."""
        return await self.finish_inspection(analysis_id, owner_id)
