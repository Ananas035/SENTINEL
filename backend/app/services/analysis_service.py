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
        doc["vm_inspection"], doc["vm_quarantined"] = await self._vm_summary(analysis_id)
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

    async def _vm_summary(self, analysis_id: str) -> tuple[dict[str, Any] | None, bool]:
        """The live inspection window for this run (if it owns one) and the VM-wide quarantine."""
        if self._vm_state is None:
            return None, False
        state = await self._vm_state.get()
        if not state:
            return None, False
        if state.get("state") == "quarantined":
            return None, True
        if state.get("analysis_id") != analysis_id or state.get("state") not in {"inspecting", "cleaning"}:
            return None, False
        expires = state.get("inspection_expires_at")
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        remaining = max(0, int((expires - datetime.now(UTC)).total_seconds())) if expires else None
        return {
            "state": state["state"],
            "vm_state": "running",
            "cleanup_status": "pending",
            "started_at": state.get("inspection_started_at"),
            "expires_at": state.get("inspection_expires_at"),
            "remaining_seconds": remaining,
        }, False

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
            # The manual inspection window is the one running state where stopping the VM is
            # expected: the run task owns cleanup, and the engine coordinates with it.
            inspection_active = False
            if self._vm_state is not None:
                state = await self._vm_state.get()
                inspection_active = bool(
                    state
                    and state.get("analysis_id") == analysis_id
                    and state.get("state") in {"inspecting", "cleaning"}
                )
            if not inspection_active:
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

    async def get_vnc_status(self, analysis_id: str, owner_id: str) -> dict[str, Any]:
        """Safe VNC / Guacamole session status for an analysis (never exposes host/port/password)."""
        analysis = await self._analyses.get_for_owner(analysis_id, owner_id)
        if analysis is None:
            raise AppError("not_found", 404)
        if analysis["mode"] != AnalysisMode.DYNAMIC.value:
            raise AppError("not_dynamic", 409, "Only a dynamic analysis uses the sandbox VM")
        guac = self._settings.guacamole
        state = await self._vm_state.get() if self._vm_state is not None else None
        active = bool(
            guac.enabled
            and state
            and state.get("analysis_id") == analysis_id
            and state.get("state") == "inspecting"
        )
        return {
            "enabled": guac.enabled,
            "active": active,
            "state": state.get("state") if state and state.get("analysis_id") == analysis_id else "inactive",
            "read_only": guac.read_only,
            "clipboard_disabled": guac.disable_clipboard,
            "tunnel_path": f"/api/analyses/{analysis_id}/vnc/tunnel" if active else None,
        }
