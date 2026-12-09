"""DynamicEngine: prepares the Windows analysis VM and optionally executes samples under fail-closed gates.

Two modes controlled by `VMWARE_EXECUTION_ENABLED` (default False):

1. Safe preparation & manual inspection (`execution_enabled=False`, default):
   - Validates VMWARE_ settings, restores the clean snapshot, checks .vmx adapter isolation,
     starts the VM, waits for VMware Tools, stages `SENTINEL-sample<ext>`, and verifies its
     SHA-256 via host read-back.
   - Leaves the VM running for `VMWARE_INSPECTION_SECONDS` (default 600s) without executing the
     sample, optionally imports an existing Sysmon JSONL export, removes the sample, and powers
     the VM off. The operator may end the window early and continue, which (with execution
     disabled) still only advances to cleanup; execution never starts without being enabled.

2. Controlled automatic execution (`execution_enabled=True`):
   - Opens the same pre-execution manual inspection window first. At expiry the sample is
     removed without being executed unless `VMWARE_AUTO_EXECUTE_AFTER_INSPECTION=true`; the
     operator can also choose "finish inspection and continue", which is the only explicit
     manual action that proceeds to the preflight and then execution.
   - Runs fail-closed preflight checks before launching anything:
     * expected VM identity (.vmx displayName/UUID) and snapshot existence
     * snapshot was taken while powered off (VM is stopped immediately after revert)
     * .vmx network adapter check (no NAT/bridged/VMnet0/VMnet8)
     * VMware Tools and guest login readiness
     * host read-back AND guest-side sample SHA-256 verification
     * reviewed guest tooling/collector/launcher presence (and manifest hash check when present)
     * active guest-side network isolation probe (refuses if host or internet is reachable, or
       isolation cannot be verified)
     * cleanup/recovery persistence readiness
   - Starts/confirms the guest Sysmon collector baseline before launch.
   - Persists `executing` state in `dynamic_vm_state`, launches the verified `.exe` inside the
     guest via the fixed reviewed launcher (no shell-interpreted user input), monitors execution
     up to `observation_seconds` (bounded by DYNAMIC_ limits) or manual stop (`stop-vm`),
     terminates the guest process on timeout/manual stop and records termination confirmation.
   - Exports and imports Sysmon JSONL telemetry via `telemetry.py` and `DynamicEventRepository`.
   - Removes the staged sample and temporary guest artifacts, powers off the VM, and verifies
     cleanup. Quarantines the VM if any cleanup or termination state is uncertain.
   - Preserves honest verdict behavior (`inconclusive` until behavioral rules & network capture
     are implemented; missing/partial telemetry is always reported as coverage gaps).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.core.config import VmwareSettings
from app.engines.dynamic import telemetry
from app.engines.dynamic.vmware import (
    VmwareController,
    VmwareError,
    config_problems,
    guest_unreachable,
)
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_event_repository import DynamicEventRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.dynamic import (
    DynamicCleanup,
    DynamicCoverage,
    DynamicEnvironment,
    DynamicExecution,
    DynamicInspection,
    DynamicPreflight,
    DynamicPreflightCheck,
    DynamicResult,
    DynamicStep,
    DynamicTelemetry,
)
from app.utils.filenames import safe_display_name

log = logging.getLogger(__name__)

_WINDOWS_INVALID_FILENAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_MANIFEST_PATH = Path(__file__).resolve().parents[4] / "guest" / "windows" / "tools-manifest.json"


def _guest_sample_filename(analysis: dict) -> str:
    name = safe_display_name(analysis.get("original_filename"))
    name = _WINDOWS_INVALID_FILENAME.sub("_", name).strip().rstrip(". ")
    extension = Path(name).suffix
    basename = "SENTINEL-sample"
    return f"{basename}{extension[:255 - len(basename)]}"


def _load_manifest_hashes() -> dict[str, str]:
    """Return expected lowercase SHA-256 hashes of reviewed guest scripts from tools-manifest.json."""
    try:
        data = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    scripts = data.get("reviewed_scripts")
    if not isinstance(scripts, dict):
        return {}
    out: dict[str, str] = {}
    for key in ("export-sysmon.ps1", "launch-sample.ps1", "preflight-check.ps1"):
        entry = scripts.get(key)
        if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
            out[key] = entry["sha256"].strip().lower()
    return out


class DynamicEngine:
    def __init__(
        self,
        settings: VmwareSettings,
        results: ResultRepository,
        analyses: AnalysisRepository,
        vm_state: DynamicVmRepository,
        controller: VmwareController | None = None,
        events: DynamicEventRepository | None = None,
    ) -> None:
        self._s = settings
        self._results = results
        self._analyses = analyses
        self._vm_state = vm_state
        self._events = events
        self._vm = controller or VmwareController(settings)
        self._lock = asyncio.Lock()  # one run at a time uses the VM
        # Set while this process owns an active inspection or execution window. Persisted state
        # in vm_state is the source of truth for restarts and quarantine; these events coordinate
        # the stop/continue actions with the run task so only the run task ever performs cleanup.
        self._active_phase: str | None = None  # "inspecting" | "executing" | "cleaning"
        self._active_stop = asyncio.Event()
        self._active_continue = asyncio.Event()
        self._active_done = asyncio.Event()
        # "stopped" when cleanup succeeded, "failed" when it left the VM quarantined.
        self._active_outcome: str | None = None

    @property
    def execution_enabled(self) -> bool:
        """Whether this engine may execute a sample (settings are the single source of truth)."""
        return bool(self._s.execution_enabled)

    @property
    def auto_execute_after_inspection(self) -> bool:
        return bool(self._s.auto_execute_after_inspection)

    async def run(self, analysis: dict) -> None:
        analysis_id = analysis["analysis_id"]
        started = datetime.now(UTC)
        await self._analyses.set_stage(analysis_id, "dynamic_analysis")

        await self._analyses.set_stage(analysis_id, "vm_prepare")
        problems = config_problems(self._s)
        if problems:
            raise VmwareError("dynamic_not_configured: " + "; ".join(problems))
        sample = Path(analysis["storage_path"])
        if not sample.is_file():
            raise VmwareError("sample_missing: the stored sample file was not found")

        guest_filename = _guest_sample_filename(analysis)
        guest_path = f"{self._s.sample_dir}\\{guest_filename}"
        expected_sha256 = analysis["sample_id"]

        if self._s.execution_enabled and Path(guest_filename).suffix.lower() != ".exe":
            raise VmwareError(
                "execution_blocked: controlled automatic execution supports .exe PE binaries only"
            )

        steps: list[DynamicStep] = []
        inspection: DynamicInspection | None = None
        execution_record: DynamicExecution | None = None
        preflight_record: DynamicPreflight | None = None
        telemetry_bundle: telemetry.TelemetryBundle = telemetry.empty_bundle(
            telemetry.STATUS_NOT_CONFIGURED
        )
        cleanup_record = DynamicCleanup(status="not_cleaned")
        cleanup_status = "not_cleaned"
        vm_state = "unknown"

        preflight_report_path = f"{self._s.work_dir}\\preflight.json"
        collector_state_path = f"{self._s.work_dir}\\collector-state.json"
        execution_meta_path = f"{self._s.work_dir}\\execution.json"
        guest_cleanup_paths: list[str] = []
        if self._s.execution_enabled:
            guest_cleanup_paths = [
                preflight_report_path,
                collector_state_path,
                execution_meta_path,
            ]
            if (self._s.guest_telemetry_path or "").strip():
                guest_cleanup_paths.append(self._s.guest_telemetry_path.strip())

        async def step(stage: str, name: str, action, detail: str | None = None):
            await self._analyses.set_stage(analysis_id, stage)
            began = datetime.now(UTC)
            try:
                outcome = await action
            except VmwareError as exc:
                raise VmwareError(f"{name}: {exc}") from None
            steps.append(
                DynamicStep(
                    name=name,
                    started_at=began,
                    completed_at=datetime.now(UTC),
                    detail=outcome if isinstance(outcome, str) else detail,
                )
            )
            return outcome

        async def verify_hash() -> str:
            actual = await self._vm.hash_sample_in_guest(guest_path)
            if actual != expected_sha256:
                raise VmwareError(
                    "guest_hash_mismatch: the file in the VM does not match the uploaded sample "
                    f"(expected {expected_sha256[:12]}..., got {actual[:12]}...)"
                )
            return f"SHA-256 verified in the guest: {actual}"

        async with self._lock:
            await self._refuse_uncertain_vm()

            if self._s.execution_enabled:
                # Fail-closed identity & snapshot checks before touching the VM.
                try:
                    await step("vm_prepare", "verify_vm_identity", asyncio.to_thread(self._vm.verify_vm_identity))
                    await step("vm_prepare", "verify_snapshot_exists", self._vm.verify_snapshot_exists(), f"snapshot '{self._s.win_snapshot}' present")
                except VmwareError:
                    raise

            try:
                await step(
                    "reverting_snapshot", "restore_clean_snapshot", self._vm.revert_to_clean_snapshot(),
                    f"restored snapshot '{self._s.win_snapshot}'",
                )
            except VmwareError as exc:
                await self._quarantine(guest_path, f"the clean snapshot could not be restored ({exc})", analysis_id)
                raise VmwareError(f"{exc}; the VM is quarantined until the stop-VM action clears it") from None

            try:
                if self._s.execution_enabled and self._s.require_powered_off_snapshot:
                    await step(
                        "reverting_snapshot",
                        "verify_powered_off_snapshot",
                        self._ensure_snapshot_powered_off(),
                        "restored snapshot is powered off",
                    )
                await step("reverting_snapshot", "network_check", self._vm.ensure_network_isolated(), "adapter is not NAT or bridged")
                await step("starting_vm", "start_vm", self._vm.ensure_started())
                await step("waiting_for_tools", "wait_for_vmware_tools", self._vm.wait_for_tools(), "VMware Tools running")
                await step(
                    "staging_sample", "copy_sample_to_guest", self._vm.copy_sample_to_guest(sample, guest_path),
                    f"copied and verified at {guest_path}",
                )
                await step("staging_sample", "verify_sample_hash", verify_hash())
            except VmwareError:
                await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=guest_cleanup_paths)
                raise

            # Both modes always open the pre-execution inspection window after staging. What
            # happens when it closes depends only on an explicit operator action or an explicit
            # setting; expiry is never treated as consent to execute.
            self._active_stop = asyncio.Event()
            self._active_continue = asyncio.Event()
            self._active_done = asyncio.Event()
            self._active_outcome = None
            self._active_phase = "inspecting"
            executed = False
            launch_aborted = False
            post_inspection: DynamicInspection | None = None
            try:
                inspection, inspection_reason = await self._run_pre_execution_inspection(
                    analysis_id=analysis_id,
                    guest_path=guest_path,
                    inspection_seconds=self._s.inspection_seconds,
                    steps=steps,
                )
                should_execute = self._s.execution_enabled and inspection_reason in {
                    "manual_continue",
                    "auto_continue",
                }

                if should_execute:
                    try:
                        preflight_record = await self._run_execution_preflight(
                            analysis_id=analysis_id,
                            guest_path=guest_path,
                            expected_sha256=expected_sha256,
                            preflight_report_path=preflight_report_path,
                            steps=steps,
                        )
                    except VmwareError:
                        await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=guest_cleanup_paths)
                        raise
                    if self._active_stop.is_set():
                        # A stop that arrived during preflight must never be followed by a launch.
                        launch_aborted = True
                        should_execute = False

                if should_execute:
                    try:
                        await step(
                            "starting_collector",
                            "start_guest_collector",
                            self._start_guest_collector(collector_state_path),
                            "Sysmon collector baseline started",
                        )
                    except VmwareError:
                        await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=guest_cleanup_paths)
                        raise

                    observation_seconds = int(
                        (analysis.get("options") or {}).get("observation_seconds") or 120
                    )
                    (
                        post_inspection,
                        execution_record,
                        telemetry_bundle,
                        cleanup_record,
                        vm_state,
                    ) = await self._run_controlled_execution(
                        analysis_id=analysis_id,
                        guest_path=guest_path,
                        expected_sha256=expected_sha256,
                        observation_seconds=observation_seconds,
                        execution_meta_path=execution_meta_path,
                        collector_state_path=collector_state_path,
                        cleanup_paths=guest_cleanup_paths,
                        steps=steps,
                    )
                    executed = True
                else:
                    if not self._s.execution_enabled:
                        blocked_reason = (
                            "VMWARE_EXECUTION_ENABLED is false; sample execution is disabled"
                        )
                    elif launch_aborted:
                        blocked_reason = (
                            "the operator stopped the run during preflight, before the sample was launched"
                        )
                    elif inspection_reason == "expired":
                        blocked_reason = (
                            "the inspection window expired and VMWARE_AUTO_EXECUTE_AFTER_INSPECTION "
                            "is false; the sample was not executed"
                        )
                    elif inspection_reason == "manual_stop":
                        blocked_reason = "the operator stopped the inspection window before execution"
                    else:
                        blocked_reason = "the inspection window closed without an execution request"
                    if preflight_record is None:
                        preflight_record = DynamicPreflight(
                            status="not_run",
                            blocked_reason=blocked_reason,
                            isolation_verified=False,
                            checks=[],
                        )
                    execution_record = DynamicExecution(
                        status="not_executed",
                        stop_reason="not_executed",
                        guest_sample_path=guest_path,
                        note=f"Sample staged and verified but not executed: {blocked_reason}.",
                    )
                    telemetry_bundle, cleanup_record, vm_state = await self._finish_inspection(
                        analysis_id=analysis_id,
                        guest_path=guest_path,
                        cleanup_paths=guest_cleanup_paths if self._s.execution_enabled else [],
                        steps=steps,
                    )
                cleanup_status = cleanup_record.status
            finally:
                self._active_phase = None
                self._active_done.set()

        assert inspection is not None
        if not executed:
            ended = inspection.ended_reason
            if not self._s.execution_enabled:
                opening = (
                    f"The sample was copied into the VM, verified, and made available for a "
                    f"{inspection.planned_seconds}s manual inspection window without being executed "
                    "because execution is disabled"
                )
            elif inspection_reason == "expired":
                opening = (
                    f"The sample was copied into the VM and verified and the {inspection.planned_seconds}s "
                    "manual inspection window expired without an execution request "
                    "(VMWARE_AUTO_EXECUTE_AFTER_INSPECTION is false)"
                )
            elif inspection_reason == "manual_stop" or ended == "manual_stop" or launch_aborted:
                opening = (
                    f"The sample was copied into the VM and verified, and the {inspection.planned_seconds}s "
                    "manual inspection window was stopped by the operator before the sample was executed"
                )
            else:
                opening = (
                    f"The sample was copied into the VM and verified, and the {inspection.planned_seconds}s "
                    "manual inspection window closed without a request to execute"
                )
            if cleanup_status == "clean":
                reason = opening + "; the sample was then removed and the VM powered off."
            else:
                reason = (
                    opening
                    + "; cleanup did not complete, so the VM is quarantined and the sample may still be present."
                )
            stop_reason = "not_executed"
            processing_status = "not_applicable"
            sample_executed = False
        else:
            assert execution_record is not None
            stop_reason = execution_record.stop_reason
            t_status = telemetry_bundle.summary.get("status")
            processing_status = "complete" if t_status == telemetry.STATUS_COLLECTED else "partial"
            sample_executed = execution_record.status != "failed"
            term_note = (
                "Guest process termination was confirmed."
                if execution_record.termination_confirmed is True
                else "Guest process termination was NOT confirmed before shutdown."
                if execution_record.termination_attempted and execution_record.termination_confirmed is False
                else ""
            )
            cleanup_note = (
                "The staged sample and temporary collector artifacts were removed and the VM was powered off."
                if cleanup_status == "clean"
                else "Cleanup did not complete cleanly or state was uncertain, so the VM is quarantined."
            )
            reason = (
                f"The sample was verified and launched inside the isolated guest "
                f"(status={execution_record.status}, stop_reason={stop_reason}). "
                f"{term_note} {cleanup_note} Verdict remains inconclusive until behavioral rules and "
                "network capture gates are implemented."
            ).strip()

        sources, gaps = telemetry.coverage_entries(
            telemetry_bundle.summary, sample_executed=sample_executed
        )
        limitations = [
            {
                "name": "guest_copy",
                "text": "the SHA-256 of the copy read back from the guest was compared with the uploaded sample before any execution",
            },
            {
                "name": "network_check",
                "text": (
                    "the .vmx adapter and active guest-side isolation probes passed before launch"
                    if self._s.execution_enabled and preflight_record and preflight_record.isolation_verified
                    else "only the adapter type in the .vmx file was checked; it does not prove the VM is isolated"
                ),
            },
            {
                "name": "execution" if executed else "inspection_window",
                "text": (
                    "the sample was launched inside the guest under a bounded timeout; behavioral rule scoring and packet capture are not implemented yet"
                    if executed
                    else "the sample was made available on the guest desktop for manual inspection but was not executed by Sentinel; any imported events come from the collector's export, not from a launch performed here"
                ),
            },
            {
                "name": "telemetry",
                "text": "events are imported from the reviewed collector's Sysmon JSONL export; missing or empty exports are reported as coverage gaps, never as silence",
            },
            {
                "name": "cleanup",
                "text": "staged file deletion and VM power-off were verified; this does not prove the snapshot disk was untouched without reverting on the next run",
            },
        ]

        result = DynamicResult(
            analysis_id=analysis_id,
            sample_sha256=analysis["sample_id"],
            verdict_reasons=[reason],
            stop_reason=stop_reason,
            processing_status=processing_status,
            cleanup_status=cleanup_status,
            preflight=preflight_record,
            execution=execution_record,
            cleanup=cleanup_record,
            inspection=inspection,
            post_execution_inspection=post_inspection,
            telemetry=DynamicTelemetry(**telemetry_bundle.summary),
            environment=DynamicEnvironment(
                vm_name=Path(self._s.win_vmx_path).stem,
                snapshot=self._s.win_snapshot,
                guest_sample_path=guest_path,
                vm_state=vm_state,
            ),
            steps=steps,
            process_tree=telemetry_bundle.process_tree,
            network_analysis=telemetry_bundle.network_analysis,
            artifacts=telemetry_bundle.artifacts,
            coverage=DynamicCoverage(
                sources=sources,
                gaps=gaps,
                limitations=limitations,
            ),
            started_at=started,
            completed_at=datetime.now(UTC),
        )
        await self._results.insert_dynamic(result.model_dump())
        await self._analyses.set_stage(analysis_id, "dynamic_complete")
        log.info(
            "dynamic_run_finished",
            extra={
                "analysis_id": analysis_id,
                "sample_id": analysis["sample_id"],
                "execution_enabled": self._s.execution_enabled,
                "stop_reason": stop_reason,
                "cleanup_status": cleanup_status,
                "telemetry_status": telemetry_bundle.summary["status"],
            },
        )

    # ------------------------------------------------------------------ preflight helpers
    async def _ensure_snapshot_powered_off(self) -> str:
        if await self._vm.is_running():
            raise VmwareError(
                "preflight_blocked: snapshot_not_powered_off: clean snapshot restored already running; "
                "retake the snapshot while the VM is powered off"
            )
        return "restored snapshot is powered off"

    async def _run_execution_preflight(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        expected_sha256: str,
        preflight_report_path: str,
        steps: list[DynamicStep],
    ) -> DynamicPreflight:
        await self._analyses.set_stage(analysis_id, "execution_preflight")
        began = datetime.now(UTC)

        # Confirm reviewed guest scripts exist and match the pinned repository hashes before
        # invoking them. The bytes are copied to the host and hashed there, so a modified or
        # unexpected script cannot vouch for itself.
        manifest_hashes = _load_manifest_hashes()
        if not manifest_hashes:
            raise VmwareError(
                "preflight_blocked: guest_tooling_manifest_unavailable: "
                "guest/windows/tools-manifest.json could not be read"
            )
        for label, script_path, script_key in (
            ("preflight_script", self._s.preflight_script_path, "preflight-check.ps1"),
            ("collector_script", self._s.collector_script_path, "export-sysmon.ps1"),
            ("launcher_script", self._s.launcher_script_path, "launch-sample.ps1"),
        ):
            if not await self._vm.guest_file_exists(script_path):
                raise VmwareError(
                    f"preflight_blocked: guest_tooling_missing: {label} was not found in the guest"
                )
            expected_script_hash = manifest_hashes.get(script_key)
            if not expected_script_hash:
                raise VmwareError(
                    f"preflight_blocked: guest_tooling_manifest_incomplete: {script_key} has no pinned hash"
                )
            try:
                actual_script_hash = await self._vm.hash_guest_file(script_path)
            except VmwareError as exc:
                raise VmwareError(
                    f"preflight_blocked: guest_tooling_unreadable: {label} could not be read ({exc})"
                ) from None
            if actual_script_hash != expected_script_hash:
                raise VmwareError(
                    f"preflight_blocked: guest_script_hash_mismatch: {script_key} does not match tools-manifest.json"
                )

        args = [
            "-ReportPath", preflight_report_path,
            "-SamplePath", guest_path,
            "-ExpectedSha256", expected_sha256,
            "-CollectorScriptPath", self._s.collector_script_path,
            "-LauncherScriptPath", self._s.launcher_script_path,
            "-TelemetryPath", self._s.guest_telemetry_path,
        ]
        if self._s.host_isolation_probe_targets:
            args.extend(["-HostProbeTargets", self._s.host_isolation_probe_targets])
        if self._s.require_non_admin_guest:
            args.append("-RequireNonAdmin")

        try:
            await self._vm.run_guest_powershell(self._s.preflight_script_path, *args)
            report = await self._vm.read_guest_json(preflight_report_path)
        except VmwareError as exc:
            raise VmwareError(f"preflight_blocked: isolation_or_readiness_unverified: {exc}") from None

        checks_raw = report.get("checks") or []
        checks: list[DynamicPreflightCheck] = []
        for item in checks_raw:
            if isinstance(item, dict) and item.get("name"):
                status = str(item.get("status", "failed")).lower()
                if status not in {"passed", "failed", "blocked", "skipped"}:
                    status = "failed"
                checks.append(
                    DynamicPreflightCheck(
                        name=str(item["name"]),
                        status=status,  # type: ignore[arg-type]
                        detail=str(item["detail"]) if item.get("detail") is not None else None,
                    )
                )

        reasons: list[str] = [str(r) for r in (report.get("reasons") or []) if r]

        # Keep the report's self-reported collector/launcher hashes as a second, redundant check.
        for field_name, script_key in (
            ("collector_sha256", "export-sysmon.ps1"),
            ("launcher_sha256", "launch-sample.ps1"),
        ):
            reported_hash = report.get(field_name)
            expected_script_hash = manifest_hashes.get(script_key)
            if reported_hash and expected_script_hash:
                if str(reported_hash).strip().lower() != expected_script_hash:
                    reasons.append(f"{script_key}_hash_mismatch")
                    checks.append(
                        DynamicPreflightCheck(
                            name=f"{script_key}_integrity",
                            status="failed",
                            detail="guest script SHA-256 does not match tools-manifest.json",
                        )
                    )
                else:
                    checks.append(
                        DynamicPreflightCheck(
                            name=f"{script_key}_integrity",
                            status="passed",
                            detail="matches tools-manifest.json",
                        )
                    )

        isolation_verified = (
            report.get("isolation_verified") is True
            and report.get("internet_reachable") is False
            and report.get("host_reachable") is False
        )
        if not isolation_verified and "isolation_unverified" not in reasons and "internet_reachable" not in reasons and "host_reachable" not in reasons:
            reasons.append("isolation_unverified")

        if str(report.get("sample_sha256") or "").lower() != expected_sha256.lower():
            if "guest_sample_hash_mismatch" not in reasons:
                reasons.append("guest_sample_hash_mismatch")

        for flag, code in (
            ("sysmon_ready", "sysmon_not_ready"),
            ("collector_ready", "collector_not_ready"),
            ("launcher_ready", "launcher_not_ready"),
            ("cleanup_ready", "cleanup_not_ready"),
        ):
            if report.get(flag) is not True and code not in reasons:
                reasons.append(code)

        if report.get("passed") is not True or reasons:
            detail = "; ".join(reasons) if reasons else "preflight checks did not pass"
            if report.get("internet_reachable") is True:
                detail = f"guest can reach the internet ({detail})"
            elif report.get("host_reachable") is True:
                detail = f"guest can reach the host ({detail})"
            raise VmwareError(f"preflight_blocked: {detail}")

        steps.append(
            DynamicStep(
                name="execution_preflight",
                started_at=began,
                completed_at=datetime.now(UTC),
                detail="all fail-closed preflight and guest network isolation checks passed",
            )
        )
        return DynamicPreflight(
            status="passed",
            checked_at=datetime.now(UTC),
            blocked_reason=None,
            isolation_verified=True,
            checks=checks,
        )

    async def _start_guest_collector(self, collector_state_path: str) -> str:
        output = await self._vm.run_guest_powershell(
            self._s.collector_script_path,
            "-Mode",
            "Start",
            "-StatePath",
            collector_state_path,
            "-OutputPath",
            self._s.guest_telemetry_path,
        )
        # Confirm the baseline was persisted, not merely that the command returned.
        try:
            state = await self._vm.read_guest_json(collector_state_path)
        except VmwareError as exc:
            raise VmwareError(f"collector_start_unconfirmed: {exc}") from None
        since_utc = state.get("since_utc")
        if not isinstance(since_utc, str) or not since_utc.strip():
            raise VmwareError(
                "collector_start_unconfirmed: the collector state has no event baseline timestamp"
            )
        return f"collector baseline confirmed at {since_utc} ({output.strip() or 'started'})"

    # ------------------------------------------------------------------ inspection & cleanup
    _WINDOW_REASON_DETAIL = {
        "expired": "ended at expiry",
        "manual_stop": "stopped by the operator",
        "manual_continue": "continued by the operator",
        "auto_continue": "ended at expiry with automatic execution enabled",
    }

    async def _run_pre_execution_inspection(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        inspection_seconds: int,
        steps: list[DynamicStep],
    ) -> tuple[DynamicInspection, str]:
        """Open the manual inspection window and wait for expiry, stop, or continue."""
        inspection_started = datetime.now(UTC)
        inspection_expires = inspection_started + timedelta(seconds=inspection_seconds)
        self._active_phase = "inspecting"
        try:
            await self._vm_state.begin_inspection(
                analysis_id, guest_path, inspection_started, inspection_expires
            )
        except Exception as exc:  # noqa: BLE001 - without a record a restart cannot recover safely
            await self._emergency_cleanup(guest_path, analysis_id)
            raise VmwareError(
                f"inspection_window: could not persist the inspection state ({exc})"
            ) from None
        try:
            await self._analyses.set_stage(analysis_id, "inspection_window")
            end_reason = await self._wait_for_window(
                inspection_expires,
                auto_continue=(
                    self._s.execution_enabled and self._s.auto_execute_after_inspection
                ),
            )
            inspection_ended = datetime.now(UTC)
            steps.append(
                DynamicStep(
                    name="inspection_window",
                    started_at=inspection_started,
                    completed_at=inspection_ended,
                    detail=(
                        f"{inspection_seconds}s manual inspection window; "
                        f"{self._WINDOW_REASON_DETAIL[end_reason]}; "
                        "the sample was not executed during the window"
                    ),
                )
            )
            return (
                DynamicInspection(
                    started_at=inspection_started,
                    expires_at=inspection_expires,
                    ended_at=inspection_ended,
                    planned_seconds=inspection_seconds,
                    ended_early=end_reason in {"manual_stop", "manual_continue"},
                    ended_reason=end_reason,  # type: ignore[arg-type]
                    phase="pre_execution",
                ),
                end_reason,
            )
        except Exception:
            await self._emergency_cleanup(guest_path, analysis_id)
            raise

    async def _finish_inspection(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        cleanup_paths: list[str],
        steps: list[DynamicStep],
    ) -> tuple[telemetry.TelemetryBundle, DynamicCleanup, str]:
        """Import any collector export, then remove the sample and power the VM off."""
        telemetry_bundle, telemetry_step = await self._collect_telemetry(analysis_id)
        if telemetry_step is not None:
            steps.append(telemetry_step)
        self._active_phase = "cleaning"
        await self._vm_state.mark_cleaning(analysis_id)
        await self._analyses.set_stage(analysis_id, "cleaning_up")
        cleanup_began = datetime.now(UTC)
        try:
            cleanup_record, vm_state = await self._cleanup(
                guest_path, analysis_id, cleanup_paths=cleanup_paths
            )
        except Exception as exc:  # noqa: BLE001 - never leave a failed cleanup unquarantined
            await self._quarantine(
                guest_path, f"cleanup failed unexpectedly ({exc})", analysis_id, cleanup_paths=cleanup_paths
            )
            cleanup_record = DynamicCleanup(
                status="cleanup_failed",
                quarantined=True,
                detail=f"cleanup failed unexpectedly ({exc})",
            )
            vm_state = "unknown"
        if cleanup_record.status == "clean":
            steps.append(
                DynamicStep(
                    name="cleanup",
                    started_at=cleanup_began,
                    completed_at=datetime.now(UTC),
                    detail="removed the staged sample and powered the VM off",
                )
            )
        return telemetry_bundle, cleanup_record, vm_state

    # ------------------------------------------------------------------ controlled execution
    async def _run_controlled_execution(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        expected_sha256: str,
        observation_seconds: int,
        execution_meta_path: str,
        collector_state_path: str,
        cleanup_paths: list[str],
        steps: list[DynamicStep],
    ) -> tuple[DynamicInspection | None, DynamicExecution, telemetry.TelemetryBundle, DynamicCleanup, str]:
        exec_started = datetime.now(UTC)
        exec_expires = exec_started + timedelta(seconds=observation_seconds)
        # The stop/continue events belong to the whole session (inspection, preflight, execution,
        # cleanup); they are created once in run() so a stop during inspection is never lost.
        self._active_phase = "executing"

        try:
            await self._vm_state.begin_execution(
                analysis_id,
                guest_path,
                exec_started,
                exec_expires,
                cleanup_paths=cleanup_paths,
            )
        except Exception as exc:  # noqa: BLE001
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise VmwareError(
                f"executing_sample: could not persist the active execution state ({exc})"
            ) from None

        pid: int | None = None
        process_name: str | None = None
        launch_method = "powershell_start_process"
        launched_at: datetime | None = None
        termination_attempted = False
        termination_confirmed: bool | None = None
        stop_reason = "launch_failed"
        exec_status = "failed"
        exec_note: str | None = None

        try:
            await self._analyses.set_stage(analysis_id, "executing_sample")
            try:
                await self._vm.run_guest_powershell(
                    self._s.launcher_script_path,
                    "-SamplePath",
                    guest_path,
                    "-ExpectedSha256",
                    expected_sha256,
                    "-ExecutionMetaPath",
                    execution_meta_path,
                )
                meta = await self._vm.read_guest_json(execution_meta_path)
            except VmwareError as exc:
                await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
                raise VmwareError(f"executing_sample: sample launch failed ({exc})") from None

            raw_pid = meta.get("pid")
            try:
                pid = int(raw_pid) if raw_pid is not None else None
            except (TypeError, ValueError):
                pid = None
            if pid is None or pid <= 0:
                await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
                raise VmwareError("executing_sample: launcher did not return a valid guest process PID")

            process_name = str(meta.get("process_name") or Path(guest_path).stem)
            launch_method = str(meta.get("launch_method") or launch_method)
            launched_at_raw = meta.get("launched_at_utc")
            if isinstance(launched_at_raw, str):
                try:
                    launched_at = datetime.fromisoformat(launched_at_raw.replace("Z", "+00:00"))
                except ValueError:
                    launched_at = exec_started
            else:
                launched_at = exec_started

            await self._vm_state.set_execution_process(analysis_id, pid, process_name)

            # Monitor up to observation_seconds or manual stop.
            stop_reason, exited_early = await self._monitor_guest_process(pid, exec_expires)
            if exited_early:
                exec_status = "exited"
                termination_confirmed = True
            else:
                # Confirm whether PID is still alive; terminate if running.
                still_running = await self._is_guest_pid_running(pid)
                if still_running is True:
                    termination_attempted = True
                    try:
                        await self._vm.kill_guest_process(pid)
                    except VmwareError as exc:
                        exec_note = f"killProcessInGuest failed ({exc})"
                    after = await self._is_guest_pid_running(pid)
                    termination_confirmed = after is False
                    if not termination_confirmed and not exec_note:
                        exec_note = "guest process was still visible or unconfirmed after killProcessInGuest"
                elif still_running is False:
                    termination_confirmed = True
                else:
                    termination_attempted = True
                    termination_confirmed = False
                    exec_note = "guest process state could not be confirmed via listProcessesInGuest"
                exec_status = "stopped" if stop_reason == "manual_stop" else "timed_out"

            exec_ended = datetime.now(UTC)
            steps.append(
                DynamicStep(
                    name="execute_sample",
                    started_at=launched_at,
                    completed_at=exec_ended,
                    detail=(
                        f"launched PID {pid} ({process_name}); status={exec_status}; "
                        f"stop_reason={stop_reason}; termination_confirmed={termination_confirmed}"
                    ),
                )
            )

            # Export Sysmon events before cleanup while VM and guest tools are up.
            await self._analyses.set_stage(analysis_id, "collecting_telemetry")
            export_began = datetime.now(UTC)
            export_note: str | None = None
            try:
                export_out = await self._vm.run_guest_powershell(
                    self._s.collector_script_path,
                    "-Mode",
                    "Export",
                    "-StatePath",
                    collector_state_path,
                    "-OutputPath",
                    self._s.guest_telemetry_path,
                    "-MaxEvents",
                    str(self._s.telemetry_max_events),
                )
                steps.append(
                    DynamicStep(
                        name="export_guest_telemetry",
                        started_at=export_began,
                        completed_at=datetime.now(UTC),
                        detail=export_out or "guest Sysmon export completed",
                    )
                )
            except VmwareError as exc:
                export_note = f"guest Sysmon export command failed ({exc})"
                steps.append(
                    DynamicStep(
                        name="export_guest_telemetry",
                        started_at=export_began,
                        completed_at=datetime.now(UTC),
                        detail=export_note,
                    )
                )

            telemetry_bundle, telemetry_step = await self._collect_telemetry(
                analysis_id, fallback_note=export_note
            )
            if telemetry_step is not None:
                steps.append(telemetry_step)

            post_inspection: DynamicInspection | None = None
            if self._s.post_execution_inspection_seconds > 0:
                post_started = datetime.now(UTC)
                post_expires = post_started + timedelta(seconds=self._s.post_execution_inspection_seconds)
                self._active_phase = "inspecting"
                await self._vm_state.begin_post_execution_inspection(
                    analysis_id,
                    guest_path,
                    post_started,
                    post_expires,
                    cleanup_paths=cleanup_paths,
                )
                await self._analyses.set_stage(analysis_id, "inspection_window")
                post_end_reason = await self._wait_for_window(post_expires)
                post_ended = datetime.now(UTC)
                post_inspection = DynamicInspection(
                    started_at=post_started,
                    expires_at=post_expires,
                    ended_at=post_ended,
                    planned_seconds=self._s.post_execution_inspection_seconds,
                    ended_early=post_end_reason in {"manual_stop", "manual_continue"},
                    ended_reason=post_end_reason,  # type: ignore[arg-type]
                    phase="post_execution",
                )
                steps.append(
                    DynamicStep(
                        name="post_execution_inspection_window",
                        started_at=post_started,
                        completed_at=post_ended,
                        detail=(
                            f"{self._s.post_execution_inspection_seconds}s post-execution inspection window; "
                            f"{self._WINDOW_REASON_DETAIL[post_end_reason]}"
                        ),
                    )
                )

            self._active_phase = "cleaning"
            await self._vm_state.mark_cleaning(analysis_id)
            await self._analyses.set_stage(analysis_id, "cleaning_up")
            cleanup_began = datetime.now(UTC)
            try:
                cleanup_record, vm_state = await self._cleanup(
                    guest_path,
                    analysis_id,
                    cleanup_paths=cleanup_paths,
                    uncertain_reason=(
                        "guest process termination could not be confirmed before cleanup"
                        if termination_confirmed is False
                        else None
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                await self._quarantine(
                    guest_path, f"cleanup failed unexpectedly ({exc})", analysis_id, cleanup_paths=cleanup_paths
                )
                cleanup_record = DynamicCleanup(
                    status="cleanup_failed",
                    quarantined=True,
                    detail=f"cleanup failed unexpectedly ({exc})",
                )
                vm_state = "unknown"
            if cleanup_record.status == "clean":
                steps.append(
                    DynamicStep(
                        name="cleanup",
                        started_at=cleanup_began,
                        completed_at=datetime.now(UTC),
                        detail="removed sample and temporary collector output, and powered the VM off",
                    )
                )

            execution_record = DynamicExecution(
                status=exec_status,  # type: ignore[arg-type]
                launch_method=launch_method,
                launched_at=launched_at,
                ended_at=exec_ended,
                planned_seconds=observation_seconds,
                stop_reason=stop_reason,
                pid=pid,
                process_name=process_name,
                guest_sample_path=guest_path,
                termination_attempted=termination_attempted,
                termination_confirmed=termination_confirmed,
                note=exec_note,
            )
            return post_inspection, execution_record, telemetry_bundle, cleanup_record, vm_state
        except Exception:
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise
        finally:
            self._active_phase = None
            self._active_done.set()

    async def _is_guest_pid_running(self, pid: int) -> bool | None:
        try:
            procs = await self._vm.list_guest_processes()
        except VmwareError:
            return None
        return any(p.get("pid") == pid for p in procs)

    async def _monitor_guest_process(self, pid: int, expires_at: datetime) -> tuple[str, bool]:
        """Wait for timeout, manual stop, or natural process exit. Returns (stop_reason, exited_early)."""
        poll_interval = max(1, int(self._s.process_poll_seconds))
        while True:
            remaining = (expires_at - datetime.now(UTC)).total_seconds()
            if remaining <= 0:
                return "timeout", False
            wait_for_seconds = min(remaining, float(poll_interval))
            try:
                await asyncio.wait_for(self._active_stop.wait(), timeout=wait_for_seconds)
                return "manual_stop", False
            except TimeoutError:
                pass
            running = await self._is_guest_pid_running(pid)
            if running is False:
                return "process_exited", True

    # ------------------------------------------------------------------ inspection coordination
    async def _wait_for_window(self, expires_at: datetime, *, auto_continue: bool = False) -> str:
        """Wait for expiry, an explicit stop, or an explicit continue. Return the reason.

        Expiry only becomes `auto_continue` when automatic execution was explicitly enabled;
        otherwise it is `expired` and the caller must not execute the sample.
        """
        remaining = (expires_at - datetime.now(UTC)).total_seconds()
        if remaining <= 0:
            return "auto_continue" if auto_continue else "expired"
        stop_task = asyncio.create_task(self._active_stop.wait())
        continue_task = asyncio.create_task(self._active_continue.wait())
        try:
            done, _ = await asyncio.wait(
                {stop_task, continue_task},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (stop_task, continue_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(stop_task, continue_task, return_exceptions=True)
        if not done:
            return "auto_continue" if auto_continue else "expired"
        # A stop wins when both became ready together.
        return "manual_stop" if stop_task in done else "manual_continue"

    # ------------------------------------------------------------------------ telemetry import
    async def _collect_telemetry(
        self, analysis_id: str, *, fallback_note: str | None = None
    ) -> tuple[telemetry.TelemetryBundle, DynamicStep | None]:
        """Read and persist the guest telemetry export. Never raises; failures become gaps."""
        started = datetime.now(UTC)
        guest_path = (self._s.guest_telemetry_path or "").strip()
        if not guest_path:
            return telemetry.empty_bundle(telemetry.STATUS_NOT_CONFIGURED), None
        detail: str
        try:
            data = await self._vm.fetch_guest_telemetry(guest_path, self._s.telemetry_max_bytes)
            bundle = telemetry.process_telemetry(
                data.decode("utf-8", errors="replace"),
                source=guest_path,
                max_events=self._s.telemetry_max_events,
            )
            if bundle.events:
                if self._events is None:
                    raise RuntimeError("no telemetry event repository is configured")
                await self._events.store(analysis_id, bundle.events)
        except VmwareError as exc:
            note = fallback_note or f"the guest telemetry export could not be read ({exc})"
            bundle = telemetry.empty_bundle(
                telemetry.STATUS_UNAVAILABLE,
                source=guest_path,
                note=note,
            )
            detail = f"guest telemetry could not be read ({exc})"
        except Exception as exc:  # noqa: BLE001 - telemetry must never fail the run
            bundle = telemetry.empty_bundle(
                telemetry.STATUS_UNAVAILABLE,
                source=guest_path,
                note=f"the guest telemetry export could not be stored ({exc.__class__.__name__})",
            )
            detail = "guest telemetry could not be imported; see coverage"
        else:
            status = bundle.summary["status"]
            detail = (
                f"imported {len(bundle.events)} event(s) from the guest export"
                if status == telemetry.STATUS_COLLECTED
                else f"guest telemetry status: {status}"
            )
        return bundle, DynamicStep(
            name="collect_telemetry",
            started_at=started,
            completed_at=datetime.now(UTC),
            detail=detail,
        )

    async def _refuse_uncertain_vm(self) -> None:
        """Do not start a run if the persisted state is quarantined or an active state never finished."""
        state = await self._vm_state.get()
        if not state:
            return
        if state.get("state") == "quarantined":
            reason = state.get("quarantine_reason") or "the VM needs recovery"
            raise VmwareError(
                f"vm_quarantined: {reason}. Use the stop-VM action to force the VM off and clear "
                "the quarantine before another dynamic run."
            )
        if state.get("state") in {"inspecting", "executing", "cleaning"}:
            reason = f"a previous dynamic session ({state.get('state')}) did not finish"
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                reason = f"{reason}; the forced power-off also failed ({exc})"
            await self._vm_state.quarantine(
                reason,
                state.get("guest_path"),
                state.get("analysis_id"),
                cleanup_paths=state.get("cleanup_paths"),
            )
            raise VmwareError(
                f"vm_quarantined: {reason}. Use the stop-VM action to recover before another dynamic run."
            )

    # ------------------------------------------------------------------------- quarantine paths
    async def _quarantine(
        self,
        guest_path: str,
        reason: str,
        analysis_id: str,
        *,
        cleanup_paths: list[str] | None = None,
    ) -> None:
        """Stop using the VM after a failed reset or cleanup: hard power it off and remember why."""
        try:
            await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            reason = f"{reason}; the forced power-off also failed ({exc})"
        await self._vm_state.quarantine(reason, guest_path, analysis_id, cleanup_paths=cleanup_paths)
        self._active_outcome = "failed"
        log.warning("dynamic_vm_quarantined", extra={"reason": reason})

    async def _emergency_cleanup(
        self,
        guest_path: str,
        analysis_id: str,
        *,
        cleanup_paths: list[str] | None = None,
    ) -> None:
        """Best-effort cleanup after a failed step; quarantine only if it does not work."""
        reason = None
        try:
            await self._vm.remove_sample_from_guest(guest_path)
        except VmwareError as exc:
            reason = f"the staged sample could not be removed ({exc})"
        for extra_path in cleanup_paths or []:
            try:
                await self._vm.remove_guest_file(extra_path)
            except VmwareError as exc:
                reason = reason or f"temporary guest artifacts could not be removed ({exc})"
        try:
            await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            reason = reason or f"the VM could not be powered off ({exc})"
        if reason:
            await self._vm_state.quarantine(
                reason, guest_path, analysis_id, cleanup_paths=cleanup_paths
            )
            self._active_outcome = "failed"
            log.warning("dynamic_vm_quarantined", extra={"reason": reason})
        else:
            await self._vm_state.finish_inspection()
            self._active_outcome = "stopped"

    async def _cleanup(
        self,
        guest_path: str,
        analysis_id: str,
        *,
        cleanup_paths: list[str] | None = None,
        uncertain_reason: str | None = None,
    ) -> tuple[DynamicCleanup, str]:
        """Remove the sample and temporary collector files and power the VM off."""
        reasons: list[str] = []
        sample_removed = True
        artifacts_removed = True
        vm_stopped = True

        try:
            await self._vm.remove_sample_from_guest(guest_path)
        except VmwareError as exc:
            sample_removed = False
            reasons.append(f"the staged sample could not be removed ({exc})")

        for extra_path in cleanup_paths or []:
            try:
                await self._vm.remove_guest_file(extra_path)
            except VmwareError as exc:
                artifacts_removed = False
                reasons.append(f"temporary guest output could not be removed ({exc})")
                break

        try:
            await self._vm.stop_vm()
        except VmwareError:
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                vm_stopped = False
                reasons.append(f"the VM could not be powered off ({exc})")

        if uncertain_reason:
            reasons.append(uncertain_reason)

        if reasons:
            joined = "; ".join(reasons)
            await self._vm_state.quarantine(
                joined, guest_path, analysis_id, cleanup_paths=cleanup_paths
            )
            self._active_outcome = "failed"
            log.warning("dynamic_cleanup_failed", extra={"reason": joined})
            return (
                DynamicCleanup(
                    status="cleanup_failed",
                    sample_removed=sample_removed,
                    artifacts_removed=artifacts_removed,
                    vm_stopped=vm_stopped,
                    quarantined=True,
                    detail=joined,
                ),
                "unknown",
            )

        await self._vm_state.finish_inspection()
        self._active_outcome = "stopped"
        return (
            DynamicCleanup(
                status="clean",
                sample_removed=True,
                artifacts_removed=True,
                vm_stopped=True,
                quarantined=False,
                detail="staged sample and temporary guest artifacts removed; VM powered off",
            ),
            "stopped",
        )

    # ------------------------------------------------------------- stop / continue VM actions
    async def continue_vm(self) -> bool:
        """End the active inspection window early and let the run decide the next stage.

        With execution enabled this is the explicit confirmation that leads to the fail-closed
        preflight and then execution; with execution disabled it only advances to cleanup. It
        never resumes an inspection window that this process does not own (for example after a
        restart), because the VM state would be uncertain.
        """
        if self._active_phase == "inspecting" and not self._active_stop.is_set():
            self._active_continue.set()
            return True
        if self._active_phase is not None:
            raise VmwareError(
                "vm_continue_unavailable: the sample is no longer in the manual inspection window"
            )
        if self._lock.locked():
            raise VmwareError("dynamic_vm_busy: wait for the active sandbox run to finish")
        state = await self._vm_state.get()
        if state and state.get("state") == "quarantined":
            raise VmwareError(
                "vm_continue_unavailable: the VM is quarantined; use the stop-VM action to recover it"
            )
        if state and state.get("state") in {"inspecting", "executing", "cleaning"}:
            raise VmwareError(
                "vm_continue_unavailable: no inspection window is owned by this backend; "
                "use the stop-VM action to recover the interrupted VM"
            )
        raise VmwareError("vm_continue_unavailable: no manual inspection window is open")

    async def stop_vm(self) -> bool:
        if self._active_phase is not None:
            self._active_stop.set()
            await self._active_done.wait()
            if self._active_outcome is None:
                raise VmwareError("vm_stop_failed: the active session ended without a cleanup result")
            if self._active_outcome != "stopped":
                raise VmwareError(
                    "vm_stop_failed: cleanup did not finish; the VM is quarantined until recovery"
                )
            return True
        if self._lock.locked():
            raise VmwareError("dynamic_vm_busy: wait for the active sandbox run to finish")
        problems = [
            problem
            for problem in config_problems(self._s)
            if problem.startswith(("VMWARE_VMRUN_PATH", "VMWARE_WIN_VMX_PATH"))
        ]
        if problems:
            raise VmwareError("vm_stop_not_configured: " + "; ".join(problems))
        async with self._lock:
            state = await self._vm_state.get()
            if state and state.get("state") == "quarantined":
                return await self._recover_quarantine(state)
            if state and state.get("state") in {"inspecting", "executing", "cleaning"}:
                return await self._recover_stale_session(state)
            return await self._vm.stop_vm()

    async def _recover_quarantine(self, state: dict) -> bool:
        """Stop-VM recovery: prove the guest is clean, then force the VM off and clear the flag.

        The staged sample and the known temporary collector files are deleted and confirmed gone
        before the quarantine is cleared. A refusal while the guest is reachable keeps the
        quarantine and raises a recovery error, so repeated clicks retry the same cleanup instead
        of letting a new run proceed over a file that is still there.

        A failed cleanup normally hard-stops the VM before quarantining it, so the usual recovery
        tries to inspect a powered-off guest. That is not an error and must not wedge the VM: the
        guest cannot be asked while it is off, and every run reverts the configured clean snapshot
        before staging anything, so a leftover file is discarded there. In that case the flag is
        only cleared after the configured snapshot is confirmed to exist; if it does not, the
        quarantine stays and the operator gets the reason. The snapshot is never reverted here.
        """
        guest_path = state.get("guest_path")
        cleanup_paths = state.get("cleanup_paths") or []
        analysis_id = state.get("analysis_id")
        problems: list[str] = []
        inspect_failed = False

        if guest_path:
            try:
                await self._vm.remove_sample_from_guest(guest_path)
            except VmwareError as exc:
                if guest_unreachable(exc):
                    inspect_failed = True
                else:
                    problems.append(f"the staged sample could not be removed ({exc})")
        for extra_path in cleanup_paths:
            try:
                await self._vm.remove_guest_file(extra_path)
            except VmwareError as exc:
                if guest_unreachable(exc):
                    inspect_failed = True
                else:
                    problems.append(f"temporary guest output could not be removed ({exc})")

        if problems:
            reason = "; ".join(problems)
            await self._vm_state.quarantine(
                reason, guest_path, analysis_id, cleanup_paths=cleanup_paths
            )
            log.warning("dynamic_vm_quarantine_recovery_failed", extra={"reason": reason})
            raise VmwareError(
                "vm_stop_failed: the guest is not clean and the VM stays quarantined "
                f"({reason}). Fix the guest error and retry the stop-VM action."
            )

        stopped = await self._vm.stop_vm(force=True)

        if inspect_failed:
            try:
                await self._vm.verify_snapshot_exists()
            except VmwareError as exc:
                reason = (
                    "the guest could not be inspected and the configured clean snapshot is "
                    f"unusable, so the next run cannot guarantee a clean disk ({exc})"
                )
                await self._vm_state.quarantine(
                    reason, guest_path, analysis_id, cleanup_paths=cleanup_paths
                )
                log.warning("dynamic_vm_quarantine_recovery_failed", extra={"reason": reason})
                raise VmwareError(f"vm_stop_failed: {reason}") from None
            log.info(
                "dynamic_vm_quarantine_cleared_without_guest_inspection",
                extra={"snapshot": self._s.win_snapshot},
            )

        await self._vm_state.clear_quarantine()
        log.info("dynamic_vm_quarantine_cleared")
        return stopped

    async def _recover_stale_session(self, state: dict) -> bool:
        """Clean up an active record that no in-process run owns (for example after a crash)."""
        reason = None
        guest_path = state.get("guest_path")
        if guest_path:
            try:
                await self._vm.remove_sample_from_guest(guest_path)
            except VmwareError as exc:
                reason = f"the staged sample could not be removed ({exc})"
        for extra_path in state.get("cleanup_paths") or []:
            try:
                await self._vm.remove_guest_file(extra_path)
            except VmwareError as exc:
                reason = reason or f"temporary guest artifacts could not be removed ({exc})"
        try:
            stopped = await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            reason = reason or f"the VM could not be force-stopped ({exc})"
            stopped = False
        if reason:
            await self._vm_state.quarantine(
                reason, guest_path, state.get("analysis_id"), cleanup_paths=state.get("cleanup_paths")
            )
            raise VmwareError(f"vm_stop_failed: {reason}")
        await self._vm_state.finish_inspection()
        log.info("dynamic_stale_session_cleared")
        return stopped

    async def recover_interrupted(self) -> None:
        """Startup recovery: an active window, execution, or cleanup left by a dead process is untrusted."""
        state = await self._vm_state.get()
        if not state or state.get("state") not in {"inspecting", "executing", "cleaning"}:
            return
        prev_state = state.get("state")
        analysis_id = state.get("analysis_id")
        guest_path = state.get("guest_path")
        cleanup_paths = state.get("cleanup_paths") or []
        is_exec = prev_state == "executing" or bool(state.get("execution_started_at"))
        reason = (
            "the backend restarted during controlled sample execution, so the VM state is uncertain"
            if is_exec
            else "the backend restarted during the manual inspection window, so the VM state is uncertain"
        )
        if [p for p in config_problems(self._s) if p.startswith(("VMWARE_VMRUN_PATH", "VMWARE_WIN_VMX_PATH", "VMWARE_GUEST_USER", "VMWARE_GUEST_PASSWORD"))]:
            reason = f"{reason}; the VM settings are incomplete"
        else:
            if guest_path:
                try:
                    await self._vm.remove_sample_from_guest(guest_path)
                except VmwareError as exc:
                    reason = f"{reason}; the staged sample could not be removed ({exc})"
            for extra_path in cleanup_paths:
                try:
                    await self._vm.remove_guest_file(extra_path)
                except VmwareError:
                    pass
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                reason = f"{reason}; the VM could not be force-stopped ({exc})"
        await self._vm_state.quarantine(reason, guest_path, analysis_id, cleanup_paths=cleanup_paths)
        if analysis_id:
            doc = await self._analyses.get_internal(analysis_id)
            if doc and doc.get("status") in {"queued", "running"}:
                prefix = "execution_interrupted" if is_exec else "inspection_interrupted"
                stage = "executing_sample" if is_exec else "inspection_window"
                await self._analyses.set_failed(
                    analysis_id,
                    f"{prefix}: {reason}. Use the stop-VM action to recover.",
                    stage=stage,
                )
        log.warning(
            "dynamic_session_interrupted",
            extra={"analysis_id": analysis_id, "previous_state": prev_state, "reason": reason},
        )
