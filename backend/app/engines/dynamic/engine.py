"""DynamicEngine: prepares the Windows analysis VM and runs samples under fail-closed gates.

The run order is fixed:

1. Prepare: validate VMWARE_ settings, verify VM identity and snapshot, restore the clean
   powered-off snapshot, check .vmx networking, boot the VM, wait for VMware Tools, stage
   `SENTINEL-sample<ext>` and verify its SHA-256 via host read-back.
2. Fail-closed preflight before anything is launched: VM identity/snapshot, powered-off snapshot,
   network adapter, Tools + guest login, host and guest SHA-256, reviewed guest tooling and
   pinned manifest hashes, active guest-side internet/host isolation probes, collector/launcher
   readiness, and cleanup/recovery persistence readiness.
3. Start/confirm the guest Sysmon collector baseline, then launch the verified `.exe` through the
   fixed reviewed launcher with no shell-interpreted user input.
4. Observe the launched process for a bounded `observation_seconds`. If it exits by itself that is
   recorded; if it is still running when the bound is reached it is left running for the manual
   window. The operator's "stop analysis" action terminates and confirms it immediately.
5. Import initial Sysmon JSONL telemetry (attributed to the automated-execution phase).
6. Open the single manual inspection window. It is post-execution only: the sample has already
   run, and the VM stays running so the operator can inspect it. The live process state is shown
   as running, exited, terminated, or unknown. The window ends at expiry, on "finish manual
   inspection and clean up", or on "stop analysis and clean up now". It never triggers a second
   launch.
7. Import final telemetry (new events attributed to the post-execution inspection phase), terminate
   the guest process if it is still running and confirm it, remove the staged sample and temporary
   guest artifacts, power the VM off, and verify cleanup. Quarantine the VM if termination or
   cleanup is uncertain.

`VMWARE_EXECUTION_ENABLED=false` keeps the preparation-only mode: the sample is staged and
verified but never launched and no manual window opens; the run imports any existing export and
cleans up. Expiry never implies consent to execute, and execution never happens on the host.

The verdict stays `inconclusive` until behavioral rules and network capture are implemented;
missing/partial telemetry is always reported as coverage gaps.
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
    DynamicObservation,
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


def _as_bool(value: Any) -> bool | None:
    """Read a JSON boolean/string without treating None or an unexpected value as False."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    return None


def _as_int(value: Any) -> int | None:
    try:
        number = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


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
        # Set while this process owns an active execution/observation/inspection/cleanup window.
        # Persisted state in vm_state is the source of truth for restarts and quarantine; these
        # events coordinate the operator actions with the run task so only the run task ever
        # performs cleanup.
        self._active_phase: str | None = None  # "executing" | "observing" | "inspecting" | "cleaning"
        self._active_stop = asyncio.Event()
        self._active_finish = asyncio.Event()
        self._active_done = asyncio.Event()
        # "stopped" when cleanup succeeded, "failed" when it left the VM quarantined.
        self._active_outcome: str | None = None

    @property
    def execution_enabled(self) -> bool:
        """Whether this engine may execute a sample (settings are the single source of truth)."""
        return bool(self._s.execution_enabled)

    def _reset_active_session(self) -> None:
        self._active_phase = None
        self._active_stop = asyncio.Event()
        self._active_finish = asyncio.Event()
        self._active_done = asyncio.Event()
        self._active_outcome = None

    async def run(self, analysis: dict) -> None:
        analysis_id = analysis["analysis_id"]
        started = datetime.now(UTC)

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
        window_probe_path = f"{self._s.work_dir}\\window-state.json"
        guest_cleanup_paths: list[str] = []
        if self._s.execution_enabled:
            guest_cleanup_paths = [
                preflight_report_path,
                collector_state_path,
                execution_meta_path,
                window_probe_path,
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
                await step("verifying_hash", "verify_sample_hash", verify_hash())
            except VmwareError:
                await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=guest_cleanup_paths)
                raise

            # From here on a single session owns the VM. Execution (when enabled) is automatic:
            # no operator consent is required and expiry of anything never launches twice.
            self._reset_active_session()
            executed = False
            observation: DynamicObservation | None = None
            launch_aborted = False
            inspection_reason: str | None = None
            try:
                if not self._s.execution_enabled:
                    blocked_reason = (
                        "VMWARE_EXECUTION_ENABLED is false; sample execution is disabled"
                    )
                    preflight_record = DynamicPreflight(
                        status="not_run",
                        blocked_reason=blocked_reason,
                        isolation_verified=False,
                        privilege_mode=self._s.expected_guest_privilege,  # type: ignore[arg-type]
                        checks=[],
                    )
                    execution_record = DynamicExecution(
                        status="not_executed",
                        stop_reason="not_executed",
                        guest_sample_path=guest_path,
                        note=f"Sample staged and verified but not executed: {blocked_reason}.",
                    )
                    telemetry_bundle, cleanup_record, vm_state = await self._finish_session(
                        analysis_id=analysis_id,
                        guest_path=guest_path,
                        cleanup_paths=[],
                        steps=steps,
                        phase=None,
                    )
                else:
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
                        preflight_record = DynamicPreflight(
                            status="blocked",
                            checked_at=preflight_record.checked_at,
                            blocked_reason=(
                                "the operator stopped the run during preflight, before the sample was launched"
                            ),
                            isolation_verified=preflight_record.isolation_verified,
                            privilege_mode=preflight_record.privilege_mode,
                            token_elevated=preflight_record.token_elevated,
                            checks=preflight_record.checks,
                        )
                        execution_record = DynamicExecution(
                            status="not_executed",
                            stop_reason="not_executed",
                            guest_sample_path=guest_path,
                            note="Sample staged and verified but not executed: the operator stopped the run during preflight.",
                        )
                        telemetry_bundle, cleanup_record, vm_state = await self._finish_session(
                            analysis_id=analysis_id,
                            guest_path=guest_path,
                            cleanup_paths=guest_cleanup_paths,
                            steps=steps,
                            phase=telemetry.PHASE_AUTOMATED,
                        )
                    else:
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
                        try:
                            execution_record, launched = await self._run_observation(
                                analysis_id=analysis_id,
                                guest_path=guest_path,
                                expected_sha256=expected_sha256,
                                observation_seconds=observation_seconds,
                                execution_meta_path=execution_meta_path,
                                window_probe_path=window_probe_path,
                                cleanup_paths=guest_cleanup_paths,
                                steps=steps,
                                # Always use the guest's console session: the operator inspects the
                                # sample through the VMware console, and a window created in a
                                # non-interactive session would not be visible there (nor to the
                                # window probe). An already-elevated token still avoids UAC.
                                launch_interactive=True,
                            )
                        except VmwareError:
                            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=guest_cleanup_paths)
                            raise

                        if not launched:
                            # A denied/timed-out UAC prompt, a launch failure, or a stop while the
                            # prompt was pending. The sample was never confirmed running, so do
                            # not open the manual inspection window: import any safe export and
                            # clean up. Uncertainty about the pending process is quarantined.
                            uncertain_reason = (
                                "guest process termination could not be confirmed before cleanup"
                                if execution_record.termination_confirmed is False
                                else None
                            )
                            telemetry_bundle, cleanup_record, vm_state = await self._finish_session(
                                analysis_id=analysis_id,
                                guest_path=guest_path,
                                cleanup_paths=guest_cleanup_paths,
                                steps=steps,
                                phase=telemetry.PHASE_AUTOMATED,
                                uncertain_reason=uncertain_reason,
                            )
                        elif execution_record.window_state != "ready":
                            # The sample process was confirmed launched, but its interactive
                            # application window never became available (it exited, timed out, or
                            # the operator stopped while waiting). No manual inspection window is
                            # opened: terminate a still-running sample, export the Sysmon events
                            # it produced, then import and clean up.
                            executed = True
                            await self._analyses.set_stage(analysis_id, "collecting_telemetry")
                            if execution_record.window_state in {"timeout", "manual_stop"}:
                                await self._terminate_if_running(analysis_id, execution_record)
                            await self._export_guest_telemetry(
                                collector_state_path=collector_state_path,
                                steps=steps,
                                step_name="export_guest_telemetry",
                            )
                            uncertain_reason = (
                                "guest process termination could not be confirmed before cleanup"
                                if execution_record.termination_confirmed is False
                                else None
                            )
                            telemetry_bundle, cleanup_record, vm_state = await self._finish_session(
                                analysis_id=analysis_id,
                                guest_path=guest_path,
                                cleanup_paths=guest_cleanup_paths,
                                steps=steps,
                                phase=telemetry.PHASE_AUTOMATED,
                                uncertain_reason=uncertain_reason,
                            )
                        else:
                            executed = True

                            # The sample is confirmed launched and its application window is
                            # available. Open the single manual window before any telemetry
                            # export, so the operator can interact with the running program. The
                            # bounded process monitor runs while this window is open; it never
                            # delays the window and never launches a second time.
                            inspection_started, inspection_expires = (
                                await self._open_post_execution_inspection(
                                    analysis_id=analysis_id,
                                    guest_path=guest_path,
                                    inspection_seconds=self._s.inspection_seconds,
                                    cleanup_paths=guest_cleanup_paths,
                                )
                            )

                            # Export Sysmon events before reading them while VM and guest tools
                            # are up. This is the initial automated-execution import; it happens
                            # with the inspection window already open and never blocks the
                            # operator's access to the VM.
                            export_note = await self._export_guest_telemetry(
                                collector_state_path=collector_state_path,
                                steps=steps,
                                step_name="export_guest_telemetry",
                            )

                            # Import what the automated execution produced first. These events
                            # keep the automated phase even if a later export contains them again.
                            initial_bundle, initial_step = await self._collect_telemetry(
                                analysis_id, phase=telemetry.PHASE_AUTOMATED, fallback_note=export_note
                            )
                            if initial_step is not None:
                                steps.append(initial_step)
                            automated_keys = {
                                str(event["event_key"])
                                for event in initial_bundle.events
                                if event.get("event_key")
                            }
                            telemetry_bundle = initial_bundle

                            inspection, observation, inspection_reason = (
                                await self._run_post_execution_inspection(
                                    analysis_id=analysis_id,
                                    guest_path=guest_path,
                                    cleanup_paths=guest_cleanup_paths,
                                    inspection_started=inspection_started,
                                    inspection_expires=inspection_expires,
                                    observation_seconds=observation_seconds,
                                    execution=execution_record,
                                    steps=steps,
                                )
                            )
                            if inspection_reason == "manual_stop":
                                # "Stop analysis and clean up now" in the manual window:
                                # record the explicit stop.
                                execution_record.status = "stopped"
                                execution_record.stop_reason = "manual_stop"
                            elif (
                                inspection_reason == "manual_finish"
                                and execution_record.process_running_at_end is True
                            ):
                                # The operator finished while the sample was still running; the
                                # engine terminates it below, so the end reason is the finish
                                # action, not the observation bound.
                                execution_record.stop_reason = "manual_finish"

                            # The window has ended (finish, stop, or expiry). Terminate the sample
                            # if it is still running, then export the cumulative Sysmon log so the
                            # final import includes every event it produced during the window.
                            # Cleanup and power-off happen only after that verified export/read.
                            await self._terminate_if_running(analysis_id, execution_record)
                            await self._export_guest_telemetry(
                                collector_state_path=collector_state_path,
                                steps=steps,
                                step_name="export_final_telemetry",
                            )

                            final_bundle, final_step = await self._collect_telemetry(
                                analysis_id,
                                phase=telemetry.PHASE_POST_INSPECTION,
                                automated_keys=automated_keys,
                            )
                            if final_step is not None:
                                steps.append(final_step)
                            # A cumulative export should contain at least the initial events.
                            # If the final read failed, keep the usable bundle.
                            if final_bundle.summary.get("event_count", 0) >= initial_bundle.summary.get(
                                "event_count", 0
                            ):
                                telemetry_bundle = final_bundle

                            inspection.process_state = self._process_state(execution_record)  # type: ignore[assignment]
                            uncertain_reason = (
                                "guest process termination could not be confirmed before cleanup"
                                if execution_record.termination_confirmed is False
                                else None
                            )

                            cleanup_record, vm_state = await self._run_cleanup(
                                analysis_id=analysis_id,
                                guest_path=guest_path,
                                cleanup_paths=guest_cleanup_paths,
                                steps=steps,
                                uncertain_reason=uncertain_reason,
                            )
                cleanup_status = cleanup_record.status
            finally:
                self._active_phase = None
                self._active_done.set()

        if not executed:
            if not self._s.execution_enabled:
                opening = (
                    "The sample was copied into the VM and verified but not executed because "
                    "execution is disabled (VMWARE_EXECUTION_ENABLED=false)"
                )
            elif launch_aborted:
                opening = (
                    "The sample was copied into the VM and verified, and the run was stopped by "
                    "the operator during the fail-closed preflight, before the sample was launched"
                )
            elif execution_record is not None and execution_record.uac_status == "denied":
                opening = (
                    "The sample was copied into the VM and verified, but the guest UAC elevation "
                    "request was denied or cancelled; it was not launched"
                )
            elif execution_record is not None and execution_record.uac_status == "timed_out":
                opening = (
                    "The sample was copied into the VM and verified, but the guest UAC elevation "
                    f"prompt was not approved within {self._s.uac_timeout_seconds}s; it was not launched"
                )
            elif execution_record is not None and execution_record.stop_reason == "manual_stop":
                opening = (
                    "The sample was copied into the VM and verified, and the run was stopped by "
                    "the operator while the launch/UAC prompt was pending, before a confirmed launch"
                )
            elif execution_record is not None and execution_record.status == "failed":
                opening = "The sample was copied into the VM and verified but the launch failed"
            else:
                opening = "The sample was copied into the VM and verified but was not launched"
            if cleanup_status == "clean":
                reason = opening + "; the sample was then removed and the VM powered off."
            else:
                reason = (
                    opening
                    + "; cleanup did not complete, so the VM is quarantined and the sample may still be present."
                )
            stop_reason = execution_record.stop_reason if execution_record is not None else "not_executed"
            processing_status = "not_applicable"
            sample_executed = False
        else:
            assert execution_record is not None
            stop_reason = execution_record.stop_reason
            t_status = telemetry_bundle.summary.get("status")
            processing_status = "complete" if t_status == telemetry.STATUS_COLLECTED else "partial"
            # A confirmed launch means the sample executed even when it later failed to present
            # an application window; use the recorded PID rather than only the status.
            sample_executed = execution_record.pid is not None
            term_note = (
                "Guest process termination was confirmed."
                if execution_record.termination_confirmed is True
                else "Guest process termination was NOT confirmed before shutdown."
                if execution_record.termination_attempted and execution_record.termination_confirmed is False
                else ""
            )
            observation_note = (
                f"It was observed for up to {observation.planned_seconds}s ({observation.ended_reason}). "
                if observation is not None
                else ""
            )
            inspection_note = (
                f"A {inspection.planned_seconds}s post-execution manual inspection window ended "
                f"({inspection.ended_reason}). "
                if inspection is not None
                else "No manual inspection window opened because the sample exited before its application window became available. "
                if execution_record.window_state == "exited"
                else "No manual inspection window opened because the application window did not become available within the configured bound. "
                if execution_record.window_state == "timeout"
                else "No manual inspection window opened because the operator stopped the run while waiting for the application window. "
                if execution_record.window_state == "manual_stop"
                else "No post-execution manual inspection window opened because the run was stopped during automated execution. "
            )
            cleanup_note = (
                "The staged sample and temporary collector artifacts were removed and the VM was powered off."
                if cleanup_status == "clean"
                else "Cleanup did not complete cleanly or state was uncertain, so the VM is quarantined."
            )
            reason = (
                f"The sample was verified and launched inside the isolated guest "
                f"(status={execution_record.status}, stop_reason={stop_reason}). "
                f"{observation_note}{inspection_note}{term_note} {cleanup_note} Verdict remains "
                "inconclusive until behavioral rules and network capture gates are implemented."
            ).replace("  ", " ").strip()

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
                "name": "execution" if executed else "sample_staging",
                "text": (
                    "the sample was launched inside the guest, observed for the configured bound, and left running for a post-execution manual window; behavioral rule scoring and packet capture are not implemented yet"
                    if executed
                    else "the sample was staged and verified but was not executed by Sentinel; any imported events come from the collector's export, not from a launch performed here"
                ),
            },
            {
                "name": "telemetry",
                "text": "events are imported from the reviewed collector's Sysmon JSONL export; phase counts are temporal windows, not proof that the sample caused an event; missing or empty exports are reported as coverage gaps, never as silence",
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
            observation=observation,
            cleanup=cleanup_record,
            inspection=inspection,
            post_execution_inspection=None,
            telemetry=DynamicTelemetry(**telemetry_bundle.summary),
            environment=DynamicEnvironment(
                vm_name=Path(self._s.win_vmx_path).stem,
                snapshot=self._s.win_snapshot,
                guest_sample_path=guest_path,
                vm_state=vm_state,
                privilege_mode=self._s.expected_guest_privilege,  # type: ignore[arg-type]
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
                    "preflight_blocked: guest_script_hash_mismatch: "
                    f"{script_key} does not match tools-manifest.json "
                    f"(expected {expected_script_hash[:12]}..., guest has {actual_script_hash[:12]}...); "
                    "re-run the reviewed guest-tooling installer and retake the clean snapshot"
                )

        expected_privilege = self._s.expected_guest_privilege
        args = [
            "-ReportPath", preflight_report_path,
            "-SamplePath", guest_path,
            "-ExpectedSha256", expected_sha256,
            "-CollectorScriptPath", self._s.collector_script_path,
            "-LauncherScriptPath", self._s.launcher_script_path,
            "-TelemetryPath", self._s.guest_telemetry_path,
            "-ExpectedPrivilege", expected_privilege,
        ]
        if self._s.host_isolation_probe_targets:
            args.extend(["-HostProbeTargets", self._s.host_isolation_probe_targets])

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

        # Redundant host-side role check: the pinned guest script already reports these fields,
        # but the engine refuses to rely on a single source for the privilege gate.
        reported_privilege = str(report.get("privilege_mode") or "").strip().lower()
        if reported_privilege and reported_privilege != expected_privilege:
            if "guest_privilege_mode_mismatch" not in reasons:
                reasons.append("guest_privilege_mode_mismatch")
        account_is_admin = report.get("account_is_admin")
        token_elevated = report.get("token_elevated")
        uac_enabled = report.get("uac_enabled")
        if expected_privilege == "administrator":
            if account_is_admin is not True and "guest_account_not_administrator" not in reasons:
                reasons.append("guest_account_not_administrator")
        else:
            if account_is_admin is True and "guest_account_is_admin" not in reasons:
                reasons.append("guest_account_is_admin")
            elif account_is_admin is not False and "guest_privilege_unverified" not in reasons:
                reasons.append("guest_privilege_unverified")
        if uac_enabled is not True:
            code = "uac_state_unverified" if uac_enabled is None else "uac_not_enabled"
            if code not in reasons:
                reasons.append(code)
        privilege_ok = (
            account_is_admin is True
            if expected_privilege == "administrator"
            else account_is_admin is False
        )
        if not any(check.name == "guest_privilege" for check in checks):
            checks.append(
                DynamicPreflightCheck(
                    name="guest_privilege",
                    status="passed" if privilege_ok else "failed",
                    detail=(
                        f"user role verified from the guest report (configured="
                        f"{expected_privilege}, account_is_admin={account_is_admin}, "
                        f"token_elevated={token_elevated})"
                        if privilege_ok
                        else "the guest preflight did not report the configured role"
                    ),
                )
            )
        if not any(check.name == "uac_policy" for check in checks):
            checks.append(
                DynamicPreflightCheck(
                    name="uac_policy",
                    status="passed" if uac_enabled is True else "failed",
                    detail=(
                        "UAC (EnableLUA) is enabled"
                        if uac_enabled is True
                        else "the guest preflight did not verify that UAC is enabled"
                    ),
                )
            )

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
            privilege_mode=expected_privilege,  # type: ignore[arg-type]
            token_elevated=token_elevated,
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

    # ----------------------------------------------------- post-execution inspection & cleanup
    _WINDOW_REASON_DETAIL = {
        "expired": "ended at expiry",
        "manual_finish": "finished by the operator and cleaned up",
        "manual_stop": "stopped by the operator and cleaned up immediately",
        "manual_continue": "continued by the operator (older result)",
        "auto_continue": "ended at expiry with automatic execution enabled (older result)",
    }

    @staticmethod
    def _process_state(execution: DynamicExecution | None) -> str:
        if execution is None:
            return "unknown"
        # Prefer the observed process state: a timeout/stop only means "terminated" when the
        # kill was confirmed. If the process was still visible (or unconfirmed), say so instead.
        if execution.process_running_at_end is True:
            return "running"
        if execution.process_running_at_end is False:
            return "exited" if execution.status == "exited" else "terminated"
        if execution.status == "exited":
            return "exited"
        if execution.status in {"timed_out", "stopped", "failed"}:
            return "terminated"
        return "unknown"

    async def _open_post_execution_inspection(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        inspection_seconds: int,
        cleanup_paths: list[str],
    ) -> tuple[datetime, datetime]:
        """Open the post-launch manual window after launch and app-window confirmation.

        The caller only reaches this after the fixed guest probe confirmed that the sample PID is
        still running and exposes an interactive top-level window. Persist the window before any
        telemetry export so the API and UI can show the running VM, its process state, and the
        remaining inspection time without waiting for an observation period. It never launches
        anything; only the already-confirmed sample runs.
        """
        inspection_started = datetime.now(UTC)
        inspection_expires = inspection_started + timedelta(seconds=inspection_seconds)
        self._active_phase = "inspecting"
        try:
            await self._vm_state.begin_post_execution_inspection(
                analysis_id,
                guest_path,
                inspection_started,
                inspection_expires,
                cleanup_paths=cleanup_paths,
            )
        except Exception as exc:  # noqa: BLE001 - without a record a restart cannot recover safely
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise VmwareError(
                f"inspection_window: could not persist the inspection state ({exc})"
            ) from None
        await self._analyses.set_stage(analysis_id, "inspection_window")
        return inspection_started, inspection_expires

    async def _run_post_execution_inspection(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        cleanup_paths: list[str],
        inspection_started: datetime,
        inspection_expires: datetime,
        observation_seconds: int,
        execution: DynamicExecution,
        steps: list[DynamicStep],
    ) -> tuple[DynamicInspection, DynamicObservation, str]:
        """Wait for expiry/finish/stop while monitoring the already-launched process.

        The manual window was opened after the sample process and its application window were
        confirmed. This method only waits for the operator or the bound; the bounded monitor runs
        alongside it and never closes or delays the window. Telemetry collection stays active
        because the guest collector is running.
        """
        monitor_task = asyncio.create_task(
            self._monitor_process_during_inspection(
                analysis_id=analysis_id,
                execution=execution,
                observation_seconds=observation_seconds,
                window_expires=inspection_expires,
            )
        )
        try:
            end_reason = await self._wait_for_window(inspection_expires)
        except Exception:
            # An unexpected failure while the window is open must never leave the VM running
            # unattended: force it off and quarantine so the next run cannot reuse it.
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise
        finally:
            if not monitor_task.done():
                monitor_task.cancel()
            await asyncio.gather(monitor_task, return_exceptions=True)

        inspection_ended = datetime.now(UTC)
        # The window is over the moment finish/stop/expiry wins. The explicit finish/stop path
        # may already have published that fact (while the initial export/import was still
        # running); reuse its timestamp instead of extending the window. Otherwise publish it now,
        # before the possibly slow termination and final cumulative export, so the page cannot
        # keep showing an open window and a running countdown.
        try:
            state = await self._vm_state.get()
        except Exception as exc:  # noqa: BLE001 - never leave the VM running without a record
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise VmwareError(
                f"inspection_window: could not read the window state ({exc})"
            ) from None
        existing_ended = None
        if state and state.get("analysis_id") == analysis_id:
            existing_ended = state.get("inspection_ended_at")
        if isinstance(existing_ended, datetime) and existing_ended.tzinfo is None:
            existing_ended = existing_ended.replace(tzinfo=UTC)
        inspection_ended = existing_ended or datetime.now(UTC)
        self._active_phase = "collecting"
        try:
            if existing_ended is None:
                await self._vm_state.mark_collecting(
                    analysis_id, ended_at=inspection_ended, reason=end_reason
                )
            await self._analyses.set_stage(analysis_id, "collecting_telemetry")
        except Exception as exc:  # noqa: BLE001 - never leave the VM running without a record
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise VmwareError(
                f"inspection_window: could not publish the ended window state ({exc})"
            ) from None

        process_state = self._process_state(execution)
        observation_started = execution.launched_at or inspection_started
        observation_bound = observation_started + timedelta(seconds=observation_seconds)
        if execution.status == "exited":
            observation_ended = min(execution.ended_at or observation_bound, inspection_ended)
            observation_reason = "process_exited"
        elif end_reason == "manual_stop":
            observation_ended = inspection_ended
            observation_reason = "manual_stop"
        elif end_reason == "manual_finish":
            observation_ended = inspection_ended
            observation_reason = "manual_finish"
        else:
            observation_ended = min(observation_bound, inspection_ended)
            observation_reason = "timeout"
        observation = DynamicObservation(
            started_at=observation_started,
            ended_at=observation_ended,
            planned_seconds=observation_seconds,
            ended_reason=observation_reason,  # type: ignore[arg-type]
            process_running_after=execution.process_running_at_end,
            note=(
                "the bounded process monitor ran while the post-launch manual inspection window "
                "was open; the window itself was not delayed by the monitor"
            ),
        )
        observation_detail = (
            f"{observation_seconds}s bounded process monitor ended_reason={observation_reason}; "
            f"process_running_after={execution.process_running_at_end}; "
            "the manual inspection window was open throughout"
        )
        steps.append(
            DynamicStep(
                name="observe_execution",
                started_at=observation_started,
                completed_at=observation_ended,
                detail=observation_detail,
            )
        )
        steps.append(
            DynamicStep(
                name="post_execution_inspection_window",
                started_at=inspection_started,
                completed_at=inspection_ended,
                detail=(
                    f"{int((inspection_expires - inspection_started).total_seconds())}s "
                    f"post-execution manual inspection window; "
                    f"{self._WINDOW_REASON_DETAIL[end_reason]}; "
                    f"guest process state: {process_state}"
                ),
            )
        )
        return (
            DynamicInspection(
                started_at=inspection_started,
                expires_at=inspection_expires,
                ended_at=inspection_ended,
                planned_seconds=int((inspection_expires - inspection_started).total_seconds()),
                ended_early=end_reason in {"manual_finish", "manual_stop"},
                ended_reason=end_reason,  # type: ignore[arg-type]
                phase="post_execution",
                process_state=process_state,  # type: ignore[arg-type]
            ),
            observation,
            end_reason,
        )

    async def _monitor_process_during_inspection(
        self,
        *,
        analysis_id: str,
        execution: DynamicExecution,
        observation_seconds: int,
        window_expires: datetime,
    ) -> None:
        """Poll the launched process while the manual window is open and publish its state.

        Polling is bounded by the observation seconds and by the window. It never terminates the
        sample: termination happens only on the operator actions or at cleanup. If the process
        exits naturally the VM stays available for inspection and the state is updated to exited.
        """
        pid = execution.pid
        if pid is None:
            return
        poll_interval = max(1, int(self._s.process_poll_seconds))
        observation_expires = datetime.now(UTC) + timedelta(seconds=observation_seconds)
        while True:
            now = datetime.now(UTC)
            if now >= observation_expires or now >= window_expires:
                return
            running = await self._is_guest_pid_running(pid)
            if running is False:
                execution.status = "exited"
                execution.stop_reason = "process_exited"
                execution.termination_confirmed = True
                execution.process_running_at_end = False
                execution.ended_at = datetime.now(UTC)
                await self._vm_state.set_execution_result(
                    analysis_id, "exited", process_running_at_end=False, process_state="exited"
                )
                return
            if running is True:
                execution.status = "completed"
                execution.stop_reason = "timeout"
                execution.process_running_at_end = True
                await self._vm_state.set_execution_result(
                    analysis_id, "completed", process_running_at_end=True, process_state="running"
                )
            remaining = min(
                (observation_expires - now).total_seconds(),
                (window_expires - now).total_seconds(),
            )
            if remaining <= 0:
                return
            await asyncio.sleep(min(float(poll_interval), remaining))

    async def _finish_session(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        cleanup_paths: list[str],
        steps: list[DynamicStep],
        phase: str | None,
        uncertain_reason: str | None = None,
    ) -> tuple[telemetry.TelemetryBundle, DynamicCleanup, str]:
        """Import any export once, then remove the sample and power the VM off."""
        telemetry_bundle, telemetry_step = await self._collect_telemetry(analysis_id, phase=phase)
        if telemetry_step is not None:
            steps.append(telemetry_step)
        cleanup_record, vm_state = await self._run_cleanup(
            analysis_id=analysis_id,
            guest_path=guest_path,
            cleanup_paths=cleanup_paths,
            steps=steps,
            uncertain_reason=uncertain_reason,
        )
        return telemetry_bundle, cleanup_record, vm_state

    async def _run_cleanup(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        cleanup_paths: list[str],
        steps: list[DynamicStep],
        uncertain_reason: str | None = None,
    ) -> tuple[DynamicCleanup, str]:
        """Run and verify cleanup exactly once; quarantine on any uncertainty."""
        self._active_phase = "cleaning"
        await self._vm_state.mark_cleaning(analysis_id)
        await self._analyses.set_stage(analysis_id, "cleaning_up")
        cleanup_began = datetime.now(UTC)
        try:
            cleanup_record, vm_state = await self._cleanup(
                guest_path,
                analysis_id,
                cleanup_paths=cleanup_paths,
                uncertain_reason=uncertain_reason,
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
                    detail="removed the staged sample and temporary guest artifacts, and powered the VM off",
                )
            )
        return cleanup_record, vm_state

    # ------------------------------------------------------ automated execution observation
    async def _run_observation(
        self,
        *,
        analysis_id: str,
        guest_path: str,
        expected_sha256: str,
        observation_seconds: int,
        execution_meta_path: str,
        window_probe_path: str,
        cleanup_paths: list[str],
        steps: list[DynamicStep],
        launch_interactive: bool = True,
    ) -> tuple[DynamicExecution, bool]:
        """Launch the verified sample and return once its application window is available.

        Returns (execution, launched). `launched=False` covers a denied or timed-out UAC
        prompt and a manual stop while waiting for approval: no sample process was confirmed.
        A confirmed launch is followed by a bounded wait for the sample's interactive window;
        only when that window exists does `run()` open the manual inspection window.
        """
        exec_started = datetime.now(UTC)
        exec_expires = exec_started + timedelta(seconds=observation_seconds)
        # The stop/finish events belong to the whole session; run() created them so a stop that
        # arrives during preflight or observation is never lost.
        self._active_phase = "executing"

        privilege_mode = self._s.expected_guest_privilege
        try:
            await self._vm_state.begin_execution(
                analysis_id,
                guest_path,
                exec_started,
                exec_expires,
                cleanup_paths=cleanup_paths,
                privilege_mode=privilege_mode,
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
        process_running_at_end: bool | None = None
        elevation_required: bool | None = None
        account_is_admin: bool | None = None
        token_elevated: bool | None = None
        uac_status = "unknown"

        try:
            await self._analyses.set_stage(analysis_id, "executing_sample")
            try:
                # -noWait lets the host poll execution.json while the guest launcher may be
                # blocked on a UAC consent prompt. The host enforces the bounded timeout.
                await self._vm.run_guest_powershell(
                    self._s.launcher_script_path,
                    "-SamplePath",
                    guest_path,
                    "-ExpectedSha256",
                    expected_sha256,
                    "-ExecutionMetaPath",
                    execution_meta_path,
                    "-PrivilegeMode",
                    privilege_mode,
                    "-UacTimeoutSeconds",
                    str(self._s.uac_timeout_seconds),
                    no_wait=True,
                    interactive=launch_interactive,
                )
            except VmwareError as exc:
                await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
                raise VmwareError(f"executing_sample: sample launch failed ({exc})") from None

            meta, wait_reason = await self._wait_for_launch(
                analysis_id, execution_meta_path, exec_expires
            )
            meta = meta or {}
            launch_status = str(meta.get("status") or "").lower()
            privilege_mode = str(meta.get("privilege_mode") or privilege_mode)
            elevation_required = _as_bool(meta.get("elevation_required"))
            account_is_admin = _as_bool(meta.get("account_is_admin"))
            token_elevated = _as_bool(meta.get("token_elevated"))
            meta_uac = str(meta.get("uac_status") or "").lower()
            if meta_uac in {
                "not_required",
                "awaiting_approval",
                "approved",
                "denied",
                "timed_out",
            }:
                uac_status = meta_uac

            if launch_status == "launched":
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
                return await self._observe_launched(
                    analysis_id=analysis_id,
                    pid=pid,
                    guest_path=guest_path,
                    observation_seconds=observation_seconds,
                    window_probe_path=window_probe_path,
                    steps=steps,
                    process_name=process_name,
                    launch_method=launch_method,
                    launched_at=launched_at,
                    privilege_mode=privilege_mode,
                    elevation_required=elevation_required,
                    uac_status=uac_status,
                    account_is_admin=account_is_admin,
                    token_elevated=token_elevated,
                )

            # The sample was not confirmed launched: denied, timed out, failed, or stopped while
            # the UAC prompt was open. Terminate any pending launcher/sample before cleanup.
            if wait_reason in {"uac_timeout", "manual_stop", "timeout"} or launch_status in {
                "denied",
                "failed",
            }:
                confirmed, still_pid = await self._terminate_launch(execution_meta_path, meta)
            else:
                confirmed, still_pid = (None, None)

            if wait_reason == "uac_timeout":
                stop_reason = "uac_timeout"
                exec_status = "failed"
                observation_reason = "uac_timeout"
                uac_status = "timed_out"
                exec_note = (
                    "the guest UAC elevation prompt was not approved within the bounded "
                    f"{self._s.uac_timeout_seconds}s timeout"
                )
            elif launch_status == "denied":
                stop_reason = "uac_denied"
                exec_status = "failed"
                observation_reason = "uac_denied"
                uac_status = "denied"
                exec_note = "the guest UAC elevation prompt was denied or cancelled"
            elif wait_reason == "manual_stop":
                stop_reason = "manual_stop"
                exec_status = "stopped"
                observation_reason = "manual_stop"
                exec_note = "the operator stopped the run while the launch/UAC prompt was pending"
            else:
                stop_reason = "launch_failed"
                exec_status = "failed"
                observation_reason = "launch_failed"
                exec_note = str(meta.get("error") or wait_reason or "sample launch failed")

            if confirmed is False:
                termination_attempted = True
                termination_confirmed = False
                process_running_at_end = True if still_pid else None
                exec_note = (
                    (exec_note + "; " if exec_note else "")
                    + "pending launcher/process termination could not be confirmed"
                )
            elif wait_reason in {"uac_timeout", "manual_stop", "timeout"}:
                termination_attempted = True
                # No execution.json at all means there was no PID to verify: treat the launch as
                # unconfirmed rather than claiming a clean stop.
                termination_confirmed = confirmed if confirmed is not None else False
                process_running_at_end = False if termination_confirmed else None
            elif launch_status in {"denied", "failed"}:
                termination_confirmed = confirmed if confirmed is not None else True
                process_running_at_end = False if termination_confirmed else None

            exec_ended = datetime.now(UTC)
            steps.append(
                DynamicStep(
                    name="execute_sample",
                    started_at=exec_started,
                    completed_at=exec_ended,
                    detail=(
                        f"not launched; status={exec_status}; stop_reason={stop_reason}; "
                        f"uac_status={uac_status}; privilege_mode={privilege_mode}"
                    ),
                )
            )
            steps.append(
                DynamicStep(
                    name="observe_execution",
                    started_at=exec_started,
                    completed_at=exec_ended,
                    detail=(
                        f"launch/UAC wait ended_reason={observation_reason}; "
                        f"process_running_after={process_running_at_end}"
                    ),
                )
            )
            execution_record = DynamicExecution(
                status=exec_status,  # type: ignore[arg-type]
                launch_method=launch_method,
                launched_at=launched_at,
                ended_at=exec_ended,
                planned_seconds=observation_seconds,
                stop_reason=stop_reason,
                pid=None,
                process_name=None,
                guest_sample_path=guest_path,
                privilege_mode=privilege_mode,  # type: ignore[arg-type]
                elevation_required=elevation_required,
                uac_status=uac_status,  # type: ignore[arg-type]
                account_is_admin=account_is_admin,
                token_elevated=token_elevated,
                termination_attempted=termination_attempted,
                termination_confirmed=termination_confirmed,
                process_running_at_end=process_running_at_end,
                note=exec_note,
            )
            await self._vm_state.set_execution_result(
                analysis_id,
                exec_status,
                process_running_at_end=process_running_at_end,
                process_state=(
                    "exited"
                    if process_running_at_end is False
                    else "running"
                    if process_running_at_end is True
                    else "unknown"
                ),
                termination_attempted=termination_attempted,
                termination_confirmed=termination_confirmed,
            )
            return execution_record, False
        except Exception:
            await self._emergency_cleanup(guest_path, analysis_id, cleanup_paths=cleanup_paths)
            raise

    async def _observe_launched(
        self,
        *,
        analysis_id: str,
        pid: int,
        guest_path: str,
        observation_seconds: int,
        window_probe_path: str,
        steps: list[DynamicStep],
        process_name: str,
        launch_method: str,
        launched_at: datetime,
        privilege_mode: str,
        elevation_required: bool | None,
        uac_status: str,
        account_is_admin: bool | None,
        token_elevated: bool | None,
    ) -> tuple[DynamicExecution, bool]:
        await self._vm_state.set_execution_process(
            analysis_id,
            pid,
            process_name,
            privilege_mode=privilege_mode,  # type: ignore[arg-type]
            uac_status=uac_status,  # type: ignore[arg-type]
            elevation_required=elevation_required,
            account_is_admin=account_is_admin,
            token_elevated=token_elevated,
        )

        # The launch is confirmed. Wait for the sample's interactive application window before
        # opening the manual inspection window: a UAC prompt or a slow starter means the program
        # is not yet ready for the operator. The wait is bounded and never activates the window.
        window_state, window_title = await self._wait_for_application_window(
            analysis_id=analysis_id,
            pid=pid,
            window_probe_path=window_probe_path,
        )

        # Reconcile the probe with the process list: a window that vanished because the process
        # exited must not open a manual inspection window.
        running = await self._is_guest_pid_running(pid)
        if window_state != "manual_stop" and running is False:
            if window_state != "exited":
                await self._vm_state.set_execution_window_state(
                    analysis_id,
                    "exited",
                    title=window_title,
                    checked_at=datetime.now(UTC),
                )
            window_state = "exited"

        window_checked = datetime.now(UTC)
        if window_state == "manual_stop":
            exec_status = "stopped"
            stop_reason = "manual_stop"
            process_running_at_end: bool | None = True if running is True else None
            termination_confirmed: bool | None = None
            exec_note = "the operator stopped the run while waiting for the application window"
        elif window_state == "exited":
            exec_status = "exited"
            stop_reason = "process_exited"
            process_running_at_end = False
            termination_confirmed = True
            exec_note = "the sample exited before its application window became available"
        elif window_state == "timeout":
            exec_status = "timed_out"
            stop_reason = "window_timeout"
            process_running_at_end = True if running is True else None
            termination_confirmed = None
            exec_note = (
                "the sample's application window did not become available within the bounded "
                f"{self._s.window_timeout_seconds}s timeout"
            )
        elif window_state == "ready":
            exec_status = "completed"
            stop_reason = "timeout"
            process_running_at_end = True if running is True else None
            termination_confirmed = None
            exec_note = "the sample was launched and its application window became available"
        else:  # defensive: the bounded wait only returns the states above
            exec_status = "completed" if running is not False else "exited"
            stop_reason = "timeout" if running is not False else "process_exited"
            process_running_at_end = True if running is True else None
            termination_confirmed = None
            exec_note = "the sample was launched; the application window state was unknown"

        exec_ended = datetime.now(UTC)
        steps.append(
            DynamicStep(
                name="execute_sample",
                started_at=launched_at,
                completed_at=exec_ended,
                detail=(
                    f"launched PID {pid} ({process_name}); status={exec_status}; "
                    f"stop_reason={stop_reason}; uac_status={uac_status}; "
                    f"window_state={window_state}; process_running={process_running_at_end}"
                ),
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
            privilege_mode=privilege_mode,  # type: ignore[arg-type]
            elevation_required=elevation_required,
            uac_status=uac_status,  # type: ignore[arg-type]
            account_is_admin=account_is_admin,
            token_elevated=token_elevated,
            termination_attempted=False,
            termination_confirmed=termination_confirmed,
            process_running_at_end=process_running_at_end,
            window_state=window_state,  # type: ignore[arg-type]
            window_title=window_title,
            window_checked_at=window_checked,
            note=exec_note,
        )
        await self._vm_state.set_execution_result(
            analysis_id,
            exec_status,
            process_running_at_end=process_running_at_end,
            process_state=(
                "exited" if running is False else "running" if running is True else "unknown"
            ),
            termination_attempted=False,
            termination_confirmed=termination_confirmed,
        )
        return execution_record, True

    async def _wait_for_application_window(
        self,
        *,
        analysis_id: str,
        pid: int,
        window_probe_path: str,
    ) -> tuple[str, str | None]:
        """Wait, within a bound, for the launched PID to expose an interactive application window.

        Returns (state, title). `state` is `ready` (window available), `timeout` (no window
        within `window_timeout_seconds`), `exited` (the process ended first), or `manual_stop`
        (the operator stopped while waiting). The fixed guest probe reports facts only: it never
        activates the window, clicks anything, or answers a UAC prompt.
        """
        deadline = datetime.now(UTC) + timedelta(seconds=self._s.window_timeout_seconds)
        await self._vm_state.set_execution_window_state(
            analysis_id, "waiting", checked_at=datetime.now(UTC)
        )
        await self._analyses.set_stage(analysis_id, "awaiting_app_window")

        last_title: str | None = None
        while True:
            if self._active_stop.is_set():
                await self._vm_state.set_execution_window_state(
                    analysis_id, "manual_stop", title=last_title, checked_at=datetime.now(UTC)
                )
                return "manual_stop", last_title

            report: dict | None = None
            try:
                await self._vm.probe_guest_window(pid, window_probe_path)
                report = await self._vm.read_guest_json(window_probe_path)
            except VmwareError:
                report = None

            if isinstance(report, dict):
                status = str(report.get("status") or "").lower()
                title = report.get("window_title")
                if isinstance(title, str) and title.strip():
                    last_title = title.strip()
                if status == "ready":
                    await self._vm_state.set_execution_window_state(
                        analysis_id, "ready", title=last_title, checked_at=datetime.now(UTC)
                    )
                    return "ready", last_title
                if status == "exited":
                    await self._vm_state.set_execution_window_state(
                        analysis_id, "exited", title=last_title, checked_at=datetime.now(UTC)
                    )
                    return "exited", last_title

            if datetime.now(UTC) >= deadline:
                await self._vm_state.set_execution_window_state(
                    analysis_id, "timeout", title=last_title, checked_at=datetime.now(UTC)
                )
                return "timeout", last_title

            # Wake quickly for a stop, but do not hammer the guest with probes.
            try:
                await asyncio.wait_for(
                    self._active_stop.wait(),
                    timeout=min(max(self._s.process_poll_seconds, 1), 3),
                )
            except TimeoutError:
                pass

    async def _wait_for_launch(
        self,
        analysis_id: str,
        execution_meta_path: str,
        exec_expires: datetime,
    ) -> tuple[dict | None, str]:
        """Poll the launcher's execution.json until launched, denied, failed, timeout, or stop."""
        began = datetime.now(UTC)
        # Allow a short grace for the guest PowerShell process to create the file. Once the
        # launcher itself reports a pending UAC prompt, the configured UAC bound applies.
        absolute_deadline = min(
            exec_expires,
            began + timedelta(seconds=max(self._s.uac_timeout_seconds, 10)),
        )
        uac_deadline = began + timedelta(seconds=self._s.uac_timeout_seconds)
        seen_meta = False
        prompted = False
        last_meta: dict | None = None
        while True:
            if self._active_stop.is_set():
                return last_meta, "manual_stop"
            try:
                meta = await self._vm.read_guest_json(execution_meta_path)
            except VmwareError:
                meta = None
            if meta is not None:
                last_meta = meta
                seen_meta = True
                status = str(meta.get("status") or "").lower()
                if status in {"launched", "denied", "failed"}:
                    # Trust only the launcher's own report. A slow launch is not evidence that
                    # a UAC prompt appeared; only the explicit awaiting_uac state is.
                    return meta, status
                if status == "awaiting_uac":
                    if not prompted:
                        prompted = True
                        await self._vm_state.set_uac_state(
                            analysis_id,
                            "awaiting_approval",
                            privilege_mode=self._s.expected_guest_privilege,
                            elevation_required=True,
                            account_is_admin=_as_bool(meta.get("account_is_admin")),
                            token_elevated=_as_bool(meta.get("token_elevated")),
                        )
            now = datetime.now(UTC)
            if now >= (uac_deadline if seen_meta else absolute_deadline):
                return last_meta, "uac_timeout"
            if now >= exec_expires:
                return last_meta, "timeout"
            # Wait a short poll interval, but wake immediately on "stop analysis".
            try:
                await asyncio.wait_for(self._active_stop.wait(), timeout=0.2)
                return last_meta, "manual_stop"
            except TimeoutError:
                pass

    async def _terminate_launch(
        self, execution_meta_path: str, meta: dict
    ) -> tuple[bool | None, int | None]:
        """Terminate a pending launcher and any sample it started, then verify they are gone."""
        candidates: set[int] = set()
        launcher_pid = _as_int(meta.get("launcher_pid"))
        if launcher_pid:
            candidates.add(launcher_pid)
        sample_pid = _as_int(meta.get("pid"))
        if sample_pid:
            candidates.add(sample_pid)
        for candidate in list(candidates):
            try:
                await self._vm.kill_guest_process(candidate)
            except VmwareError:
                pass

        # A launch may have completed while we were killing the blocked launcher. Read the file
        # once more and terminate any PID it now reports.
        try:
            fresh = await self._vm.read_guest_json(execution_meta_path)
        except VmwareError:
            fresh = None
        if fresh:
            for key in ("launcher_pid", "pid"):
                value = _as_int(fresh.get(key))
                if value:
                    candidates.add(value)
            if str(fresh.get("status") or "").lower() == "launched":
                value = _as_int(fresh.get("pid"))
                if value:
                    candidates.add(value)
                    try:
                        await self._vm.kill_guest_process(value)
                    except VmwareError:
                        pass

        if not candidates:
            return None, None
        still_pid: int | None = None
        for candidate in candidates:
            running = await self._is_guest_pid_running(candidate)
            if running is not False:
                still_pid = still_pid or candidate
        return (still_pid is None), still_pid

    async def _terminate_if_running(self, analysis_id: str, execution: DynamicExecution) -> None:
        """Safety check used by the post-execution stop action: kill a still-visible PID."""
        pid = execution.pid
        if pid is None or execution.termination_confirmed is True:
            return
        running = await self._is_guest_pid_running(pid)
        if running is False:
            execution.termination_confirmed = True
            execution.process_running_at_end = False
            execution.ended_at = datetime.now(UTC)
            if execution.status != "stopped":
                # It exited between the last monitor poll and this check. Report the natural
                # exit rather than implying the finish/expiry action terminated it.
                execution.status = "exited"
                execution.stop_reason = "process_exited"
            await self._vm_state.set_execution_result(
                analysis_id,
                execution.status,
                process_running_at_end=False,
                process_state="exited",
                termination_attempted=execution.termination_attempted,
                termination_confirmed=True,
            )
            return
        if running is None:
            execution.termination_attempted = True
            execution.termination_confirmed = False
            execution.process_running_at_end = None
            execution.ended_at = datetime.now(UTC)
            execution.note = (
                (execution.note + "; " if execution.note else "")
                + "guest process state could not be confirmed via listProcessesInGuest"
            )
            await self._vm_state.set_execution_result(
                analysis_id,
                execution.status,
                process_running_at_end=None,
                process_state="unknown",
                termination_attempted=True,
                termination_confirmed=False,
            )
            return
        execution.termination_attempted = True
        try:
            await self._vm.kill_guest_process(pid)
        except VmwareError as exc:
            execution.note = f"killProcessInGuest failed ({exc})"
        after = await self._is_guest_pid_running(pid)
        execution.termination_confirmed = after is False
        execution.process_running_at_end = not execution.termination_confirmed
        execution.ended_at = datetime.now(UTC)
        if not execution.termination_confirmed and not execution.note:
            execution.note = "guest process was still visible or unconfirmed after killProcessInGuest"
        await self._vm_state.set_execution_result(
            analysis_id,
            execution.status,
            process_running_at_end=execution.process_running_at_end,
            process_state="terminated" if execution.termination_confirmed else "running",
            termination_attempted=True,
            termination_confirmed=execution.termination_confirmed,
        )

    async def _is_guest_pid_running(self, pid: int) -> bool | None:
        try:
            procs = await self._vm.list_guest_processes()
        except VmwareError:
            return None
        return any(p.get("pid") == pid for p in procs)

    # ------------------------------------------------------------------ window coordination
    async def _wait_for_window(self, expires_at: datetime) -> str:
        """Wait for expiry, an explicit finish, or an explicit stop. Return the reason.

        Expiry only ends the post-execution window and leads to cleanup; it never launches the
        sample again and never implies consent for anything.
        """
        remaining = (expires_at - datetime.now(UTC)).total_seconds()
        if remaining <= 0:
            return "expired"
        stop_task = asyncio.create_task(self._active_stop.wait())
        finish_task = asyncio.create_task(self._active_finish.wait())
        try:
            done, _ = await asyncio.wait(
                {stop_task, finish_task},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (stop_task, finish_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(stop_task, finish_task, return_exceptions=True)
        if not done:
            return "expired"
        # A stop wins when both became ready together: it performs the stronger termination check.
        return "manual_stop" if stop_task in done else "manual_finish"

    # ------------------------------------------------------------------------ telemetry import
    async def _export_guest_telemetry(
        self,
        *,
        collector_state_path: str,
        steps: list[DynamicStep],
        step_name: str,
    ) -> str | None:
        """Run the reviewed collector's cumulative export and record the step.

        Returns a failure note (or None). A failed export never raises out of this helper: the
        subsequent import reports the missing data as a coverage gap instead of claiming silence.
        """
        began = datetime.now(UTC)
        note: str | None = None
        try:
            out = await self._vm.run_guest_powershell(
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
            detail = out or "guest Sysmon export completed"
        except VmwareError as exc:
            note = f"guest Sysmon export command failed ({exc})"
            detail = note
        steps.append(
            DynamicStep(
                name=step_name,
                started_at=began,
                completed_at=datetime.now(UTC),
                detail=detail,
            )
        )
        return note

    async def _collect_telemetry(
        self,
        analysis_id: str,
        *,
        phase: str | None = None,
        automated_keys: set[str] | None = None,
        fallback_note: str | None = None,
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
                phase=phase,
                automated_keys=automated_keys,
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
        if state.get("state") in {"executing", "observing", "inspecting", "collecting", "cleaning"}:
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

    # ------------------------------------------------------- finish / stop VM actions
    async def _publish_window_ended(self, reason: str) -> None:
        """Close the persisted manual window as soon as finish/stop is accepted.

        The initial telemetry export/import can still be running at that moment. Waiting for it
        before publishing the end would leave the UI showing an open window and a continuing
        countdown after the operator already acted. This only runs while the persisted state is
        still `inspecting`, so a concurrent end path cannot reopen or overwrite it.
        """
        state = await self._vm_state.get()
        if (
            not state
            or state.get("state") != "inspecting"
            or not state.get("analysis_id")
        ):
            return
        analysis_id = str(state["analysis_id"])
        await self._vm_state.mark_collecting(
            analysis_id, ended_at=datetime.now(UTC), reason=reason
        )
        self._active_phase = "collecting"
        await self._analyses.set_stage(analysis_id, "collecting_telemetry")

    async def finish_inspection(self) -> bool:
        """End the active post-execution manual inspection window and advance to cleanup.

        This is the explicit "finish manual inspection and clean up" action. It never resumes a
        window that this process does not own (for example after a restart).
        """
        if self._active_phase == "inspecting" and not self._active_stop.is_set():
            self._active_finish.set()
            await self._publish_window_ended("manual_finish")
            return True
        if self._active_phase is not None:
            raise VmwareError(
                "vm_finish_unavailable: no manual inspection window is currently open"
            )
        if self._lock.locked():
            raise VmwareError("dynamic_vm_busy: wait for the active sandbox run to finish")
        state = await self._vm_state.get()
        if state and state.get("state") == "quarantined":
            raise VmwareError(
                "vm_finish_unavailable: the VM is quarantined; use the stop-VM action to recover it"
            )
        if state and state.get("state") in {"executing", "observing", "inspecting", "collecting", "cleaning"}:
            raise VmwareError(
                "vm_finish_unavailable: no inspection window is owned by this backend; "
                "use the stop-VM action to recover the interrupted VM"
            )
        raise VmwareError("vm_finish_unavailable: no manual inspection window is open")

    async def stop_vm(self) -> bool:
        if self._active_phase is not None:
            self._active_stop.set()
            if self._active_phase == "inspecting":
                await self._publish_window_ended("manual_stop")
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
            if state and state.get("state") in {"executing", "observing", "inspecting", "collecting", "cleaning"}:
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
        if not state or state.get("state") not in {"executing", "observing", "inspecting", "collecting", "cleaning"}:
            return
        prev_state = state.get("state")
        analysis_id = state.get("analysis_id")
        guest_path = state.get("guest_path")
        cleanup_paths = state.get("cleanup_paths") or []
        is_exec = prev_state == "executing" or bool(state.get("execution_started_at"))
        reason = (
            "the backend restarted during final telemetry collection, so the VM state is uncertain"
            if prev_state == "collecting"
            else "the backend restarted during controlled sample execution, so the VM state is uncertain"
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
