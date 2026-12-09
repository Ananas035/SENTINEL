"""DynamicEngine: prepares the Windows analysis VM for one dynamic run.

For each run it does these steps, in order, and records each one with its time:
  1. Check the VMWARE_ settings in `.env` (stage `vm_prepare`).
  2. Restore the clean snapshot (stage `reverting_snapshot`). The snapshot is made once by you,
     by hand; this engine never creates one, and never snapshots after the sample is copied in.
  3. Check the VM's network adapter is host-only or an isolated custom network, and refuse
     otherwise (also stage `reverting_snapshot`; see vmware.py for what this check can and
     cannot prove).
  4. Power the VM on if it is not already running (stage `starting_vm`).
  5. Wait for VMware Tools in the guest (stage `waiting_for_tools`).
  6. Copy the stored sample into the guest, onto the Desktop of VMWARE_GUEST_USER unless
     VMWARE_GUEST_SAMPLE_DIR names another folder. It is named `SENTINEL-sample` with the
     uploaded file's extension preserved (stage `staging_sample`).
  7. Read the staged file back from the guest and compare its SHA-256 with the uploaded
     sample; a mismatch fails the run before anything is executed (stage `staging_sample`).
  8. Leave the VM running with the sample available for a manual inspection window, 10 minutes
     by default (`VMWARE_INSPECTION_SECONDS`). The stage is `inspection_window`; the run stays
     `running` and the window's start, expiry and remaining time are exposed by the API.
  9. If `VMWARE_GUEST_TELEMETRY_PATH` is set, read the reviewed collector's Sysmon JSONL export
     back from the guest and import it: normalize, deduplicate, persist the raw records in
     `dynamic_events`, and derive the process tree, connections, artifacts and coverage. A
     missing or unreadable export is recorded as a coverage gap; it never fails the run and is
     never reported as "nothing happened".
 10. When the window expires, or the stop-VM action is used, remove the staged sample and power
     the VM off (stage `cleaning_up`).
 11. Save a `DynamicResult` (see schemas/dynamic.py) and move to stage `dynamic_complete`.

Rules it enforces:
  - One run at a time uses the VM (a lock). A second dynamic run waits for the first.
  - Every run starts by restoring the clean snapshot, so a previous run's state never carries over.
  - The staged copy is hashed and compared with the uploaded sample before any execution;
    a mismatch fails the run and stores no result.
  - The sample is not executed and nothing is launched. The result says so: verdict
    `inconclusive`, coverage lists the gaps, and no behaviour is invented. Telemetry is imported
    only from an export the reviewed collector already wrote; it is never generated here.
  - The inspection window is persisted in MongoDB before it opens. A backend restart during the
    window (or during cleanup) is therefore detectable: the next startup force-stops the VM,
    quarantines it, and marks the interrupted run failed.
  - After the window the staged sample is deleted and the VM is powered off, so nothing is left
    behind. If that cleanup fails the result says `cleanup_failed` and the VM is quarantined.
  - A failed reset or a failed cleanup quarantines the VM: it is hard-powered-off and later runs
    refuse with `vm_quarantined`. The stop-VM action is the recovery: it force-stops the VM
    (removing the known sample when the guest is reachable) and clears the quarantine. The next
    run still restores the clean snapshot first, so a successful reset remains the real gate.
  - Any failure raises, and the pipeline marks the run failed with the step name and reason
    (for example "start_vm: vmrun start failed: ..."). Errors contain no password or host path.
  - If the settings are incomplete the run fails with `dynamic_not_configured` and names them.

Called by the job pipeline (app/jobs/pipeline.py) for runs whose mode is "dynamic".
Limits: never run against real VMware yet; the copy, file-existence check, hash check, inspection
window, telemetry import and cleanup are tested only with a vmrun stand-in and fixture exports.
The hash is computed on the host from the copy read back from the guest; no hash utility is run
inside the guest. Quarantine is persisted, but the engine assumes one backend process owns the VM.
"""

from __future__ import annotations

import asyncio
import ntpath
import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.core.config import VmwareSettings
from app.engines.dynamic import telemetry
from app.engines.dynamic.guacamole import GuacamoleSessionManager
from app.engines.dynamic.vmware import VmwareController, VmwareError, config_problems
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_event_repository import DynamicEventRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.dynamic import (
    DynamicCoverage,
    DynamicEnvironment,
    DynamicInspection,
    DynamicResult,
    DynamicStep,
    DynamicTelemetry,
)
from app.utils.filenames import safe_display_name

log = logging.getLogger(__name__)

_WINDOWS_INVALID_FILENAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def _guest_sample_filename(analysis: dict) -> str:
    name = safe_display_name(analysis.get("original_filename"))
    name = _WINDOWS_INVALID_FILENAME.sub("_", name).strip().rstrip(". ")
    extension = Path(name).suffix
    basename = "SENTINEL-sample"
    return f"{basename}{extension[:255 - len(basename)]}"


class DynamicEngine:
    def __init__(
        self,
        settings: VmwareSettings,
        results: ResultRepository,
        analyses: AnalysisRepository,
        vm_state: DynamicVmRepository,
        controller: VmwareController | None = None,
        events: DynamicEventRepository | None = None,
        guacamole_sessions: GuacamoleSessionManager | None = None,
    ) -> None:
        self._s = settings
        self._results = results
        self._analyses = analyses
        self._vm_state = vm_state
        self._events = events
        self._guacamole_sessions = guacamole_sessions
        self._vm = controller or VmwareController(settings)
        self._lock = asyncio.Lock()  # one run at a time uses the VM
        # Set while this process owns an inspection window. The persisted state in vm_state is
        # the source of truth for restarts and quarantine; these events coordinate the stop-VM
        # action with the run task so only the run task ever performs cleanup.
        self._inspection_phase: str | None = None  # "inspecting" | "cleaning"
        self._inspection_stop = asyncio.Event()
        self._inspection_done = asyncio.Event()
        self._inspection_stopped: bool | None = None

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
        guest_path = ntpath.join(self._s.sample_dir, _guest_sample_filename(analysis))
        expected_sha256 = analysis["sample_id"]

        steps: list[DynamicStep] = []
        inspection: DynamicInspection | None = None
        telemetry_bundle: telemetry.TelemetryBundle = telemetry.empty_bundle(
            telemetry.STATUS_NOT_CONFIGURED
        )
        cleanup_status = "not_cleaned"
        vm_state = "unknown"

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
            try:
                await step(
                    "reverting_snapshot", "restore_clean_snapshot", self._vm.revert_to_clean_snapshot(),
                    f"restored snapshot '{self._s.win_snapshot}'",
                )
            except VmwareError as exc:
                await self._quarantine(guest_path, f"the clean snapshot could not be restored ({exc})", analysis_id)
                raise VmwareError(f"{exc}; the VM is quarantined until the stop-VM action clears it") from None
            sample_staged = False
            try:
                await step("reverting_snapshot", "network_check", self._vm.ensure_network_isolated(), "adapter is not NAT or bridged")
                await step("starting_vm", "start_vm", self._vm.ensure_started())
                await step("waiting_for_tools", "wait_for_vmware_tools", self._vm.wait_for_tools(), "VMware Tools running")
                sample_staged = True
                await step(
                    "staging_sample", "copy_sample_to_guest", self._vm.copy_sample_to_guest(sample, guest_path),
                    f"copied and verified at {guest_path}",
                )
                await step("staging_sample", "verify_sample_hash", verify_hash())
            except VmwareError:
                await self._emergency_cleanup(guest_path, analysis_id, remove_sample=sample_staged)
                raise

            # ---------------------------------------------------------- manual inspection window
            inspection_started = datetime.now(UTC)
            inspection_expires = inspection_started + timedelta(seconds=self._s.inspection_seconds)
            self._inspection_stop = asyncio.Event()
            self._inspection_done = asyncio.Event()
            self._inspection_stopped = None
            self._inspection_phase = "inspecting"
            try:
                await self._vm_state.begin_inspection(
                    analysis_id, guest_path, inspection_started, inspection_expires
                )
            except Exception as exc:  # noqa: BLE001 - without a record a restart cannot recover safely
                self._inspection_phase = None
                self._inspection_done.set()
                await self._emergency_cleanup(guest_path, analysis_id)
                raise VmwareError(
                    f"inspection_window: could not persist the inspection state ({exc})"
                ) from None
            try:
                await self._analyses.set_stage(analysis_id, "inspection_window")
                end_reason = await self._wait_for_inspection(inspection_expires)
                inspection_ended = datetime.now(UTC)
                steps.append(
                    DynamicStep(
                        name="inspection_window",
                        started_at=inspection_started,
                        completed_at=inspection_ended,
                        detail=(
                            f"{self._s.inspection_seconds}s manual inspection window; "
                            f"{'stopped early' if end_reason == 'manual_stop' else 'ended at expiry'}; "
                            "the sample was not executed"
                        ),
                    )
                )
                # Import the collector's export while the VM (and its guest tools) are still up.
                # A missing or unreadable export is a gap, never a failed run and never silence.
                telemetry_bundle, telemetry_step = await self._collect_telemetry(analysis_id)
                if telemetry_step is not None:
                    steps.append(telemetry_step)
                await self._close_vnc_sessions(analysis_id, reason="Inspection window ended")
                self._inspection_phase = "cleaning"
                await self._vm_state.mark_cleaning(analysis_id)
                await self._analyses.set_stage(analysis_id, "cleaning_up")
                cleanup_began = datetime.now(UTC)
                try:
                    cleanup_status, vm_state = await self._cleanup(guest_path, analysis_id)
                except Exception as exc:  # noqa: BLE001 - never leave a failed cleanup unquarantined
                    await self._quarantine(
                        guest_path, f"cleanup failed unexpectedly ({exc})", analysis_id
                    )
                    cleanup_status, vm_state = "cleanup_failed", "unknown"
                self._inspection_stopped = cleanup_status == "clean"
                inspection = DynamicInspection(
                    started_at=inspection_started,
                    expires_at=inspection_expires,
                    ended_at=inspection_ended,
                    planned_seconds=self._s.inspection_seconds,
                    ended_early=end_reason == "manual_stop",
                )
                if cleanup_status == "clean":
                    steps.append(
                        DynamicStep(
                            name="cleanup",
                            started_at=cleanup_began,
                            completed_at=datetime.now(UTC),
                            detail="removed the staged sample and powered the VM off",
                        )
                    )
            except Exception:
                # An unexpected failure while the sample is staged: clean up and quarantine on failure.
                await self._emergency_cleanup(guest_path, analysis_id)
                raise
            finally:
                self._inspection_phase = None
                self._inspection_done.set()

        if cleanup_status == "clean":
            reason = (
                f"The sample was copied into the VM, verified, and made available for a "
                f"{self._s.inspection_seconds}s manual inspection window without being executed; "
                "it was then removed and the VM powered off."
            )
        else:
            reason = (
                f"The sample was copied into the VM and verified, and made available for a "
                f"{self._s.inspection_seconds}s manual inspection window without being executed; "
                "cleanup did not complete, so the VM is quarantined and the sample may still be present."
            )

        sources, gaps = telemetry.coverage_entries(
            telemetry_bundle.summary, sample_executed=False
        )
        result = DynamicResult(
            analysis_id=analysis_id,
            sample_sha256=analysis["sample_id"],
            verdict_reasons=[reason],
            cleanup_status=cleanup_status,
            inspection=inspection,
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
                limitations=[
                    {
                        "name": "guest_copy",
                        "text": "the SHA-256 of the copy read back from the guest was compared with the uploaded sample before any execution",
                    },
                    {
                        "name": "network_check",
                        "text": "only the adapter type in the .vmx file was checked; it does not prove the VM is isolated",
                    },
                    {
                        "name": "inspection_window",
                        "text": "the sample was left on the guest desktop for manual inspection but was not executed by Sentinel; any imported events come from the collector's export, not from a launch performed here",
                    },
                    {
                        "name": "telemetry",
                        "text": "events are imported only from the reviewed collector's Sysmon JSONL export; the export contract is not verified against real Sysmon output, and a missing export is reported as a gap",
                    },
                    {
                        "name": "cleanup",
                        "text": "the staged sample's deletion was checked in the guest and the VM was confirmed powered off; this does not prove the guest is otherwise unchanged",
                    },
                ],
            ),
            started_at=started,
            completed_at=datetime.now(UTC),
        )
        await self._results.insert_dynamic(result.model_dump())
        await self._analyses.set_stage(analysis_id, "dynamic_complete")
        log.info(
            "dynamic_vm_prepared",
            extra={
                "analysis_id": analysis_id,
                "sample_id": analysis["sample_id"],
                "inspection_seconds": self._s.inspection_seconds,
                "cleanup_status": cleanup_status,
                "telemetry_status": telemetry_bundle.summary["status"],
            },
        )

    # ------------------------------------------------------------------ inspection coordination
    async def _wait_for_inspection(self, expires_at: datetime) -> str:
        """Wait for the window to expire or the stop-VM action to end it. Return the reason."""
        remaining = (expires_at - datetime.now(UTC)).total_seconds()
        if remaining <= 0:
            return "expired"
        try:
            await asyncio.wait_for(self._inspection_stop.wait(), timeout=remaining)
            return "manual_stop"
        except TimeoutError:
            return "expired"

    # ------------------------------------------------------------------------ telemetry import
    async def _collect_telemetry(
        self, analysis_id: str
    ) -> tuple[telemetry.TelemetryBundle, DynamicStep | None]:
        """Read and persist the guest telemetry export. Never raises; failures become gaps.

        The export is produced by the reviewed guest collector, not by this engine. When no path
        is configured this returns `not_configured` and adds no step. A missing file, an
        oversized file, a parse problem or a database error downgrades the bundle to
        `unavailable`, so the result never claims telemetry it did not store.
        """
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
            bundle = telemetry.empty_bundle(
                telemetry.STATUS_UNAVAILABLE,
                source=guest_path,
                note=f"the guest telemetry export could not be read ({exc})",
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
        """Do not start a run if the persisted state is quarantined or a window never finished."""
        state = await self._vm_state.get()
        if not state:
            return
        if state.get("state") == "quarantined":
            reason = state.get("quarantine_reason") or "the VM needs recovery"
            raise VmwareError(
                f"vm_quarantined: {reason}. Use the stop-VM action to force the VM off and clear "
                "the quarantine before another dynamic run."
            )
        if state.get("state") in {"inspecting", "cleaning"}:
            # Startup recovery normally turns this into a quarantine. If it did not run (for
            # example a cancelled task in a still-running process), be just as careful here.
            reason = "a previous manual inspection window did not finish"
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                reason = f"{reason}; the forced power-off also failed ({exc})"
            await self._vm_state.quarantine(
                reason, state.get("guest_path"), state.get("analysis_id")
            )
            raise VmwareError(
                f"vm_quarantined: {reason}. Use the stop-VM action to recover before another dynamic run."
            )

    # ------------------------------------------------------------------------- quarantine paths
    async def _close_vnc_sessions(self, analysis_id: str, *, reason: str) -> None:
        if self._guacamole_sessions is not None:
            await self._guacamole_sessions.close_for_analysis(analysis_id, reason=reason)

    async def _quarantine(self, guest_path: str, reason: str, analysis_id: str) -> None:
        """Stop using the VM after a failed reset or cleanup: hard power it off and remember why."""
        await self._close_vnc_sessions(analysis_id, reason="Sandbox VM quarantined")
        try:
            await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            reason = f"{reason}; the forced power-off also failed ({exc})"
        await self._vm_state.quarantine(reason, guest_path, analysis_id)
        log.warning("dynamic_vm_quarantined", extra={"reason": reason})

    async def _emergency_cleanup(
        self, guest_path: str, analysis_id: str, *, remove_sample: bool = True
    ) -> None:
        """Remove any staged sample; leave a clean VM running and quarantine failed cleanup."""
        await self._close_vnc_sessions(analysis_id, reason="Sandbox emergency cleanup")
        reason = None
        if remove_sample:
            try:
                await self._vm.remove_sample_from_guest(guest_path)
            except VmwareError as exc:
                reason = f"the staged sample could not be removed ({exc})"
        if reason:
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                reason = f"{reason}; the VM could not be powered off ({exc})"
            await self._vm_state.quarantine(reason, guest_path, analysis_id)
            log.warning("dynamic_vm_quarantined", extra={"reason": reason})
        else:
            await self._vm_state.finish_inspection()

    async def _cleanup(self, guest_path: str, analysis_id: str) -> tuple[str, str]:
        """Remove the sample and power the VM off after the inspection window.

        Returns (cleanup_status, vm_state). A failure is reported as `cleanup_failed` and sets
        the quarantine, so the next run cannot silently reuse a guest that may still hold the
        sample. Soft stop is the default; `VMWARE_CLEANUP_STOP_MODE=hard` skips graceful guest
        shutdown for faster turnaround when snapshots are always reverted.
        """
        reason = None
        try:
            await self._vm.remove_sample_from_guest(guest_path)
        except VmwareError as exc:
            reason = f"the staged sample could not be removed ({exc})"
        use_hard = self._s.cleanup_stop_mode == "hard"
        try:
            await self._vm.stop_vm(force=use_hard)
        except VmwareError as exc:
            if use_hard:
                reason = reason or f"the VM could not be powered off ({exc})"
            else:
                try:
                    await self._vm.stop_vm(force=True)
                except VmwareError as exc2:
                    reason = reason or f"the VM could not be powered off ({exc2})"
        if reason:
            await self._vm_state.quarantine(reason, guest_path, analysis_id)
            log.warning("dynamic_cleanup_failed", extra={"reason": reason})
            return "cleanup_failed", "unknown"
        await self._vm_state.finish_inspection()
        return "clean", "stopped"

    # ----------------------------------------------------------------------------- stop-VM action
    async def stop_vm(self) -> bool:
        # An open window: ask the run task to clean up and wait for it. Only the run task ever
        # deletes the sample, so a timer expiry and a manual stop cannot clean up twice.
        if self._inspection_phase is not None:
            self._inspection_stop.set()
            await self._inspection_done.wait()
            if self._inspection_stopped is None:
                raise VmwareError("vm_stop_failed: the inspection ended without a cleanup result")
            if not self._inspection_stopped:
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
            if state and state.get("state") in {"inspecting", "cleaning"}:
                return await self._recover_stale_inspection(state)
            return await self._vm.stop_vm()

    async def _recover_quarantine(self, state: dict) -> bool:
        """Recovery from quarantine: force the VM off, removing the known sample when reachable."""
        guest_path = state.get("guest_path")
        if guest_path:
            try:
                await self._vm.remove_sample_from_guest(guest_path)
            except VmwareError as exc:
                log.warning("dynamic_quarantine_sample_not_removed", extra={"reason": str(exc)})
        stopped = await self._vm.stop_vm(force=True)
        await self._vm_state.clear_quarantine()
        log.info("dynamic_vm_quarantine_cleared")
        return stopped

    async def _recover_stale_inspection(self, state: dict) -> bool:
        """Clean up an inspection record that no in-process run owns (for example after a crash)."""
        reason = None
        guest_path = state.get("guest_path")
        if guest_path:
            try:
                await self._vm.remove_sample_from_guest(guest_path)
            except VmwareError as exc:
                reason = f"the staged sample could not be removed ({exc})"
        try:
            stopped = await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            reason = reason or f"the VM could not be force-stopped ({exc})"
            stopped = False
        if reason:
            await self._vm_state.quarantine(reason, guest_path, state.get("analysis_id"))
            raise VmwareError(f"vm_stop_failed: {reason}")
        await self._vm_state.finish_inspection()
        log.info("dynamic_stale_inspection_cleared")
        return stopped

    async def recover_interrupted(self) -> None:
        """Startup recovery: a window or cleanup left open by a dead process is not trusted.

        The VM is force-stopped and quarantined, and the run is marked failed with
        `inspection_interrupted`. New dynamic runs stay blocked until the stop-VM action clears
        the quarantine. This is deliberately conservative: even a successful forced power-off
        cannot prove the sample was removed before the process died.
        """
        state = await self._vm_state.get()
        if not state or state.get("state") not in {"inspecting", "cleaning"}:
            return
        analysis_id = state.get("analysis_id")
        guest_path = state.get("guest_path")
        reason = "the backend restarted during the manual inspection window, so the VM state is uncertain"
        if config_problems(self._s):
            reason = f"{reason}; the VM settings are incomplete"
        else:
            if guest_path:
                try:
                    await self._vm.remove_sample_from_guest(guest_path)
                except VmwareError as exc:
                    reason = f"{reason}; the staged sample could not be removed ({exc})"
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                reason = f"{reason}; the VM could not be force-stopped ({exc})"
        await self._vm_state.quarantine(reason, guest_path, analysis_id)
        if analysis_id:
            doc = await self._analyses.get_internal(analysis_id)
            if doc and doc.get("status") in {"queued", "running"}:
                await self._analyses.set_failed(
                    analysis_id,
                    f"inspection_interrupted: {reason}. Use the stop-VM action to recover.",
                    stage="inspection_window",
                )
        log.warning(
            "dynamic_inspection_interrupted",
            extra={"analysis_id": analysis_id, "reason": reason},
        )
