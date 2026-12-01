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
  8. Remove the staged sample from the guest and power the VM off (stage `cleaning_up`).
  9. Save a `DynamicResult` (see schemas/dynamic.py) and move to stage `dynamic_complete`.

Rules it enforces:
  - One run at a time uses the VM (a lock). A second dynamic run waits for the first.
  - Every run starts by restoring the clean snapshot, so a previous run's state never carries over.
  - The staged copy is hashed and compared with the uploaded sample before any execution;
    a mismatch fails the run and stores no result.
  - The sample is not executed and nothing is observed yet. The result says so: verdict
    `inconclusive`, coverage lists the gaps, and no behaviour is invented.
  - After the run the staged sample is deleted and the VM is powered off, so nothing is left
    behind. If that cleanup fails the result says `cleanup_failed` and the VM is quarantined.
  - A failed reset or a failed cleanup quarantines the VM: it is hard-powered-off and later runs
    refuse with `vm_quarantined`. The stop-VM action is the recovery: it force-stops the VM
    (removing the known sample when the guest is reachable) and clears the quarantine. The next
    run still restores the clean snapshot first, so a successful reset remains the real gate.
  - Any failure raises, and the pipeline marks the run failed with the step name and reason
    (for example "start_vm: vmrun start failed: ..."). Errors contain no password or host path.
  - If the settings are incomplete the run fails with `dynamic_not_configured` and names them.

Called by the job pipeline (app/jobs/pipeline.py) for runs whose mode is "dynamic".
Limits: never run against real VMware yet; the copy, file-existence check and hash check are
tested only with a vmrun stand-in. The hash is computed on the host from the copy read back
from the guest; no hash utility is run inside the guest.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from pathlib import Path

from app.core.config import VmwareSettings
from app.engines.dynamic.vmware import VmwareController, VmwareError, config_problems
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.dynamic import DynamicCoverage, DynamicEnvironment, DynamicResult, DynamicStep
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
        controller: VmwareController | None = None,
    ) -> None:
        self._s = settings
        self._results = results
        self._analyses = analyses
        self._vm = controller or VmwareController(settings)
        self._lock = asyncio.Lock()  # one run at a time uses the VM
        # Set when a reset or cleanup fails; later runs refuse until the stop-VM action clears it.
        self._quarantine_reason: str | None = None
        self._quarantine_guest_path: str | None = None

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
        guest_path = f"{self._s.sample_dir}\\{_guest_sample_filename(analysis)}"
        expected_sha256 = analysis["sample_id"]

        steps: list[DynamicStep] = []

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

        cleanup_status = "not_cleaned"
        vm_state = "unknown"
        async with self._lock:
            if self._quarantine_reason:
                raise VmwareError(
                    f"vm_quarantined: {self._quarantine_reason}. Use the stop-VM action to remove "
                    "the staged sample and force the VM off before another dynamic run."
                )
            try:
                await step(
                    "reverting_snapshot", "restore_clean_snapshot", self._vm.revert_to_clean_snapshot(),
                    f"restored snapshot '{self._s.win_snapshot}'",
                )
            except VmwareError as exc:
                await self._quarantine(guest_path, f"the clean snapshot could not be restored ({exc})")
                raise VmwareError(f"{exc}; the VM is quarantined until the stop-VM action clears it") from None
            try:
                await step("reverting_snapshot", "network_check", self._vm.ensure_network_isolated(), "adapter is not NAT or bridged")
                await step("starting_vm", "start_vm", self._vm.ensure_started())
                await step("waiting_for_tools", "wait_for_vmware_tools", self._vm.wait_for_tools(), "VMware Tools running")
                await step(
                    "staging_sample", "copy_sample_to_guest", self._vm.copy_sample_to_guest(sample, guest_path),
                    f"copied and verified at {guest_path}",
                )
                await step("staging_sample", "verify_sample_hash", verify_hash())
            except VmwareError:
                await self._emergency_cleanup(guest_path)
                raise
            await self._analyses.set_stage(analysis_id, "cleaning_up")
            cleanup_began = datetime.now(UTC)
            cleanup_status, vm_state = await self._cleanup(guest_path)
            if cleanup_status == "clean":
                steps.append(
                    DynamicStep(
                        name="cleanup",
                        started_at=cleanup_began,
                        completed_at=datetime.now(UTC),
                        detail="removed the staged sample and powered the VM off",
                    )
                )

        result = DynamicResult(
            analysis_id=analysis_id,
            sample_sha256=analysis["sample_id"],
            verdict_reasons=[
                "The sample was copied into the VM, verified, and removed without being executed, "
                "so nothing was observed. Execution and telemetry are not implemented yet."
            ],
            cleanup_status=cleanup_status,
            environment=DynamicEnvironment(
                vm_name=Path(self._s.win_vmx_path).stem,
                snapshot=self._s.win_snapshot,
                guest_sample_path=guest_path,
                vm_state=vm_state,
            ),
            steps=steps,
            coverage=DynamicCoverage(
                gaps=[
                    {"name": "sample_execution", "status": "not implemented yet"},
                    {"name": "sysmon_telemetry", "status": "not collected"},
                    {"name": "network_capture", "status": "not collected"},
                ],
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
                        "name": "cleanup",
                        "text": "the staged sample was deleted and the VM powered off; this does not prove the guest is otherwise unchanged",
                    },
                ],
            ),
            started_at=started,
            completed_at=datetime.now(UTC),
        )
        await self._results.insert_dynamic(result.model_dump())
        await self._analyses.set_stage(analysis_id, "dynamic_complete")
        log.info("dynamic_vm_prepared", extra={"analysis_id": analysis_id, "sample_id": analysis["sample_id"]})

    async def _quarantine(self, guest_path: str, reason: str) -> None:
        """Stop using the VM after a failed reset: hard power it off and remember why."""
        self._quarantine_reason = reason
        self._quarantine_guest_path = guest_path
        try:
            await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            self._quarantine_reason = f"{reason}; the forced power-off also failed ({exc})"
        log.warning("dynamic_vm_quarantined", extra={"reason": self._quarantine_reason})

    async def _emergency_cleanup(self, guest_path: str) -> None:
        """Best-effort cleanup after a failed step; quarantine only if it does not work."""
        reason = None
        try:
            await self._vm.remove_sample_from_guest(guest_path)
        except VmwareError as exc:
            reason = f"the staged sample could not be removed ({exc})"
        try:
            await self._vm.stop_vm(force=True)
        except VmwareError as exc:
            reason = reason or f"the VM could not be powered off ({exc})"
        if reason:
            self._quarantine_reason = reason
            self._quarantine_guest_path = guest_path
            log.warning("dynamic_vm_quarantined", extra={"reason": reason})

    async def _cleanup(self, guest_path: str) -> tuple[str, str]:
        """Remove the sample and power the VM off after a successful run.

        Returns (cleanup_status, vm_state). A failure is reported as `cleanup_failed` and sets
        the quarantine, so the next run cannot silently reuse a guest that may still hold the
        sample. A successful soft stop is preferred; a hard stop is the fallback.
        """
        reason = None
        try:
            await self._vm.remove_sample_from_guest(guest_path)
        except VmwareError as exc:
            reason = f"the staged sample could not be removed ({exc})"
        try:
            await self._vm.stop_vm()
        except VmwareError:
            try:
                await self._vm.stop_vm(force=True)
            except VmwareError as exc:
                reason = reason or f"the VM could not be powered off ({exc})"
        if reason:
            self._quarantine_reason = reason
            self._quarantine_guest_path = guest_path
            log.warning("dynamic_cleanup_failed", extra={"reason": reason})
            return "cleanup_failed", "unknown"
        return "clean", "stopped"

    async def stop_vm(self) -> bool:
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
            if self._quarantine_reason is None:
                return await self._vm.stop_vm()
            # Recovery from quarantine: force the VM off, removing the known sample when the
            # guest is reachable, then clear. The next run still resets the snapshot first.
            guest_path = self._quarantine_guest_path
            if guest_path:
                try:
                    await self._vm.remove_sample_from_guest(guest_path)
                except VmwareError as exc:
                    log.warning("dynamic_quarantine_sample_not_removed", extra={"reason": str(exc)})
            stopped = await self._vm.stop_vm(force=True)
            self._quarantine_reason = None
            self._quarantine_guest_path = None
            log.info("dynamic_vm_quarantine_cleared")
            return stopped