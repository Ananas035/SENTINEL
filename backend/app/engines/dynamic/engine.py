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
  8. Save a `DynamicResult` (see schemas/dynamic.py) and move to stage `dynamic_complete`.

Rules it enforces:
  - One run at a time uses the VM (a lock). A second dynamic run waits for the first.
  - Every run starts by restoring the clean snapshot, so a previous run's state never carries over.
  - The staged copy is hashed and compared with the uploaded sample before any execution;
    a mismatch fails the run and stores no result.
  - The sample is not executed and nothing is observed yet. The result says so: verdict
    `inconclusive`, coverage lists the gaps, and no behaviour is invented.
  - After the run the VM is left running with the sample inside (`cleanup_status: not_cleaned`)
    so you can look at it. The next run restores the clean snapshot first.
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

        async with self._lock:
            await step(
                "reverting_snapshot", "restore_clean_snapshot", self._vm.revert_to_clean_snapshot(),
                f"restored snapshot '{self._s.win_snapshot}'",
            )
            await step("reverting_snapshot", "network_check", self._vm.ensure_network_isolated(), "adapter is not NAT or bridged")
            await step("starting_vm", "start_vm", self._vm.ensure_started())
            await step("waiting_for_tools", "wait_for_vmware_tools", self._vm.wait_for_tools(), "VMware Tools running")
            await step(
                "staging_sample", "copy_sample_to_guest", self._vm.copy_sample_to_guest(sample, guest_path),
                f"copied and verified at {guest_path}",
            )
            await step("staging_sample", "verify_sample_hash", verify_hash())

        result = DynamicResult(
            analysis_id=analysis_id,
            sample_sha256=analysis["sample_id"],
            verdict_reasons=[
                "The sample was copied into the VM but not executed, so nothing was observed. "
                "Execution and telemetry are not implemented yet."
            ],
            environment=DynamicEnvironment(
                vm_name=Path(self._s.win_vmx_path).stem,
                snapshot=self._s.win_snapshot,
                guest_sample_path=guest_path,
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
                ],
            ),
            started_at=started,
            completed_at=datetime.now(UTC),
        )
        await self._results.insert_dynamic(result.model_dump())
        await self._analyses.set_stage(analysis_id, "dynamic_complete")
        log.info("dynamic_vm_prepared", extra={"analysis_id": analysis_id, "sample_id": analysis["sample_id"]})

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
            return await self._vm.stop_vm()