"""The stored result of a dynamic run, as it exists today (the VM is prepared, nothing is executed).

Saved by `DynamicEngine` in the `dynamic_results` collection and returned by the API as the
`dynamic_result` field of a run. The result page already reads the planned final shape, so the
field names below (`dynamic_verdict`, `verdict_reasons`, `stop_reason`, `processing_status`,
`cleanup_status`, `environment`, `coverage`, `findings`) are the ones it expects.

What this version records:
- `steps`: each successful VM step (restore snapshot, network check, start, wait for VMware
  Tools, copy sample, verify the sample's SHA-256, the manual inspection window, cleanup) with
  its start and end time. A failed step produces no result; the run is marked failed with the
  step name in its error.
- `inspection`: when the manual inspection window opened and was due to close, when it actually
  ended, and whether it was stopped early. The sample is not executed during the window.
- `environment`: the guest OS, the VM's file name without its folder, the snapshot name, the
  path of the sample inside the guest and the VM's power state. No host file system path is ever
  stored.
- `dynamic_verdict` is always `inconclusive` and `coverage` lists what was not done, because the
  sample is not executed yet. No behaviour, process or network data is invented.
- `cleanup_status` is `clean` when the staged sample was removed and the VM powered off, or
  `cleanup_failed` when that did not work (the VM is then quarantined until the stop-VM action
  clears it). Older results may still say `not_cleaned`.

Later phases add the executed behaviour, telemetry, process tree and the real verdict policy
to this same document shape.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = "dynamic-0.1"


class DynamicStep(BaseModel):
    name: str
    status: Literal["success"] = "success"
    started_at: datetime
    completed_at: datetime
    detail: str | None = None


class DynamicEnvironment(BaseModel):
    guest_os: str = "windows"
    hypervisor: str = "vmware-workstation"
    vm_name: str
    snapshot: str
    guest_sample_path: str
    vm_state: str = "running"


class DynamicCoverage(BaseModel):
    profile_version: str = "vm-staging-v0"
    required_gate_passed: bool = False
    sources: list[dict[str, Any]] = Field(default_factory=list)
    gaps: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[dict[str, Any]] = Field(default_factory=list)


class DynamicInspection(BaseModel):
    """The manual inspection window: the VM was running with the staged sample available."""

    started_at: datetime
    expires_at: datetime
    ended_at: datetime
    planned_seconds: int
    ended_early: bool = False


class DynamicResult(BaseModel):
    schema_version: str = SCHEMA_VERSION
    analysis_id: str
    result_revision: int = 1
    sample_sha256: str
    dynamic_verdict: Literal["malicious", "suspicious", "no_threats_detected", "inconclusive"] = "inconclusive"
    verdict_reasons: list[str] = Field(default_factory=list)
    stop_reason: str = "not_executed"
    processing_status: str = "not_applicable"
    cleanup_status: str = "not_cleaned"
    inspection: DynamicInspection | None = None
    environment: DynamicEnvironment
    steps: list[DynamicStep]
    coverage: DynamicCoverage
    findings: list[dict[str, Any]] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
