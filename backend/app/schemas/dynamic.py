"""The stored result of a dynamic run, as it exists today (the VM is prepared, nothing is executed).

Saved by `DynamicEngine` in the `dynamic_results` collection and returned by the API as the
`dynamic_result` field of a run. The result page already reads the planned final shape, so the
field names below (`dynamic_verdict`, `verdict_reasons`, `stop_reason`, `processing_status`,
`cleanup_status`, `environment`, `coverage`, `findings`) are the ones it expects.

What this version records:
- `steps`: each successful VM step (restore snapshot, network check, start, wait for VMware
  Tools, copy sample, verify the sample's SHA-256, the manual inspection window, optional guest
  telemetry import, cleanup) with its start and end time. A failed step produces no result; the
  run is marked failed with the step name in its error.
- `inspection`: when the manual inspection window opened and was due to close, when it actually
  ended, and whether it was stopped early. The sample is not executed during the window.
- `environment`: the guest OS, the VM's file name without its folder, the snapshot name, the
  path of the sample inside the guest and the VM's power state. No host file system path is ever
  stored.
- `telemetry`: the status of the optional guest Sysmon JSONL import (`collected`, `empty`,
  `unavailable`, `not_configured`), its event count and categories, and the time range. A
  missing export is a coverage gap, never "nothing happened".
- `process_tree`, `network_analysis`, `artifacts`: built only from events the export actually
  contains. When no export is imported they are empty, and no process is labelled as sample
  lineage.
- `dynamic_verdict` is always `inconclusive` and `coverage` lists what was not done, because the
  sample is not executed yet. No behaviour, process or network data is invented.
- `cleanup_status` is `clean` when the staged sample was removed and the VM powered off, or
  `cleanup_failed` when that did not work (the VM is then quarantined until the stop-VM action
  clears it). Older results may still say `not_cleaned`.

Later phases add the controlled execution and verdict policy to this same document shape.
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
    """A manual inspection window: the VM was running with the staged sample available."""

    started_at: datetime
    expires_at: datetime
    ended_at: datetime
    planned_seconds: int
    ended_early: bool = False
    # Why the window closed: expiry, the operator stopped/cleaned up, the operator finished and
    # continued, or expiry explicitly continued because auto execution was enabled.
    ended_reason: Literal["expired", "manual_stop", "manual_continue", "auto_continue"] = "expired"
    phase: Literal["pre_execution", "post_execution"] = "pre_execution"


class DynamicTelemetry(BaseModel):
    """What happened when the optional guest Sysmon JSONL export was imported."""

    status: Literal["collected", "empty", "unavailable", "not_configured"] = "not_configured"
    source: str | None = None
    event_count: int = 0
    malformed_lines: int = 0
    truncated: bool = False
    categories: dict[str, int] = Field(default_factory=dict)
    first_event_at: str | None = None
    last_event_at: str | None = None
    note: str | None = None


class DynamicPreflightCheck(BaseModel):
    name: str
    status: Literal["passed", "failed", "blocked", "skipped"]
    detail: str | None = None


class DynamicPreflight(BaseModel):
    status: Literal["passed", "blocked", "not_run"] = "not_run"
    checked_at: datetime | None = None
    blocked_reason: str | None = None
    isolation_verified: bool = False
    checks: list[DynamicPreflightCheck] = Field(default_factory=list)


class DynamicExecution(BaseModel):
    status: Literal["not_executed", "completed", "exited", "timed_out", "stopped", "failed"] = "not_executed"
    launch_method: str | None = None
    launched_at: datetime | None = None
    ended_at: datetime | None = None
    planned_seconds: int | None = None
    stop_reason: str = "not_executed"
    pid: int | None = None
    process_name: str | None = None
    guest_sample_path: str | None = None
    termination_attempted: bool = False
    termination_confirmed: bool | None = None
    note: str | None = None


class DynamicCleanup(BaseModel):
    status: Literal["clean", "cleanup_failed", "not_cleaned"] = "not_cleaned"
    sample_removed: bool | None = None
    artifacts_removed: bool | None = None
    vm_stopped: bool | None = None
    quarantined: bool = False
    detail: str | None = None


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
    preflight: DynamicPreflight | None = None
    execution: DynamicExecution | None = None
    cleanup: DynamicCleanup | None = None
    inspection: DynamicInspection | None = None
    post_execution_inspection: DynamicInspection | None = None
    telemetry: DynamicTelemetry | None = None
    environment: DynamicEnvironment
    steps: list[DynamicStep]
    coverage: DynamicCoverage
    findings: list[dict[str, Any]] = Field(default_factory=list)
    process_tree: dict[str, Any] = Field(default_factory=dict)
    network_analysis: dict[str, Any] = Field(default_factory=dict)
    artifacts: dict[str, list[Any]] = Field(default_factory=dict)
    started_at: datetime
    completed_at: datetime
