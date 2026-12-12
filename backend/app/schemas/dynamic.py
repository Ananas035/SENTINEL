"""The stored result of a dynamic run.

Saved by `DynamicEngine` in the `dynamic_results` collection and returned by the API as the
`dynamic_result` field of a run. The result page reads this shape directly.

What this version records:
- `steps`: each successful VM step (restore snapshot, network check, start, wait for VMware
  Tools, copy sample, verify the sample's SHA-256, fail-closed preflight, collector start,
  launch, observation, post-execution inspection, telemetry import, cleanup) with its start and
  end time. A failed step produces no result; the run is marked failed with the step name in
  its error.
- `observation`: the bounded automated-execution window after launch (planned seconds, why it
  ended, and whether the guest process was still visible afterwards).
- `inspection`: the single post-execution manual window. Execution has already happened when it
  opens; it never opens before execution. If the sample exited by itself it is shown as exited;
  if it was still running at the observation bound it stays running for inspection and is
  terminated during cleanup. The VM stays running for inspection until the operator finishes,
  stops, or the window expires.
- `environment`: the guest OS, the VM's file name without its folder, the snapshot name, the
  path of the sample inside the guest and the VM's power state. No host file system path is ever
  stored.
- `telemetry`: the status of the guest Sysmon JSONL import (`collected`, `empty`, `unavailable`,
  `not_configured`), its event count and categories, and the time range. `phases` distinguishes
  events imported after automated execution from events imported after the manual window; it is
  a temporal attribution, not proof that the sample caused an event. Missing exports are
  coverage gaps, never "nothing happened".
- `process_tree`, `network_analysis`, `artifacts`: built only from events the export actually
  contains. No process is labelled as sample lineage.
- `dynamic_verdict` is always `inconclusive` and `coverage` lists what was not done. No
  behaviour, process or network data is invented.
- `cleanup_status` is `clean` when the staged sample was removed and the VM powered off, or
  `cleanup_failed` when that did not work (the VM is then quarantined until the stop-VM action
  clears it). Older results may still say `not_cleaned`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = "dynamic-0.2"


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
    # The configured guest role that the preflight verified (standard or administrator).
    privilege_mode: Literal["standard", "administrator"] | None = None


class DynamicCoverage(BaseModel):
    profile_version: str = "vm-staging-v0"
    required_gate_passed: bool = False
    sources: list[dict[str, Any]] = Field(default_factory=list)
    gaps: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[dict[str, Any]] = Field(default_factory=list)


class DynamicInspection(BaseModel):
    """The single manual inspection window. New runs only open it after execution."""

    started_at: datetime
    expires_at: datetime
    ended_at: datetime
    planned_seconds: int
    ended_early: bool = False
    # expired = the window reached its bound; manual_finish = "finish inspection and clean up";
    # manual_stop = "stop analysis and clean up now". The older values are kept so results stored
    # by an earlier schema still parse.
    ended_reason: Literal[
        "expired", "manual_finish", "manual_stop", "manual_continue", "auto_continue"
    ] = "expired"
    # New runs only write post_execution; pre_execution exists only for old stored results.
    phase: Literal["pre_execution", "post_execution"] = "post_execution"
    # What the launched guest process was doing when the window opened/closed.
    process_state: Literal["running", "exited", "terminated", "unknown"] = "unknown"


class DynamicObservation(BaseModel):
    """The bounded automated-execution observation window after the sample is launched."""

    started_at: datetime
    ended_at: datetime
    planned_seconds: int
    ended_reason: Literal[
        "process_exited",
        "timeout",
        "manual_stop",
        "manual_finish",
        "launch_failed",
        "uac_denied",
        "uac_timeout",
    ] = "process_exited"
    process_running_after: bool | None = None
    note: str | None = None


class DynamicTelemetry(BaseModel):
    """What happened when the optional guest Sysmon JSONL export was imported."""

    status: Literal["collected", "empty", "unavailable", "not_configured"] = "not_configured"
    source: str | None = None
    event_count: int = 0
    malformed_lines: int = 0
    truncated: bool = False
    categories: dict[str, int] = Field(default_factory=dict)
    phases: dict[str, int] = Field(default_factory=dict)
    phase_note: str | None = None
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
    privilege_mode: Literal["standard", "administrator"] | None = None
    # True when the guest execution token is already elevated. In that case the launcher cannot
    # raise a UAC prompt, so it does not need an interactive console session.
    token_elevated: bool | None = None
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
    # Elevation/UAC context for the launch. `not_required` means the launcher ran without a UAC
    # prompt; `awaiting_approval` is only used while the prompt is actually open.
    privilege_mode: Literal["standard", "administrator"] | None = None
    elevation_required: bool | None = None
    uac_status: Literal[
        "not_required", "awaiting_approval", "approved", "denied", "timed_out", "unknown"
    ] = "unknown"
    account_is_admin: bool | None = None
    token_elevated: bool | None = None
    termination_attempted: bool = False
    termination_confirmed: bool | None = None
    # Whether the launched sample exposed an interactive application window. `waiting` is only
    # used while the host is probing for it; the manual inspection countdown starts at `ready`.
    window_state: Literal[
        "not_checked", "waiting", "ready", "timeout", "exited", "manual_stop", "unknown"
    ] = "not_checked"
    window_title: str | None = None
    window_checked_at: datetime | None = None
    # Whether the guest process was still visible after the bounded observation (True), had
    # exited / was later terminated and confirmed gone (False), or could not be verified (None).
    process_running_at_end: bool | None = None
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
    observation: DynamicObservation | None = None
    cleanup: DynamicCleanup | None = None
    inspection: DynamicInspection | None = None
    # Kept for older stored results; new runs use `inspection` with phase=post_execution.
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
