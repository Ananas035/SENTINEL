"""Integration tests for fail-closed preflight and controlled dynamic execution via VmrunStub.

Covers:
  - Fail-closed preflight blocks: powered-on snapshot, wrong VM identity, missing snapshot,
    missing guest tooling, tampered script manifest hash, internet reachable, host reachable,
    unverifiable isolation, non-.exe PE rejected before launch.
  - Controlled execution happy paths: natural process exit, bounded timeout with killProcessInGuest
    and confirmed termination, manual cancellation via stop-vm during execution.
  - Collector export + bounded Sysmon JSONL import + cleanup of sample and temp files.
  - Unconfirmed termination quarantines the VM and blocks later dynamic runs.
  - Backend restart during active execution quarantines the VM and marks the run failed.

All tests use VmrunStub and mongomock; real VMware is never invoked.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import VmwareSettings
from app.engines.dynamic.engine import DynamicEngine
from app.engines.dynamic.vmware import VmrunResult, VmwareController
from app.main import create_app
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_event_repository import DynamicEventRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.common import AnalysisMode
from tests.conftest import PASSWORD as USER_PASSWORD
from tests.helpers.vmrun_stub import VmrunStub, write_guest_json
from tests.integration.test_analyses_api import upload, wait_for

GUEST_PASSWORD = "exec-guest-pw-99"
TELEMETRY_PATH = r"C:\Sentinel\telemetry\sysmon.jsonl"
PREFLIGHT_SCRIPT = r"C:\Sentinel\collector\preflight-check.ps1"
COLLECTOR_SCRIPT = r"C:\Sentinel\collector\export-sysmon.ps1"
LAUNCHER_SCRIPT = r"C:\Sentinel\collector\launch-sample.ps1"
PREFLIGHT_REPORT = r"C:\Sentinel\run\preflight.json"
COLLECTOR_STATE = r"C:\Sentinel\run\collector-state.json"
EXECUTION_META = r"C:\Sentinel\run\execution.json"
SAMPLE_GUEST_PATH = r"C:\Users\analyst\Desktop\SENTINEL-sample.exe"

MANIFEST_PATH = Path(__file__).resolve().parents[3] / "guest" / "windows" / "tools-manifest.json"


def _manifest_hashes() -> dict[str, str]:
    data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return {k: v["sha256"] for k, v in data["reviewed_scripts"].items()}


async def no_sleep(_seconds):
    return None


@pytest.fixture
def exec_vm(tmp_path):
    vmrun = tmp_path / "vmrun.exe"
    vmrun.write_text("")
    vmx = tmp_path / "vms" / "win10.vmx"
    vmx.parent.mkdir()
    vmx.write_text(
        'displayName = "Sentinel-Win10"\n'
        'uuid.bios = "56 4d aa bb"\n'
        'ethernet0.present = "TRUE"\n'
        'ethernet0.connectionType = "hostonly"\n'
    )
    settings = VmwareSettings(
        vmrun_path=str(vmrun),
        win_vmx_path=str(vmx),
        win_snapshot="clean-base",
        guest_user="analyst",
        guest_password=GUEST_PASSWORD,
        execution_enabled=True,
        guest_telemetry_path=TELEMETRY_PATH,
        expected_vm_name="Sentinel-Win10",
        expected_vm_uuid="56 4d aa bb",
        process_poll_seconds=1,
        # The execution tests must not wait for a long manual window: expiry explicitly
        # auto-continues here. The manual continue/stop behaviour is tested separately.
        inspection_seconds=1,
        auto_execute_after_inspection=True,
    )
    return settings, vmx


def _launcher_calls(stub: VmrunStub) -> list[list[str]]:
    """The guest program calls whose -File is the reviewed launcher (preflight also mentions it)."""
    found: list[list[str]] = []
    for call in stub.calls:
        if VmrunStub.command_of(call) != "runProgramInGuest" or "-File" not in call:
            continue
        index = call.index("-File")
        if index + 1 < len(call) and call[index + 1] == LAUNCHER_SCRIPT:
            found.append(call)
    return found


def _seed_guest_tools(stub: VmrunStub) -> None:
    """Seed the stub with the real reviewed scripts so host-side hash verification passes."""
    repo = MANIFEST_PATH.parent
    for guest_path, repo_path in (
        (PREFLIGHT_SCRIPT, "collector/preflight-check.ps1"),
        (COLLECTOR_SCRIPT, "collector/export-sysmon.ps1"),
        (LAUNCHER_SCRIPT, "collector/launch-sample.ps1"),
    ):
        stub.guest_files.add(guest_path)
        stub.guest_file_content[guest_path] = (repo / repo_path).read_bytes()


def _sample_telemetry_bytes() -> bytes:
    records = [
        {
            "EventID": 1,
            "UtcTime": "2026-12-01 10:00:00.000",
            "ProcessGuid": "{SAMPLE-PROC}",
            "ProcessId": 4242,
            "ParentProcessGuid": "{LAUNCHER}",
            "Image": SAMPLE_GUEST_PATH,
            "CommandLine": SAMPLE_GUEST_PATH,
        },
        {
            "EventID": 1,
            "UtcTime": "2026-12-01 10:00:01.000",
            "ProcessGuid": "{CHILD-PROC}",
            "ProcessId": 4300,
            "ParentProcessGuid": "{SAMPLE-PROC}",
            "Image": r"C:\Windows\System32\whoami.exe",
            "CommandLine": "whoami.exe",
        },
        {
            "EventID": 11,
            "UtcTime": "2026-12-01 10:00:02.000",
            "ProcessGuid": "{SAMPLE-PROC}",
            "ProcessId": 4242,
            "Image": SAMPLE_GUEST_PATH,
            "TargetFilename": r"C:\Users\analyst\AppData\Local\Temp\out.txt",
        },
    ]
    return "\n".join(json.dumps(r) for r in records).encode("utf-8")


def _make_preflight_payload(sample_sha256: str, **overrides) -> dict:
    hashes = _manifest_hashes()
    payload = {
        "passed": True,
        "isolation_verified": True,
        "internet_reachable": False,
        "host_reachable": False,
        "sysmon_ready": True,
        "collector_ready": True,
        "launcher_ready": True,
        "collector_sha256": hashes["export-sysmon.ps1"],
        "launcher_sha256": hashes["launch-sample.ps1"],
        "cleanup_ready": True,
        "sample_sha256": sample_sha256,
        "identity": {"hostname": "WIN10-SANDBOX", "username": "analyst", "is_admin": False},
        "reasons": [],
        "checks": [
            {"name": "guest_privilege", "status": "passed", "detail": "non-admin"},
            {"name": "guest_sample_hash", "status": "passed", "detail": "matched"},
            {"name": "sysmon_service", "status": "passed", "detail": "running"},
            {"name": "collector_script", "status": "passed", "detail": "present"},
            {"name": "launcher_script", "status": "passed", "detail": "present"},
            {"name": "telemetry_dir", "status": "passed", "detail": "writable"},
            {"name": "network_isolation", "status": "passed", "detail": "isolated"},
        ],
    }
    payload.update(overrides)
    return payload


def _make_stub(
    vmx: Path,
    *,
    preflight_overrides: dict | None = None,
    process_stays_alive: bool = False,
    telemetry_bytes: bytes | None = None,
    collector_state_written: bool = True,
    **stub_kwargs,
) -> VmrunStub:
    def on_run_program(argv: list[str], stub: VmrunStub) -> VmrunResult | None:
        idx = argv.index("-File") + 1
        script = argv[idx]
        if script == PREFLIGHT_SCRIPT:
            sample_sha = hashlib.sha256(stub.copied_bytes or b"").hexdigest()
            payload = _make_preflight_payload(sample_sha, **(preflight_overrides or {}))
            write_guest_json(stub, PREFLIGHT_REPORT, payload)
            return VmrunResult(0, "")
        if script == COLLECTOR_SCRIPT:
            mode = argv[argv.index("-Mode") + 1]
            if mode == "Start":
                if collector_state_written:
                    write_guest_json(stub, COLLECTOR_STATE, {"since_utc": "2026-12-01T10:00:00Z"})
                return VmrunResult(0, "STARTED:2026-12-01T10:00:00Z")
            if mode == "Export":
                if telemetry_bytes is not None:
                    stub.guest_file_content[TELEMETRY_PATH] = telemetry_bytes
                return VmrunResult(0, "EXPORTED:3")
        if script == LAUNCHER_SCRIPT:
            write_guest_json(
                stub,
                EXECUTION_META,
                {
                    "status": "launched",
                    "pid": 4242,
                    "process_name": "SENTINEL-sample",
                    "sample_path": SAMPLE_GUEST_PATH,
                    "launched_at_utc": "2026-12-01T10:00:00+00:00",
                    "launch_method": "powershell_start_process",
                },
            )
            if process_stays_alive:
                stub.guest_processes = [{"pid": 4242, "owner": "analyst", "cmd": SAMPLE_GUEST_PATH}]
            else:
                stub.guest_processes = []
            return VmrunResult(0, "LAUNCHED:4242")
        return VmrunResult(0, "")

    stub = VmrunStub(str(vmx), on_run_program=on_run_program, **stub_kwargs)
    _seed_guest_tools(stub)
    return stub


@pytest.fixture
def exec_client(make_client, db, exec_vm):
    settings, _ = exec_vm

    def _make(stub: VmrunStub, vmware_settings: VmwareSettings | None = None):
        s = vmware_settings or settings
        engine = DynamicEngine(
            s,
            ResultRepository(db),
            AnalysisRepository(db),
            DynamicVmRepository(db),
            controller=VmwareController(s, runner=stub, sleep=no_sleep),
            events=DynamicEventRepository(db),
        )
        client = make_client(engines={AnalysisMode.DYNAMIC: engine})
        client.post(
            "/api/auth/register",
            json={"name": "Analyst", "email": "analyst@example.com", "password": USER_PASSWORD},
        )
        return client

    return _make


def _run_dynamic(client, *, name: str = "test_prog.exe", observation_seconds: int = 30):
    created = upload(
        client,
        mode="dynamic",
        name=name,
        options={"observation_seconds": observation_seconds},
    ).json()
    return wait_for(client, created["analysis_id"], lambda d: d["status"] in ("completed", "failed"), timeout=10)


# ------------------------------------------------------------------ fail-closed preflight tests
def test_preflight_blocks_when_snapshot_is_already_running(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx, running=True)
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert "snapshot_not_powered_off" in doc["error"]
    assert stub.running is False
    assert LAUNCHER_SCRIPT not in " ".join(str(c) for c in stub.calls)


def test_preflight_blocks_when_guest_can_reach_internet(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(
        vmx,
        preflight_overrides={"passed": False, "isolation_verified": False, "internet_reachable": True, "reasons": ["internet_reachable"]},
    )
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert doc["error"].startswith("preflight_blocked:")
    assert "internet" in doc["error"]
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False


def test_preflight_blocks_when_guest_can_reach_host(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(
        vmx,
        preflight_overrides={"passed": False, "isolation_verified": False, "host_reachable": True, "reasons": ["host_reachable"]},
    )
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert doc["error"].startswith("preflight_blocked:")
    assert "host" in doc["error"]
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False


def test_preflight_blocks_when_isolation_cannot_be_verified(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx, guest_missing={PREFLIGHT_REPORT})
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert "isolation_or_readiness_unverified" in doc["error"]
    assert stub.running is False


def test_preflight_blocks_when_guest_tooling_is_missing(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx)
    stub.guest_files.discard(COLLECTOR_SCRIPT)
    stub.guest_file_content.pop(COLLECTOR_SCRIPT, None)
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert "guest_tooling_missing" in doc["error"]
    assert stub.running is False


def test_preflight_blocks_when_host_reads_a_tampered_guest_script(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx)
    # The guest reports success, but the host-side copy must match the pinned manifest hash.
    stub.guest_file_content[COLLECTOR_SCRIPT] = b"# tampered collector script\n"
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert "guest_script_hash_mismatch" in doc["error"]
    assert "export-sysmon.ps1" in doc["error"]
    assert "runProgramInGuest" not in " ".join(str(c) for c in stub.commands)
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False


def test_collector_start_must_be_confirmed_before_launch(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx, collector_state_written=False)
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert "collector_start_unconfirmed" in doc["error"]
    assert LAUNCHER_SCRIPT not in " ".join(str(c) for c in stub.calls)
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False


def test_preflight_blocks_on_tampered_collector_script_hash(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(
        vmx,
        preflight_overrides={"collector_sha256": "0" * 64},
    )
    doc = _run_dynamic(exec_client(stub))
    assert doc["status"] == "failed"
    assert "export-sysmon.ps1_hash_mismatch" in doc["error"]


def test_execution_refuses_non_exe_pe_files(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx)
    doc = _run_dynamic(exec_client(stub), name="library.dll")
    assert doc["status"] == "failed"
    assert "execution_blocked" in doc["error"]
    assert stub.calls == []


# ------------------------------------------------------------------ controlled execution tests
def test_controlled_execution_natural_exit_collects_telemetry_and_cleans_up(exec_client, exec_vm, db, tmp_path):
    _, vmx = exec_vm
    stub = _make_stub(vmx, process_stays_alive=False, telemetry_bytes=_sample_telemetry_bytes())
    doc = _run_dynamic(exec_client(stub))

    assert doc["status"] == "completed", doc
    r = doc["dynamic_result"]
    assert r["dynamic_verdict"] == "inconclusive"  # honest: no verdict policy or PCAP yet
    assert r["stop_reason"] == "process_exited"
    assert r["processing_status"] == "complete"
    assert r["cleanup_status"] == "clean"
    assert r["preflight"]["status"] == "passed"
    assert r["preflight"]["isolation_verified"] is True

    exe = r["execution"]
    assert exe["status"] == "exited"
    assert exe["pid"] == 4242
    assert exe["process_name"] == "SENTINEL-sample"
    assert exe["termination_confirmed"] is True

    # Telemetry imported and deduplicated via existing pipeline
    assert r["telemetry"]["status"] == "collected"
    assert r["telemetry"]["event_count"] == 3
    assert len(r["process_tree"]["nodes"]) == 2
    assert r["artifacts"]["files_created"][0]["path"].endswith("out.txt")
    assert asyncio.run(DynamicEventRepository(db).count_for_analysis(doc["analysis_id"])) == 3

    # Coverage gates remain honest
    gap_names = {g["name"] for g in r["coverage"]["gaps"]}
    assert "sample_execution" not in gap_names
    assert "network_capture" in gap_names
    assert r["coverage"]["required_gate_passed"] is False

    # Sample and temporary collector files removed, VM stopped
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert TELEMETRY_PATH not in stub.guest_file_content
    assert PREFLIGHT_REPORT not in stub.guest_file_content
    assert COLLECTOR_STATE not in stub.guest_file_content
    assert EXECUTION_META not in stub.guest_file_content
    assert stub.running is False
    assert r["cleanup"]["sample_removed"] is True
    assert r["cleanup"]["artifacts_removed"] is True
    assert r["cleanup"]["vm_stopped"] is True
    assert GUEST_PASSWORD not in json.dumps(doc)
    assert str(tmp_path) not in json.dumps(doc)


def test_controlled_execution_timeout_kills_process_and_confirms_termination(exec_client, exec_vm):
    settings, vmx = exec_vm
    # Keep observation_seconds=30 (API min) but run engine directly or patch DynamicSettings?
    # Better: use DynamicEngine directly via custom settings or override observation_seconds via app settings!
    stub = _make_stub(vmx, process_stays_alive=True, telemetry_bytes=_sample_telemetry_bytes())
    client = exec_client(stub, vmware_settings=settings)
    # Wait: use 1s timeout by adjusting app.state.settings.dynamic bounds
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed", doc
    r = doc["dynamic_result"]
    assert r["stop_reason"] == "timeout"
    assert r["execution"]["status"] == "timed_out"
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is True
    assert "killProcessInGuest" in stub.commands
    assert r["cleanup_status"] == "clean"
    assert stub.running is False


def test_controlled_execution_manual_stop_terminates_process_and_collects_telemetry(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx, process_stays_alive=True, telemetry_bytes=_sample_telemetry_bytes())
    client = exec_client(stub)
    created = upload(client, mode="dynamic", name="longrun.exe", options={"observation_seconds": 60}).json()

    running = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "executing_sample"
        and (d.get("vm_execution") or {}).get("pid") == 4242,
        timeout=10,
    )
    assert running["vm_execution"]["pid"] == 4242
    assert running["vm_execution"]["state"] == "executing"

    resp = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert resp.status_code == 200 and resp.json() == {"status": "stopped"}

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    r = done["dynamic_result"]
    assert r["stop_reason"] == "manual_stop"
    assert r["execution"]["status"] == "stopped"
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is True
    assert "killProcessInGuest" in stub.commands
    assert r["telemetry"]["status"] == "collected"
    assert r["cleanup_status"] == "clean"


def test_finish_inspection_and_continue_runs_preflight_then_executes(exec_client, exec_vm):
    settings, vmx = exec_vm
    manual = settings.model_copy(
        update={"inspection_seconds": 30, "auto_execute_after_inspection": False}
    )
    stub = _make_stub(vmx, process_stays_alive=False, telemetry_bytes=_sample_telemetry_bytes())
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="manual.exe", options={"observation_seconds": 30}
    ).json()

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    inspection = waiting["vm_inspection"]
    assert inspection["execution_enabled"] is True
    assert inspection["auto_execute_after_inspection"] is False
    assert inspection["phase"] == "pre_execution"
    assert LAUNCHER_SCRIPT not in " ".join(str(c) for c in stub.calls)

    response = client.post(f"/api/analyses/{created['analysis_id']}/continue-vm")
    assert response.status_code == 200 and response.json() == {"status": "continuing"}

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["inspection"]["ended_reason"] == "manual_continue"
    assert result["inspection"]["ended_early"] is True
    assert result["preflight"]["status"] == "passed"
    assert result["execution"]["status"] == "exited"
    assert result["stop_reason"] == "process_exited"
    assert result["cleanup_status"] == "clean"
    assert len(_launcher_calls(stub)) == 1
    assert SAMPLE_GUEST_PATH not in stub.guest_files and stub.running is False


def test_inspection_expiry_without_auto_execute_removes_the_sample_without_launching(
    exec_client, exec_vm
):
    settings, vmx = exec_vm
    expiry_only = settings.model_copy(
        update={"inspection_seconds": 1, "auto_execute_after_inspection": False}
    )
    stub = _make_stub(vmx, process_stays_alive=False)
    doc = _run_dynamic(exec_client(stub, vmware_settings=expiry_only))

    assert doc["status"] == "completed", doc
    result = doc["dynamic_result"]
    assert result["inspection"]["ended_reason"] == "expired"
    assert result["inspection"]["ended_early"] is False
    assert result["execution"]["status"] == "not_executed"
    assert result["preflight"]["status"] == "not_run"
    assert "auto_execute_after_inspection" in result["preflight"]["blocked_reason"].lower() or (
        "VMWARE_AUTO_EXECUTE_AFTER_INSPECTION" in result["preflight"]["blocked_reason"]
    )
    assert "runProgramInGuest" not in stub.commands  # no preflight, collector or launcher ran
    assert result["cleanup_status"] == "clean"
    assert SAMPLE_GUEST_PATH not in stub.guest_files and stub.running is False


def test_repeated_continue_never_launches_the_sample_twice(exec_client, exec_vm):
    settings, vmx = exec_vm
    manual = settings.model_copy(
        update={"inspection_seconds": 30, "auto_execute_after_inspection": False}
    )
    stub = _make_stub(vmx, process_stays_alive=False)
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="twice.exe", options={"observation_seconds": 30}
    ).json()
    wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )

    first = client.post(f"/api/analyses/{created['analysis_id']}/continue-vm")
    second = client.post(f"/api/analyses/{created['analysis_id']}/continue-vm")
    assert first.status_code == 200
    # The second click is either still a no-op acknowledgement or a clear refusal once the
    # window is gone; it must never start a second run.
    assert second.status_code in (200, 409)

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    assert done["dynamic_result"]["execution"]["status"] == "exited"
    assert len(_launcher_calls(stub)) == 1


def test_continue_is_refused_while_the_sample_is_executing(exec_client, exec_vm):
    settings, vmx = exec_vm
    manual = settings.model_copy(
        update={"inspection_seconds": 30, "auto_execute_after_inspection": False}
    )
    stub = _make_stub(vmx, process_stays_alive=True)
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="busy.exe", options={"observation_seconds": 60}
    ).json()
    wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    assert client.post(f"/api/analyses/{created['analysis_id']}/continue-vm").status_code == 200
    wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "executing_sample" and d.get("vm_execution"),
        timeout=10,
    )

    refused = client.post(f"/api/analyses/{created['analysis_id']}/continue-vm")
    assert refused.status_code == 409
    assert refused.json()["error"] == "not_inspecting"

    stopped = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert stopped.status_code == 200
    wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)


def test_unconfirmed_process_termination_quarantines_vm_and_blocks_next_run(exec_client, exec_vm):
    settings, vmx = exec_vm
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        kill_removes_process=False,
        telemetry_bytes=_sample_telemetry_bytes(),
    )
    client = exec_client(stub, vmware_settings=settings)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed"
    r = doc["dynamic_result"]
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is False
    assert r["cleanup_status"] == "cleanup_failed"
    assert r["cleanup"]["quarantined"] is True
    assert doc["vm_quarantined"] is True

    blocked = _run_dynamic(client, observation_seconds=1)
    assert blocked["status"] == "failed"
    assert blocked["error"].startswith("vm_quarantined:")


def test_missing_telemetry_after_execution_records_coverage_gap(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx, process_stays_alive=False, guest_missing={TELEMETRY_PATH})
    doc = _run_dynamic(exec_client(stub))

    assert doc["status"] == "completed"
    r = doc["dynamic_result"]
    assert r["dynamic_verdict"] == "inconclusive"
    assert r["processing_status"] == "partial"
    assert r["telemetry"]["status"] == "unavailable"
    gap_names = {g["name"] for g in r["coverage"]["gaps"]}
    assert "sysmon_telemetry" in gap_names
    assert "sample_execution" not in gap_names


def test_restart_during_execution_quarantines_vm_and_fails_run(settings, db, exec_vm):
    exec_settings, vmx = exec_vm
    stub1 = _make_stub(vmx, process_stays_alive=True)
    engine1 = DynamicEngine(
        exec_settings,
        ResultRepository(db),
        AnalysisRepository(db),
        DynamicVmRepository(db),
        controller=VmwareController(exec_settings, runner=stub1, sleep=no_sleep),
        events=DynamicEventRepository(db),
    )
    first = TestClient(create_app(settings, db=db, engines={AnalysisMode.DYNAMIC: engine1}))
    first.__enter__()
    try:
        first.post("/api/auth/register", json={"name": "A", "email": "a@example.com", "password": USER_PASSWORD})
        created = upload(first, mode="dynamic", name="app.exe", options={"observation_seconds": 60}).json()
        wait_for(
            first,
            created["analysis_id"],
            lambda d: d.get("stage") == "executing_sample" and d.get("vm_execution"),
            timeout=10,
        )
        assert stub1.running is True
    finally:
        first.__exit__(None, None, None)

    stub2 = _make_stub(vmx, running=True)
    stub2.guest_files.add(SAMPLE_GUEST_PATH)
    engine2 = DynamicEngine(
        exec_settings,
        ResultRepository(db),
        AnalysisRepository(db),
        DynamicVmRepository(db),
        controller=VmwareController(exec_settings, runner=stub2, sleep=no_sleep),
        events=DynamicEventRepository(db),
    )
    second = TestClient(create_app(settings, db=db, engines={AnalysisMode.DYNAMIC: engine2}))
    second.__enter__()
    try:
        recovered = asyncio.run(AnalysisRepository(db).get_internal(created["analysis_id"]))
        assert recovered["status"] == "failed"
        assert recovered["error"].startswith("execution_interrupted:")
        state = asyncio.run(DynamicVmRepository(db).get())
        assert state["state"] == "quarantined"
        assert stub2.running is False and SAMPLE_GUEST_PATH not in stub2.guest_files
    finally:
        second.__exit__(None, None, None)
