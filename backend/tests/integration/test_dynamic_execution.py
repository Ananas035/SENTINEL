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
import threading
import time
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
WINDOW_STATE = r"C:\Sentinel\run\window-state.json"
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
        # Keep the bounded UAC wait short in tests. The launcher stub answers immediately except
        # in the explicit UAC tests.
        uac_timeout_seconds=1,
        # The sample is automatically launched, waits for its application window inside the
        # configured bound, and only then opens the manual inspection window. inspection_seconds
        # controls that window. Keep it short for tests; observation_seconds bounds the process
        # monitor during the window.
        inspection_seconds=1,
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


def _collector_export_calls(stub: VmrunStub) -> list[list[str]]:
    """The reviewed collector's Export invocations, in call order."""
    found: list[list[str]] = []
    for call in stub.calls:
        if VmrunStub.command_of(call) != "runProgramInGuest" or "-File" not in call:
            continue
        index = call.index("-File")
        if index + 1 >= len(call) or call[index + 1] != COLLECTOR_SCRIPT:
            continue
        if "-Mode" in call and call[call.index("-Mode") + 1] == "Export":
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
        "privilege_mode": "standard",
        "account_is_admin": False,
        "token_elevated": False,
        "uac_enabled": True,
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
    launcher_meta: dict | None = None,
    launcher_stays_pending: bool = False,
    window_states: list[str] | None = None,
    initial_export_gate: threading.Event | None = None,
    initial_export_reached: threading.Event | None = None,
    final_export_gate: threading.Event | None = None,
    final_export_reached: threading.Event | None = None,
    **stub_kwargs,
) -> VmrunStub:
    export_count = 0
    window_sequence = list(window_states or ["ready"])

    def on_run_program(argv: list[str], stub: VmrunStub) -> VmrunResult | None:
        nonlocal export_count
        if "-Command" in argv:
            # The fixed window probe. Emulate its JSON report; the last status repeats.
            index = argv.index("-Command")
            target_pid = int(argv[index + 2])
            report_path = argv[index + 3]
            status = (
                window_sequence.pop(0)
                if len(window_sequence) > 1
                else (window_sequence[0] if window_sequence else "ready")
            )
            write_guest_json(
                stub,
                report_path or WINDOW_STATE,
                {
                    "checked_at_utc": "2026-12-01T10:00:05+00:00",
                    "pid": target_pid,
                    "status": status,
                    "window_handle": 141 if status == "ready" else 0,
                    "window_title": "SENTINEL test window" if status == "ready" else None,
                    "process_name": "SENTINEL-sample",
                },
            )
            return VmrunResult(0, "")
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
                export_count += 1
                if telemetry_bytes is not None:
                    stub.guest_file_content[TELEMETRY_PATH] = telemetry_bytes
                if export_count == 1 and initial_export_gate is not None:
                    if initial_export_reached is not None:
                        initial_export_reached.set()
                    initial_export_gate.wait(timeout=10)
                if export_count == 2 and final_export_gate is not None:
                    if final_export_reached is not None:
                        final_export_reached.set()
                    # Block the final cumulative export so the test can observe the stage and
                    # state that are published before it. The gate is always released.
                    final_export_gate.wait(timeout=10)
                return VmrunResult(0, "EXPORTED:3")
        if script == LAUNCHER_SCRIPT:
            if launcher_stays_pending:
                write_guest_json(
                    stub,
                    EXECUTION_META,
                    {
                        "status": "awaiting_uac",
                        "launcher_pid": 5150,
                        "process_name": "SENTINEL-sample",
                        "sample_path": SAMPLE_GUEST_PATH,
                        "privilege_mode": "administrator",
                        "elevation_required": True,
                        "account_is_admin": True,
                        "token_elevated": False,
                        "uac_enabled": True,
                        "uac_status": "awaiting_approval",
                        "launch_method": "powershell_start_process",
                    },
                )
                stub.guest_processes = [{"pid": 5150, "owner": "analyst", "cmd": "powershell.exe"}]
                return VmrunResult(0, "")
            meta = {
                "status": "launched",
                "pid": 4242,
                "process_name": "SENTINEL-sample",
                "sample_path": SAMPLE_GUEST_PATH,
                "launched_at_utc": "2026-12-01T10:00:00+00:00",
                "launch_method": "powershell_start_process",
                "uac_status": "not_required",
            }
            meta.update(launcher_meta or {})
            write_guest_json(stub, EXECUTION_META, meta)
            if meta.get("status") == "launched" and process_stays_alive:
                stub.guest_processes = [{"pid": meta.get("pid") or 4242, "owner": "analyst", "cmd": SAMPLE_GUEST_PATH}]
            else:
                stub.guest_processes = []
            return VmrunResult(0, f"LAUNCHED:{meta.get('pid') or 0}")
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
    assert "expected " in doc["error"] and "guest has " in doc["error"]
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
def test_sample_exit_before_window_collects_telemetry_and_cleans_up(exec_client, exec_vm, db, tmp_path):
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
    # The sample exited before an application window existed, so no manual window opened.
    assert r["inspection"] is None
    assert r["execution"]["window_state"] == "exited"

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
    assert WINDOW_STATE not in stub.guest_file_content
    assert stub.running is False
    assert r["cleanup"]["sample_removed"] is True
    assert r["cleanup"]["artifacts_removed"] is True
    assert r["cleanup"]["vm_stopped"] is True
    assert GUEST_PASSWORD not in json.dumps(doc)
    assert str(tmp_path) not in json.dumps(doc)

    # The launch was confirmed and its Sysmon export was collected once, with no manual window.
    step_names = [s["name"] for s in r["steps"]]
    required = [
        "verify_vm_identity",
        "verify_snapshot_exists",
        "restore_clean_snapshot",
        "verify_powered_off_snapshot",
        "network_check",
        "start_vm",
        "wait_for_vmware_tools",
        "copy_sample_to_guest",
        "verify_sample_hash",
        "execution_preflight",
        "start_guest_collector",
        "execute_sample",
        "export_guest_telemetry",
        "cleanup",
    ]
    assert [name for name in step_names if name in required] == required
    assert "post_execution_inspection_window" not in step_names
    exports = [
        argv
        for argv in stub.calls
        if any(str(arg).endswith("export-sysmon.ps1") for arg in argv) and "Export" in argv
    ]
    assert len(exports) == 1


def test_controlled_execution_timeout_leaves_the_sample_for_inspection_then_terminates_on_cleanup(
    exec_client, exec_vm
):
    settings, vmx = exec_vm
    stub = _make_stub(vmx, process_stays_alive=True, telemetry_bytes=_sample_telemetry_bytes())
    client = exec_client(stub, vmware_settings=settings)
    # Wait: use 1s timeout by adjusting app.state.settings.dynamic bounds
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed", doc
    r = doc["dynamic_result"]
    assert r["stop_reason"] == "timeout"
    # The manual window opened after the application window was confirmed. The bounded monitor
    # saw the sample still alive, so it stays running for inspection and is terminated when the
    # window expires and cleanup begins.
    assert r["observation"]["process_running_after"] is True
    assert r["execution"]["status"] == "completed"
    assert r["inspection"]["process_state"] == "terminated"
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is True
    assert r["execution"]["process_running_at_end"] is False
    assert "killProcessInGuest" in stub.commands
    assert r["cleanup_status"] == "clean"
    assert stub.running is False


def test_running_sample_stays_running_into_the_manual_window_until_finish(exec_client, exec_vm):
    """A sample still alive at the observation bound remains available for manual inspection."""
    settings, vmx = exec_vm
    manual = settings.model_copy(update={"inspection_seconds": 30})
    stub = _make_stub(vmx, process_stays_alive=True, telemetry_bytes=_sample_telemetry_bytes())
    client = exec_client(stub, vmware_settings=manual)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    created = upload(
        client, mode="dynamic", name="still.exe", options={"observation_seconds": 1}
    ).json()

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    inspection = waiting["vm_inspection"]
    assert inspection["phase"] == "post_execution"
    assert inspection["process_running"] is True
    assert inspection["execution_status"] == "completed"
    assert "killProcessInGuest" not in stub.commands  # observation did not kill it

    finished = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert finished.status_code == 200
    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    r = done["dynamic_result"]
    assert r["inspection"]["ended_reason"] == "manual_finish"
    assert r["inspection"]["process_state"] == "terminated"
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
        lambda d: d.get("stage") == "inspection_window"
        and (d.get("vm_inspection") or {}).get("execution_pid") == 4242,
        timeout=10,
    )
    assert running["vm_inspection"]["execution_pid"] == 4242
    assert running["vm_inspection"]["state"] == "inspecting"
    assert running["vm_inspection"]["process_running"] is True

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


def test_finish_manual_inspection_collects_final_telemetry_and_cleans_up(exec_client, exec_vm):
    """The sample runs automatically first; finish-vm ends the post-execution window."""
    settings, vmx = exec_vm
    manual = settings.model_copy(update={"inspection_seconds": 30})
    stub = _make_stub(vmx, process_stays_alive=True, telemetry_bytes=_sample_telemetry_bytes())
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
    # The window only opens after the sample has already been launched and its window exists.
    assert inspection["phase"] == "post_execution"
    assert inspection["execution_status"] == "completed"
    assert inspection["process_running"] is True
    assert len(_launcher_calls(stub)) == 1

    response = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert response.status_code == 200 and response.json() == {"status": "finishing"}

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["inspection"]["ended_reason"] == "manual_finish"
    assert result["inspection"]["ended_early"] is True
    assert result["inspection"]["phase"] == "post_execution"
    assert result["inspection"]["process_state"] == "terminated"
    assert result["preflight"]["status"] == "passed"
    assert result["execution"]["status"] == "completed"
    assert result["stop_reason"] == "manual_finish"
    assert result["telemetry"]["status"] == "collected"
    assert result["cleanup_status"] == "clean"
    assert len(_launcher_calls(stub)) == 1  # finish never launches a second time
    assert SAMPLE_GUEST_PATH not in stub.guest_files and stub.running is False


def test_inspection_expiry_without_auto_execute_removes_the_sample_without_launching(
    exec_client, exec_vm
):
    """The sample launches automatically; the post-execution window expires and cleanup follows."""
    settings, vmx = exec_vm
    expiry_only = settings.model_copy(
        update={"inspection_seconds": 1}
    )
    stub = _make_stub(vmx, process_stays_alive=True)
    doc = _run_dynamic(exec_client(stub, vmware_settings=expiry_only))

    assert doc["status"] == "completed", doc
    result = doc["dynamic_result"]
    assert result["inspection"]["ended_reason"] == "expired"
    assert result["inspection"]["ended_early"] is False
    assert result["inspection"]["phase"] == "post_execution"
    assert result["inspection"]["process_state"] == "terminated"
    assert result["execution"]["status"] == "completed"
    assert result["preflight"]["status"] == "passed"
    assert len(_launcher_calls(stub)) == 1  # the sample was launched automatically
    assert result["cleanup_status"] == "clean"
    assert SAMPLE_GUEST_PATH not in stub.guest_files and stub.running is False


def test_repeated_finish_is_idempotent(exec_client, exec_vm):
    """The sample launches automatically; finish-vm in the post-execution window is idempotent."""
    settings, vmx = exec_vm
    manual = settings.model_copy(
        update={"inspection_seconds": 30}
    )
    stub = _make_stub(vmx, process_stays_alive=True)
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

    first = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    second = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert first.status_code == 200
    # The second click is either still a no-op acknowledgement or a clear refusal once the
    # window is gone; it must never start a second run.
    assert second.status_code in (200, 409)

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    assert done["dynamic_result"]["execution"]["status"] == "completed"
    assert len(_launcher_calls(stub)) == 1


def test_finish_closes_window_immediately_while_initial_export_is_running(exec_client, exec_vm):
    """The finish action publishes the ended window without waiting for the initial export.

    Regression: the initial export/import ran between opening the window and entering the
    finish/stop wait, so a finish click during it left the countdown running for the export's
    duration. The window end and stage must be visible immediately.
    """
    settings, vmx = exec_vm
    manual = settings.model_copy(update={"inspection_seconds": 30})
    gate = threading.Event()
    reached = threading.Event()
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        telemetry_bytes=_sample_telemetry_bytes(),
        initial_export_gate=gate,
        initial_export_reached=reached,
    )
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="initialgate.exe", options={"observation_seconds": 60}
    ).json()

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    assert waiting["vm_inspection"]["window_open"] is True
    assert reached.wait(timeout=10), "the initial export was not reached"

    response = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert response.status_code == 200
    try:
        mid = wait_for(
            client,
            created["analysis_id"],
            lambda d: d.get("stage") == "collecting_telemetry",
            timeout=5,
        )
        inspection = mid["vm_inspection"]
        assert inspection["state"] == "collecting"
        assert inspection["window_open"] is False
        assert inspection["ended_reason"] == "manual_finish"
        assert inspection["remaining_seconds"] == 0
        # Termination happens after the in-flight initial import; the process is still running
        # here and the backend must say so rather than pretending it was already stopped.
        assert inspection["process_running"] is True
        assert inspection["process_state"] == "running"
        # The stop action is not accepted once the window has closed.
        during = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
        assert during.status_code == 409
    finally:
        gate.set()

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["execution"]["termination_confirmed"] is True
    assert result["inspection"]["ended_reason"] == "manual_finish"
    assert result["inspection"]["process_state"] == "terminated"
    assert result["cleanup_status"] == "clean"
    assert len(_launcher_calls(stub)) == 1


def test_finish_while_running_advances_stage_before_final_export(exec_client, exec_vm):
    """Finishing a still-running sample closes the window before the slow final export.

    Regression: the engine used to keep the run at `inspection_window`, with the countdown still
    ticking, until termination and the cumulative Sysmon export had both completed. The window
    end and stage must be published first, and the controls must no longer be offered.
    """
    settings, vmx = exec_vm
    manual = settings.model_copy(update={"inspection_seconds": 30})
    gate = threading.Event()
    reached = threading.Event()
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        telemetry_bytes=_sample_telemetry_bytes(),
        final_export_gate=gate,
        final_export_reached=reached,
    )
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="running.exe", options={"observation_seconds": 60}
    ).json()

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    assert waiting["vm_inspection"]["window_open"] is True
    assert waiting["vm_inspection"]["process_running"] is True
    assert waiting["vm_inspection"]["process_state"] == "running"

    response = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert response.status_code == 200 and response.json() == {"status": "finishing"}

    try:
        assert reached.wait(timeout=10), "the final cumulative export was not reached"
        mid = wait_for(
            client,
            created["analysis_id"],
            lambda d: d.get("stage") == "collecting_telemetry",
            timeout=5,
        )
        inspection = mid["vm_inspection"]
        assert inspection["state"] == "collecting"
        assert inspection["window_open"] is False
        assert inspection["ended_at"] is not None
        assert inspection["ended_reason"] == "manual_finish"
        assert inspection["remaining_seconds"] == 0
        assert inspection["process_running"] is False
        assert inspection["process_state"] == "terminated"
        assert inspection["termination_attempted"] is True
        assert inspection["termination_confirmed"] is True
        assert mid["vm_execution"] is None

        # A second click can never start another transition or launch another sample.
        again = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
        assert again.status_code in (200, 409)
        assert len(_launcher_calls(stub)) == 1

        # Termination must be verified before the blocked final export is attempted.
        kill_index = stub.commands.index("killProcessInGuest")
        final_export = _collector_export_calls(stub)[-1]
        final_export_index = next(
            i for i, call in enumerate(stub.calls) if call is final_export
        )
        assert kill_index < final_export_index
    finally:
        gate.set()

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["inspection"]["ended_reason"] == "manual_finish"
    assert result["inspection"]["process_state"] == "terminated"
    assert result["execution"]["termination_confirmed"] is True
    assert result["cleanup_status"] == "clean"
    step_names = [step["name"] for step in result["steps"]]
    assert step_names.index("post_execution_inspection_window") < step_names.index(
        "export_final_telemetry"
    )
    assert step_names.index("export_final_telemetry") < step_names.index("cleanup")


def test_finish_while_running_cleanup_failure_quarantines_after_final_export(exec_client, exec_vm):
    """A failed cleanup after finishing a running sample stays truthful and quarantined."""
    settings, vmx = exec_vm
    manual = settings.model_copy(update={"inspection_seconds": 30})
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        telemetry_bytes=_sample_telemetry_bytes(),
        fail_on={"deleteFileInGuest": (1, "Error: access denied")},
    )
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="cleanupfail.exe", options={"observation_seconds": 60}
    ).json()

    wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    response = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert response.status_code == 200

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["execution"]["termination_confirmed"] is True
    assert result["cleanup_status"] == "cleanup_failed"
    assert result["cleanup"]["quarantined"] is True
    assert done["vm_quarantined"] is True

    final_export = _collector_export_calls(stub)[-1]
    final_export_index = next(i for i, call in enumerate(stub.calls) if call is final_export)
    assert final_export_index < stub.commands.index("deleteFileInGuest")
    assert len(_launcher_calls(stub)) == 1


def test_finish_is_refused_before_the_manual_window_opens(exec_client, exec_vm):
    """finish-vm is refused until the sample has launched and the post-launch window opens."""
    settings, vmx = exec_vm
    manual = settings.model_copy(
        update={"inspection_seconds": 30}
    )
    stub = _make_stub(vmx, launcher_stays_pending=True)
    client = exec_client(stub, vmware_settings=manual)
    created = upload(
        client, mode="dynamic", name="busy.exe", options={"observation_seconds": 60}
    ).json()
    wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "executing_sample" and d.get("vm_execution"),
        timeout=10,
    )

    refused = client.post(f"/api/analyses/{created['analysis_id']}/finish-vm")
    assert refused.status_code == 409
    assert "not_inspecting" in refused.json()["error"] or "nothing to finish" in refused.json()["detail"]

    stopped = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert stopped.status_code == 200
    wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)


def test_uac_awaiting_is_reported_and_no_manual_window_opens(exec_client, exec_vm):
    """While Windows is at UAC the UI must see awaiting_approval, never a manual window."""
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")
    patient = admin.model_copy(update={"uac_timeout_seconds": 30})
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": True,
            "token_elevated": False,
            "uac_enabled": True,
            "uac_status": "awaiting_approval",
        },
        launcher_stays_pending=True,
    )
    client = exec_client(stub, vmware_settings=patient)
    created = upload(
        client, mode="dynamic", name="uac.exe", options={"observation_seconds": 60}
    ).json()

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: (d.get("vm_execution") or {}).get("uac_status") == "awaiting_approval",
        timeout=10,
    )
    assert waiting["vm_execution"]["state"] == "executing"
    assert waiting["vm_execution"]["window_state"] == "not_checked"
    assert waiting["vm_inspection"] is None
    assert waiting["stage"] != "inspection_window"

    stopped = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert stopped.status_code == 200
    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    assert done["dynamic_result"]["inspection"] is None


def test_no_manual_window_until_the_application_window_is_ready(exec_client, exec_vm):
    """A launched sample without a window yet must not open the inspection countdown."""
    settings, vmx = exec_vm
    patient = settings.model_copy(
        update={"inspection_seconds": 30, "window_timeout_seconds": 30}
    )
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        telemetry_bytes=_sample_telemetry_bytes(),
        window_states=["pending", "pending", "ready"],
    )
    client = exec_client(stub, vmware_settings=patient)
    created = upload(
        client, mode="dynamic", name="slowwindow.exe", options={"observation_seconds": 60}
    ).json()

    trying = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "awaiting_app_window" and d.get("vm_execution"),
        timeout=10,
    )
    assert trying["vm_execution"]["window_state"] == "waiting"
    assert trying["vm_execution"]["execution_status"] == "running"
    assert trying["vm_inspection"] is None
    assert trying["stage"] != "inspection_window"

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=15,
    )
    assert waiting["vm_inspection"]["window_open"] is True
    assert waiting["vm_inspection"]["remaining_seconds"] > 0

    stopped = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert stopped.status_code == 200
    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["execution"]["window_state"] == "ready"
    assert result["execution"]["window_title"] == "SENTINEL test window"
    assert result["inspection"]["ended_reason"] == "manual_stop"
    assert result["execution"]["termination_confirmed"] is True
    assert result["cleanup_status"] == "clean"


def test_application_window_timeout_reports_and_cleans_up_without_manual_window(
    exec_client, exec_vm
):
    settings, vmx = exec_vm
    quick = settings.model_copy(
        update={"inspection_seconds": 30, "window_timeout_seconds": 1}
    )
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        telemetry_bytes=_sample_telemetry_bytes(),
        window_states=["pending"],
    )
    doc = _run_dynamic(exec_client(stub, vmware_settings=quick), observation_seconds=60)

    assert doc["status"] == "completed", doc
    r = doc["dynamic_result"]
    assert r["inspection"] is None
    assert r["execution"]["window_state"] == "timeout"
    assert r["execution"]["status"] == "timed_out"
    assert r["stop_reason"] == "window_timeout"
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is True
    assert "killProcessInGuest" in stub.commands
    assert r["telemetry"]["status"] == "collected"
    assert r["cleanup_status"] == "clean"
    assert stub.running is False


def test_stop_while_waiting_for_the_window_cleans_up_without_manual_window(
    exec_client, exec_vm
):
    settings, vmx = exec_vm
    patient = settings.model_copy(
        update={"inspection_seconds": 30, "window_timeout_seconds": 60}
    )
    stub = _make_stub(
        vmx,
        process_stays_alive=True,
        telemetry_bytes=_sample_telemetry_bytes(),
        window_states=["pending"],
    )
    client = exec_client(stub, vmware_settings=patient)
    created = upload(
        client, mode="dynamic", name="stopwindow.exe", options={"observation_seconds": 60}
    ).json()

    wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "awaiting_app_window" and d.get("vm_execution"),
        timeout=10,
    )
    stopped = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert stopped.status_code == 200

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    r = done["dynamic_result"]
    assert r["inspection"] is None
    assert r["execution"]["window_state"] == "manual_stop"
    assert r["execution"]["status"] == "stopped"
    assert r["stop_reason"] == "manual_stop"
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is True
    assert r["cleanup_status"] == "clean"
    assert stub.running is False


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
            lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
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

# ------------------------------------------------------- configured guest privilege role
def _with_privilege(settings, privilege: str):
    return settings.model_copy(update={"guest_privilege": privilege})


def test_administrator_preflight_verifies_role_and_records_mode(exec_client, exec_vm):
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": True,
            "token_elevated": False,
            "uac_enabled": True,
        },
        launcher_meta={"privilege_mode": "administrator", "elevation_required": False},
    )
    client = exec_client(stub, vmware_settings=admin)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed"
    r = doc["dynamic_result"]
    assert r["preflight"]["status"] == "passed"
    assert r["preflight"]["privilege_mode"] == "administrator"
    assert r["environment"]["privilege_mode"] == "administrator"
    assert r["execution"]["privilege_mode"] == "administrator"

    preflight_calls = [c for c in stub.calls if PREFLIGHT_SCRIPT in c]
    assert preflight_calls
    assert any("-ExpectedPrivilege" in c and "administrator" in c for c in preflight_calls)
    assert not any("-RequireNonAdmin" in c for c in preflight_calls)


def test_launcher_runs_in_console_session_so_uac_prompt_is_visible(exec_client, exec_vm):
    """A requireAdministrator sample can only raise UAC in the guest's console session."""
    settings, vmx = exec_vm
    stub = _make_stub(vmx)
    client = exec_client(stub, vmware_settings=settings)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)
    assert doc["status"] == "completed"

    calls = _launcher_calls(stub)
    assert len(calls) == 1
    call = calls[0]
    assert "-noWait" in call
    assert "-interactive" in call
    assert "-activeWindow" in call


def test_elevated_token_still_launches_in_the_console_session_for_the_window(exec_client, exec_vm):
    """An elevated token avoids UAC, but the sample still needs the interactive console session."""
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": True,
            "token_elevated": True,
            "uac_enabled": True,
        },
        launcher_meta={
            "privilege_mode": "administrator",
            "elevation_required": False,
            "account_is_admin": True,
            "token_elevated": True,
            "uac_status": "not_required",
        },
    )
    client = exec_client(stub, vmware_settings=admin)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed"
    assert doc["dynamic_result"]["preflight"]["token_elevated"] is True
    calls = _launcher_calls(stub)
    assert len(calls) == 1
    assert "-noWait" in calls[0]
    # The elevated token cannot show UAC, but the launcher still runs in the console session so
    # the sample's application window exists on the desktop the operator uses.
    assert "-interactive" in calls[0]
    assert "-activeWindow" in calls[0]


def test_administrator_role_mismatch_blocks_even_if_guest_reports_passed(exec_client, exec_vm):
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": False,
            "token_elevated": False,
        },
    )
    doc = _run_dynamic(exec_client(stub, vmware_settings=admin))

    assert doc["status"] == "failed"
    assert doc["error"].startswith("preflight_blocked:")
    assert "guest_account_not_administrator" in doc["error"]
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False


def test_standard_role_mismatch_blocks_when_account_is_admin(exec_client, exec_vm):
    settings, vmx = exec_vm
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "standard",
            "account_is_admin": True,
            "token_elevated": False,
        },
    )
    doc = _run_dynamic(exec_client(stub, vmware_settings=settings))

    assert doc["status"] == "failed"
    assert "guest_account_is_admin" in doc["error"]
    assert stub.running is False


def test_preflight_blocks_when_uac_is_disabled(exec_client, exec_vm):
    _, vmx = exec_vm
    stub = _make_stub(vmx, preflight_overrides={"uac_enabled": False})
    doc = _run_dynamic(exec_client(stub))

    assert doc["status"] == "failed"
    assert "uac_not_enabled" in doc["error"]
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False


# ------------------------------------------------------------------- UAC launch outcomes
def test_approved_uac_launch_is_recorded(exec_client, exec_vm):
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": True,
            "token_elevated": False,
        },
        launcher_meta={
            "privilege_mode": "administrator",
            "elevation_required": True,
            "account_is_admin": True,
            "token_elevated": False,
            "uac_status": "approved",
        },
    )
    client = exec_client(stub, vmware_settings=admin)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed"
    r = doc["dynamic_result"]
    assert r["execution"]["uac_status"] == "approved"
    assert r["execution"]["elevation_required"] is True
    assert r["execution"]["account_is_admin"] is True
    assert r["execution"]["token_elevated"] is False


def test_uac_denied_is_reported_and_cleaned_up_without_manual_window(exec_client, exec_vm):
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": True,
            "token_elevated": False,
        },
        launcher_meta={
            "status": "denied",
            "pid": None,
            "process_name": None,
            "launcher_pid": 5150,
            "privilege_mode": "administrator",
            "elevation_required": True,
            "account_is_admin": True,
            "token_elevated": False,
            "uac_status": "denied",
            "error": "The guest UAC elevation request was denied or cancelled",
        },
    )
    client = exec_client(stub, vmware_settings=admin)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=1)

    assert doc["status"] == "completed"
    r = doc["dynamic_result"]
    assert r["execution"]["status"] == "failed"
    assert r["execution"]["launch_method"] == "powershell_start_process"
    assert r["execution"]["stop_reason"] == "uac_denied"
    assert r["execution"]["uac_status"] == "denied"
    assert r["execution"]["termination_confirmed"] is True
    assert r["inspection"] is None
    assert r["cleanup_status"] == "clean"
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False
    assert doc["stage"] != "awaiting_manual_inspection"


def test_uac_timeout_is_bounded_and_terminates_pending_launcher(exec_client, exec_vm):
    settings, vmx = exec_vm
    admin = _with_privilege(settings, "administrator")

    started = time.monotonic()
    stub = _make_stub(
        vmx,
        preflight_overrides={
            "privilege_mode": "administrator",
            "account_is_admin": True,
            "token_elevated": False,
        },
        launcher_stays_pending=True,
    )
    client = exec_client(stub, vmware_settings=admin)
    client.app.state.settings.dynamic.observation_seconds_min = 1
    doc = _run_dynamic(client, observation_seconds=30)
    elapsed = time.monotonic() - started

    assert doc["status"] == "completed"
    r = doc["dynamic_result"]
    assert r["execution"]["uac_status"] == "timed_out"
    assert r["execution"]["stop_reason"] == "uac_timeout"
    assert r["execution"]["termination_attempted"] is True
    assert r["execution"]["termination_confirmed"] is True
    assert r["inspection"] is None
    assert r["cleanup_status"] == "clean"
    assert elapsed < 20
    kill_calls = [c for c in stub.calls if VmrunStub.command_of(c) == "killProcessInGuest"]
    assert any("5150" in c for c in kill_calls)
    assert SAMPLE_GUEST_PATH not in stub.guest_files
    assert stub.running is False
