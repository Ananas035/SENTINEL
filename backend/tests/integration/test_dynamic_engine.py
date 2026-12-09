"""End-to-end tests of the dynamic engine through the HTTP API, using a vmrun stand-in.

Each test uploads a PE in dynamic mode and waits for the run to finish. Covered:
  - Success: the run completes; vmrun restores the snapshot, starts the VM, waits for Tools,
    copies the sample using its sanitized uploaded name, verifies it exists in the guest, and
    reads it back to compare its SHA-256 with the uploaded sample.
  - A VM that is already running (snapshot taken powered on) is not started again.
  - Any failing step fails the run with the step name in the error, no stored result, and no
    password or host path in the error.
  - A NAT adapter is refused with `network_not_isolated` and the VM is powered off.
  - Incomplete VMWARE_ settings fail the run with `dynamic_not_configured` naming them.
  - Two dynamic runs never overlap: their vmrun commands appear one run after the other.
The sample copied into the guest is the stored sample on the host. No VMware is used; see
STATUS.md for what this does and does not prove. Uses mongomock.
"""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from app.core.config import VmwareSettings
from app.main import create_app
from app.engines.dynamic.engine import DynamicEngine
from app.engines.dynamic.vmware import VmwareController
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.dynamic_event_repository import DynamicEventRepository
from app.repositories.dynamic_vm_repository import DynamicVmRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.common import AnalysisMode
from tests.helpers.vmrun_stub import VmrunStub
from tests.integration.test_analyses_api import upload, wait_for
from tests.conftest import PASSWORD as USER_PASSWORD

GUEST_PASSWORD = "guest-pw-1234"
SAMPLE_NAME = "invoice_final.exe"


async def no_sleep(_seconds):
    return None


@pytest.fixture
def vm(tmp_path):
    vmrun = tmp_path / "vmrun.exe"
    vmrun.write_text("")
    vmx = tmp_path / "vms" / "win10.vmx"
    vmx.parent.mkdir()
    vmx.write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\n')
    settings = VmwareSettings(
        vmrun_path=str(vmrun), win_vmx_path=str(vmx), win_snapshot="clean-base",
        guest_user="analyst", guest_password=GUEST_PASSWORD, inspection_seconds=1,
    )
    return settings, vmx


@pytest.fixture
def dynamic_client(make_client, db, vm):
    settings, _ = vm

    def _make(stub: VmrunStub, vmware_settings=None):
        s = vmware_settings or settings
        engine = DynamicEngine(
            s, ResultRepository(db), AnalysisRepository(db), DynamicVmRepository(db),
            controller=VmwareController(s, runner=stub, sleep=no_sleep),
            events=DynamicEventRepository(db),
        )
        client = make_client(engines={AnalysisMode.DYNAMIC: engine})
        client.post("/api/auth/register", json={"name": "A", "email": "a@example.com", "password": USER_PASSWORD})
        return client

    return _make


def finish(client):
    created = upload(client, mode="dynamic", name=SAMPLE_NAME).json()
    return wait_for(client, created["analysis_id"], lambda d: d["status"] in ("completed", "failed"), timeout=10)


def test_run_prepares_the_vm_and_stores_an_honest_result(dynamic_client, vm, tmp_path):
    settings, vmx = vm
    stub = VmrunStub(str(vmx))
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "completed" and doc["error"] is None

    assert stub.commands == [
        "revertToSnapshot", "list", "start", "checkToolsState",
        "copyFileFromHostToGuest", "fileExistsInGuest", "copyFileFromGuestToHost",
        # cleanup: the staged file is found, deleted, and confirmed gone, then the VM is powered off
        "fileExistsInGuest", "deleteFileInGuest", "fileExistsInGuest", "list", "stop", "list",
    ]
    assert stub.calls[0][-2:] == [str(vmx), "clean-base"]
    copy = next(call for call in stub.calls if VmrunStub.command_of(call) == "copyFileFromHostToGuest")
    host_source, guest_target = copy[-2], copy[-1]
    assert host_source.endswith(doc["sample_id"]) and "data" in host_source  # the stored, hash-named sample
    assert guest_target == "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"

    r = doc["dynamic_result"]
    assert [s["name"] for s in r["steps"]] == [
        "restore_clean_snapshot", "network_check", "start_vm", "wait_for_vmware_tools",
        "copy_sample_to_guest", "verify_sample_hash", "inspection_window", "cleanup",
    ]
    verify = next(s for s in r["steps"] if s["name"] == "verify_sample_hash")
    assert doc["sample_id"] in verify["detail"]
    assert r["dynamic_verdict"] == "inconclusive" and r["stop_reason"] == "not_executed"
    assert r["cleanup_status"] == "clean" and r["coverage"]["required_gate_passed"] is False
    assert {g["name"] for g in r["coverage"]["gaps"]} >= {"sample_execution", "sysmon_telemetry"}
    assert r["findings"] == [] and r["sample_sha256"] == doc["sample_id"]
    assert r["environment"]["vm_name"] == "win10" and r["environment"]["guest_sample_path"] == guest_target
    assert r["environment"]["vm_state"] == "stopped" and stub.running is False
    # the 1-second test window expired on its own and the result records it
    assert r["inspection"]["planned_seconds"] == 1 and r["inspection"]["ended_early"] is False
    assert doc["vm_inspection"] is None and doc["vm_quarantined"] is False
    assert str(tmp_path) not in json.dumps(doc)  # no host path anywhere in the API response
    assert GUEST_PASSWORD not in json.dumps(doc)


def test_inspection_window_exposes_a_countdown_and_keeps_the_sample(dynamic_client, vm):
    settings, vmx = vm
    longer = settings.model_copy(update={"inspection_seconds": 30})
    stub = VmrunStub(str(vmx))
    client = dynamic_client(stub, vmware_settings=longer)
    created = upload(client, mode="dynamic", name=SAMPLE_NAME).json()

    doc = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    inspection = doc["vm_inspection"]
    assert doc["status"] == "running"
    assert inspection["state"] == "inspecting"
    assert inspection["vm_state"] == "running"
    assert inspection["cleanup_status"] == "pending"
    assert inspection["remaining_seconds"] > 0
    assert inspection["started_at"] and inspection["expires_at"]
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    assert stub.running is True and guest_path in stub.guest_files
    assert "deleteFileInGuest" not in stub.commands  # the sample is available during the window

    response = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert response.status_code == 200 and response.json() == {"status": "stopped"}
    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["cleanup_status"] == "clean"
    assert result["inspection"]["ended_early"] is True
    assert result["environment"]["vm_state"] == "stopped"
    assert stub.running is False and guest_path not in stub.guest_files
    assert stub.commands.count("deleteFileInGuest") == 1
    assert done["vm_inspection"] is None and done["vm_quarantined"] is False


def test_manual_stop_does_not_clean_up_twice(dynamic_client, vm):
    settings, vmx = vm
    longer = settings.model_copy(update={"inspection_seconds": 30})
    stub = VmrunStub(str(vmx))
    client = dynamic_client(stub, vmware_settings=longer)
    created = upload(client, mode="dynamic", name=SAMPLE_NAME).json()
    wait_for(client, created["analysis_id"], lambda d: d.get("stage") == "inspection_window", timeout=10)

    first = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert first.status_code == 200
    wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    deletes = stub.commands.count("deleteFileInGuest")

    second = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert second.status_code == 200 and second.json() == {"status": "already_stopped"}
    assert stub.commands.count("deleteFileInGuest") == deletes


def test_finish_inspection_and_continue_never_executes_when_execution_is_disabled(dynamic_client, vm):
    settings, vmx = vm
    longer = settings.model_copy(update={"inspection_seconds": 30})
    stub = VmrunStub(str(vmx))
    client = dynamic_client(stub, vmware_settings=longer)
    created = upload(client, mode="dynamic", name=SAMPLE_NAME).json()
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"

    waiting = wait_for(
        client,
        created["analysis_id"],
        lambda d: d.get("stage") == "inspection_window" and d.get("vm_inspection"),
        timeout=10,
    )
    inspection = waiting["vm_inspection"]
    assert inspection["execution_enabled"] is False
    assert inspection["auto_execute_after_inspection"] is False
    assert inspection["phase"] == "pre_execution"

    response = client.post(f"/api/analyses/{created['analysis_id']}/continue-vm")
    assert response.status_code == 200 and response.json() == {"status": "continuing"}

    done = wait_for(client, created["analysis_id"], lambda d: d["status"] == "completed", timeout=10)
    result = done["dynamic_result"]
    assert result["inspection"]["ended_reason"] == "manual_continue"
    assert result["inspection"]["ended_early"] is True
    assert result["execution"]["status"] == "not_executed"
    assert result["cleanup_status"] == "clean"
    assert "runProgramInGuest" not in stub.commands  # nothing was launched
    assert guest_path not in stub.guest_files and stub.running is False

    # The run has finished: asking again is a clear 409, not a second cleanup or a launch.
    again = client.post(f"/api/analyses/{created['analysis_id']}/continue-vm")
    assert again.status_code == 409
    assert "nothing to continue" in again.json()["detail"]


def test_restart_during_inspection_quarantines_the_vm_until_recovery(settings, db, tmp_path):
    vmrun = tmp_path / "vmrun.exe"
    vmrun.write_text("")
    vmx = tmp_path / "vms" / "win10.vmx"
    vmx.parent.mkdir()
    vmx.write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\n')
    long_settings = VmwareSettings(
        vmrun_path=str(vmrun), win_vmx_path=str(vmx), win_snapshot="clean-base",
        guest_user="analyst", guest_password=GUEST_PASSWORD, inspection_seconds=30,
    )
    short_settings = long_settings.model_copy(update={"inspection_seconds": 1})
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"

    stub1 = VmrunStub(str(vmx))
    engine1 = DynamicEngine(
        long_settings, ResultRepository(db), AnalysisRepository(db), DynamicVmRepository(db),
        controller=VmwareController(long_settings, runner=stub1, sleep=no_sleep),
        events=DynamicEventRepository(db),
    )
    first = TestClient(create_app(settings, db=db, engines={AnalysisMode.DYNAMIC: engine1}))
    first.__enter__()
    try:
        first.post("/api/auth/register", json={"name": "A", "email": "a@example.com", "password": USER_PASSWORD})
        created = upload(first, mode="dynamic", name=SAMPLE_NAME).json()
        wait_for(first, created["analysis_id"], lambda d: d.get("stage") == "inspection_window", timeout=10)
        assert stub1.running is True and guest_path in stub1.guest_files
    finally:
        first.__exit__(None, None, None)  # cancels the run task, leaving the window record open

    # A fresh process: startup recovery must not trust the open window.
    stub2 = VmrunStub(str(vmx), running=True)
    stub2.guest_files.add(guest_path)
    engine2 = DynamicEngine(
        short_settings, ResultRepository(db), AnalysisRepository(db), DynamicVmRepository(db),
        controller=VmwareController(short_settings, runner=stub2, sleep=no_sleep),
        events=DynamicEventRepository(db),
    )
    second = TestClient(create_app(settings, db=db, engines={AnalysisMode.DYNAMIC: engine2}))
    second.__enter__()
    try:
        recovered = asyncio.run(AnalysisRepository(db).get_internal(created["analysis_id"]))
        assert recovered["status"] == "failed"
        assert recovered["error"].startswith("inspection_interrupted")
        state = asyncio.run(DynamicVmRepository(db).get())
        assert state["state"] == "quarantined"
        assert stub2.running is False and guest_path not in stub2.guest_files

        second.post("/api/auth/register", json={"name": "B", "email": "b@example.com", "password": USER_PASSWORD})
        refused = upload(second, mode="dynamic", name=SAMPLE_NAME).json()
        doc = wait_for(second, refused["analysis_id"], lambda d: d["status"] == "failed", timeout=10)
        assert doc["error"].startswith("vm_quarantined")
        assert doc["vm_quarantined"] is True
        assert "copyFileFromHostToGuest" not in stub2.commands

        calls = len(stub2.calls)
        response = second.post(f"/api/analyses/{refused['analysis_id']}/stop-vm")
        assert response.status_code == 200
        assert len(stub2.calls) > calls  # recovery did touch the VM
        assert asyncio.run(DynamicVmRepository(db).get())["state"] == "idle"

        again = finish(second)  # a new run is allowed and completes
        assert again["status"] == "completed"
        assert again["dynamic_result"]["cleanup_status"] == "clean"
    finally:
        second.__exit__(None, None, None)


def test_a_vm_that_is_already_running_is_not_started_again(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), running=True)
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "completed" and "start" not in stub.commands
    assert [s["detail"] for s in doc["dynamic_result"]["steps"] if s["name"] == "start_vm"] == ["already_running"]


def test_a_failing_step_fails_the_run_without_a_result(dynamic_client, vm):
    _, vmx = vm
    leak = f"Error: login {GUEST_PASSWORD} failed for {vmx}"
    stub = VmrunStub(str(vmx), fail_on={"start": (1, leak)})
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "failed" and doc["dynamic_result"] is None
    assert doc["error"].startswith("start_vm: vmrun start failed")
    assert GUEST_PASSWORD not in doc["error"] and str(vmx) not in doc["error"]
    assert "copyFileFromHostToGuest" not in stub.commands  # nothing after the failed step


def test_snapshot_restore_failure_quarantines_the_vm_before_anything_else(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), running=True, fail_on={"revertToSnapshot": (1, "Error: The snapshot does not exist")})
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "failed" and doc["error"].startswith("restore_clean_snapshot:")
    assert "quarantined" in doc["error"]
    # the failed reset is followed by a forced power-off, and nothing is copied
    assert stub.commands == ["revertToSnapshot", "list", "stop", "list"]
    assert stub.running is False and "copyFileFromHostToGuest" not in stub.commands


def test_copy_failure_after_retries_fails_the_run(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), fail_on={"copyFileFromHostToGuest": (1, "Error: A file was not found")})
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "failed" and doc["error"].startswith("copy_sample_to_guest:")
    assert stub.commands.count("copyFileFromHostToGuest") == 5


def test_copy_is_reported_failed_if_guest_verification_fails(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), fail_on={"fileExistsInGuest": (1, "Error: file not found")})
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "failed" and doc["error"].startswith("copy_sample_to_guest:")
    # five copy attempts, then one cleanup check that also reports "not found"
    assert stub.commands.count("fileExistsInGuest") == 6


def test_guest_hash_mismatch_fails_the_run_without_a_result(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), guest_file_bytes=b"a different file")
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "failed" and doc["dynamic_result"] is None
    assert doc["error"].startswith("verify_sample_hash:")
    assert "guest_hash_mismatch" in doc["error"]
    assert "copyFileFromGuestToHost" in stub.commands


def test_a_failed_reset_quarantines_the_vm_until_stop_vm_clears_it(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(
        str(vmx), running=True,
        fail_on={"revertToSnapshot": ([1, 0], "Error: The snapshot is locked")},
    )
    client = dynamic_client(stub)
    first = finish(client)
    assert first["status"] == "failed" and "quarantined" in first["error"]

    calls_before = len(stub.calls)
    second = finish(client)
    assert second["status"] == "failed" and second["error"].startswith("vm_quarantined")
    assert len(stub.calls) == calls_before  # a quarantined VM is not touched

    response = client.post(f"/api/analyses/{second['analysis_id']}/stop-vm")
    assert response.status_code == 200
    assert stub.running is False

    third = finish(client)
    assert third["status"] == "completed"
    assert third["dynamic_result"]["cleanup_status"] == "clean"


def test_failed_cleanup_is_reported_and_quarantines_the_vm(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), fail_on={"deleteFileInGuest": (1, "Error: access denied")})
    client = dynamic_client(stub)
    doc = finish(client)
    assert doc["status"] == "completed"  # the staging itself worked
    result = doc["dynamic_result"]
    assert result["cleanup_status"] == "cleanup_failed"
    assert result["environment"]["vm_state"] == "unknown"

    refused = finish(client)
    assert refused["status"] == "failed" and refused["error"].startswith("vm_quarantined")


def test_stop_vm_endpoint_gracefully_stops_the_sandbox(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx))
    client = dynamic_client(stub)
    doc = finish(client)
    stub.running = True  # simulate a VM left running (cleanup skipped, or started by hand)

    response = client.post(f"/api/analyses/{doc['analysis_id']}/stop-vm")

    assert response.status_code == 200 and response.json() == {"status": "stopped"}
    assert stub.commands[-3:] == ["list", "stop", "list"]
    assert stub.calls[-2][-1] == "soft"


def test_stop_vm_keeps_the_quarantine_until_the_staged_sample_is_gone(dynamic_client, vm, db):
    """Recovery is not allowed to report success while the guest file is still there."""
    _, vmx = vm
    stub = VmrunStub(
        str(vmx),
        fail_on={
            "deleteFileInGuest": (1, "Error: You do not have access rights to this file"),
            "runProgramInGuest": (1, "Error: The operation was canceled"),
        },
    )
    client = dynamic_client(stub)
    doc = finish(client)
    assert doc["dynamic_result"]["cleanup_status"] == "cleanup_failed"
    state = asyncio.run(DynamicVmRepository(db).get())
    assert state["state"] == "quarantined"
    guest_path = doc["dynamic_result"]["environment"]["guest_sample_path"]
    assert guest_path in stub.guest_files

    # Repeated clicks retry the same cleanup and must not clear the flag while the file remains.
    for _ in range(2):
        refused = client.post(f"/api/analyses/{doc['analysis_id']}/stop-vm")
        assert refused.status_code == 502
        assert refused.json()["error"] == "vm_stop_failed"
        assert "stays quarantined" in refused.json()["detail"]
        assert asyncio.run(DynamicVmRepository(db).get())["state"] == "quarantined"
        assert guest_path in stub.guest_files

    # The guest-side problem is resolved: the same action verifies the file is gone and clears it.
    stub.fail_on.clear()
    ok = client.post(f"/api/analyses/{doc['analysis_id']}/stop-vm")
    assert ok.status_code == 200
    assert guest_path not in stub.guest_files
    assert asyncio.run(DynamicVmRepository(db).get())["state"] == "idle"

    # Idempotent: another stop after recovery is a no-op, not a failure or a reopened session.
    again = client.post(f"/api/analyses/{doc['analysis_id']}/stop-vm")
    assert again.status_code == 200 and again.json() == {"status": "already_stopped"}


def test_stop_vm_recovery_of_a_powered_off_guest_requires_the_clean_snapshot(db, vm, make_client):
    """An unreachable guest cannot be inspected; the snapshot the next run restores must exist."""
    vmware_settings, vmx = vm
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm_state = DynamicVmRepository(db)
    asyncio.run(vm_state.quarantine("the staged sample could not be removed (test)", guest_path))

    stub = VmrunStub(
        str(vmx),
        snapshots=["other"],
        fail_on={"fileExistsInGuest": (1, "Error: The virtual machine is not powered on")},
    )
    engine = DynamicEngine(
        vmware_settings, ResultRepository(db), AnalysisRepository(db), vm_state,
        controller=VmwareController(vmware_settings, runner=stub, sleep=no_sleep),
        events=DynamicEventRepository(db),
    )
    client = make_client(engines={AnalysisMode.DYNAMIC: engine})
    client.post("/api/auth/register", json={"name": "A", "email": "a@example.com", "password": USER_PASSWORD})
    created = upload(client, mode="dynamic", name=SAMPLE_NAME).json()
    blocked = wait_for(client, created["analysis_id"], lambda d: d["status"] == "failed", timeout=10)
    assert blocked["error"].startswith("vm_quarantined")

    refused = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert refused.status_code == 502
    assert "clean snapshot is unusable" in refused.json()["detail"]
    assert asyncio.run(vm_state.get())["state"] == "quarantined"

    stub.snapshots = ["clean-base"]
    ok = client.post(f"/api/analyses/{created['analysis_id']}/stop-vm")
    assert ok.status_code == 200 and ok.json() == {"status": "already_stopped"}
    assert asyncio.run(vm_state.get())["state"] == "idle"
    assert "revertToSnapshot" not in stub.commands  # recovery never discards the VM disk


def test_nat_adapter_is_refused_and_the_vm_is_powered_off(dynamic_client, vm):
    _, vmx = vm
    vmx.write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "nat"\n')
    stub = VmrunStub(str(vmx))
    doc = finish(dynamic_client(stub))
    assert doc["status"] == "failed" and "network_not_isolated" in doc["error"]
    # never started, never copied; the network check and the emergency cleanup power it off
    assert stub.commands == ["revertToSnapshot", "stop", "fileExistsInGuest", "list"]


def test_incomplete_settings_fail_with_the_names_of_the_missing_ones(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx))
    doc = finish(dynamic_client(stub, VmwareSettings()))
    assert doc["status"] == "failed" and doc["error"].startswith("dynamic_not_configured")
    assert "VMWARE_VMRUN_PATH" in doc["error"] and "VMWARE_GUEST_PASSWORD" in doc["error"]
    assert stub.calls == []


def test_two_runs_never_use_the_vm_at_the_same_time(dynamic_client, vm):
    _, vmx = vm
    stub = VmrunStub(str(vmx), delay=0.05)  # slow enough that the two runs really overlap in time
    client = dynamic_client(stub)
    ids = [upload(client, mode="dynamic").json()["analysis_id"] for _ in range(2)]
    for analysis_id in ids:
        wait_for(client, analysis_id, lambda d: d["status"] in ("completed", "failed"), timeout=10)
    one_run = [
        "revertToSnapshot", "list", "start", "checkToolsState",
        "copyFileFromHostToGuest", "fileExistsInGuest", "copyFileFromGuestToHost",
        "fileExistsInGuest", "deleteFileInGuest", "fileExistsInGuest", "list", "stop", "list",
    ]
    # cleanup powers the VM off, so the second run starts it again; neither run overlaps the other
    assert stub.commands == one_run + one_run


TELEMETRY_PATH = "C:\\telemetry\\sysmon.jsonl"
TELEMETRY_EXPORT = "\n".join(
    json.dumps(record)
    for record in (
        {
            "EventID": 1, "UtcTime": "2026-01-01 10:00:00.000",
            "ProcessGuid": "{SAMPLE}", "ProcessId": 100, "ParentProcessGuid": "{EXPLORER}",
            "Image": "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe",
            "CommandLine": "SENTINEL-sample.exe",
        },
        {
            "EventID": 1, "UtcTime": "2026-01-01 10:00:01.000",
            "ProcessGuid": "{CHILD}", "ProcessId": 101, "ParentProcessGuid": "{SAMPLE}",
            "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami",
        },
        {
            "EventID": 3, "UtcTime": "2026-01-01 10:00:02.000",
            "ProcessGuid": "{CHILD}", "Image": "C:\\Windows\\System32\\cmd.exe",
            "Protocol": "tcp", "DestinationIp": "10.0.0.5", "DestinationPort": 443,
        },
    )
).encode()


def test_imports_a_configured_guest_telemetry_export(dynamic_client, vm, db):
    settings, vmx = vm
    configured = settings.model_copy(update={"guest_telemetry_path": TELEMETRY_PATH})
    stub = VmrunStub(str(vmx), guest_file_content={TELEMETRY_PATH: TELEMETRY_EXPORT})
    doc = finish(dynamic_client(stub, vmware_settings=configured))

    assert doc["status"] == "completed" and doc["error"] is None
    result = doc["dynamic_result"]
    assert result["cleanup_status"] == "clean" and result["dynamic_verdict"] == "inconclusive"

    status = result["telemetry"]
    assert status["status"] == "collected" and status["event_count"] == 3
    assert status["categories"] == {"process": 2, "network": 1}
    assert status["source"] == TELEMETRY_PATH

    assert [step["name"] for step in result["steps"]] == [
        "restore_clean_snapshot", "network_check", "start_vm", "wait_for_vmware_tools",
        "copy_sample_to_guest", "verify_sample_hash", "inspection_window", "collect_telemetry",
        "cleanup",
    ]
    # the sample hash read-back and the telemetry export are two separate guest reads
    assert stub.commands.count("copyFileFromGuestToHost") == 2

    tree = result["process_tree"]
    assert [node["name"] for node in tree["nodes"]] == ["SENTINEL-sample.exe", "cmd.exe"]
    assert tree["edges"] == [
        {"from": "{SAMPLE}", "to": "{CHILD}", "relationship": "parent_of", "basis": "guid"}
    ]
    assert result["network_analysis"]["status"] == "collected"
    assert result["network_analysis"]["connections"][0]["destination_ip"] == "10.0.0.5"
    assert result["artifacts"] == {}

    # the imported lineage is consumed by the existing evidence graph without translation
    process_edges = {
        (edge["from"], edge["to"], edge["relationship"]) for edge in doc["evidence_graph"]["edges"]
    }
    assert ("process:{SAMPLE}", "process:{CHILD}", "parent_of") in process_edges

    source_names = {source["name"] for source in result["coverage"]["sources"]}
    gap_names = {gap["name"] for gap in result["coverage"]["gaps"]}
    assert "sysmon_telemetry" in source_names
    assert {"sample_execution", "network_capture"} <= gap_names
    assert "sysmon_telemetry" not in gap_names

    stored = asyncio.run(DynamicEventRepository(db).count_for_analysis(doc["analysis_id"]))
    assert stored == 3
    assert str(vmx) not in json.dumps(doc) and GUEST_PASSWORD not in json.dumps(doc)


def test_missing_telemetry_export_is_a_gap_and_does_not_fail_the_run(dynamic_client, vm, db):
    settings, vmx = vm
    configured = settings.model_copy(update={"guest_telemetry_path": TELEMETRY_PATH})
    stub = VmrunStub(str(vmx), guest_missing={TELEMETRY_PATH})
    doc = finish(dynamic_client(stub, vmware_settings=configured))

    assert doc["status"] == "completed"
    result = doc["dynamic_result"]
    assert result["cleanup_status"] == "clean"
    assert result["telemetry"]["status"] == "unavailable"
    assert "could not be read" in (result["telemetry"]["note"] or "")
    assert result["process_tree"]["nodes"] == []
    assert result["network_analysis"]["status"] == "not_collected"
    gap = next(g for g in result["coverage"]["gaps"] if g["name"] == "sysmon_telemetry")
    assert "could not be read" in gap["status"]
    assert asyncio.run(DynamicEventRepository(db).count_for_analysis(doc["analysis_id"])) == 0