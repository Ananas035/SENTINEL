"""Unit tests for the VMware controller (app/engines/dynamic/vmware.py), using a vmrun stand-in.

Covered:
  - config_problems names every missing VMWARE_ setting and is empty when all are set.
  - network_problem: host-only and isolated custom networks pass; NAT, bridged, a custom adapter
    on the default NAT/bridged VMnet, and an adapter with no connection type are refused.
  - Each controller step runs the documented vmrun command with the right arguments, guest login
    flags come before the command, and the guest login is sent only for the file copy.
  - A failing vmrun command raises VmwareError with the password, the .vmx path and host paths
    removed from the message.
  - The VM is only started when it is not already running; waiting for VMware Tools handles
    "ready after a few polls", "not installed" and "never ready".
  - The sample copy retries and then gives up; a refused network check powers the VM off.
  - The real runner turns a timeout into a clean error that does not contain the arguments
    (so the password cannot leak through it).
No VMware is used, so none of this proves the real vmrun behaves the same way.
"""

import hashlib
import sys
import time
from pathlib import Path

import pytest

from app.core.config import VmwareSettings
from app.engines.dynamic.vmware import (
    _CLEAR_READ_ONLY_SCRIPT,
    VmwareController,
    VmwareError,
    VmrunTimeoutError,
    config_problems,
    default_runner,
    guest_unreachable,
    network_problem,
    read_vmx,
    tool_report,
)
from tests.helpers.vmrun_stub import VmrunStub

PASSWORD = "s3cret-guest-pw"


@pytest.fixture
def paths(tmp_path):
    vmrun = tmp_path / "vmrun.exe"
    vmrun.write_text("")
    vmx = tmp_path / "win10.vmx"
    vmx.write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\n')
    return vmrun, vmx


@pytest.fixture
def settings(paths):
    vmrun, vmx = paths
    return VmwareSettings(
        vmrun_path=str(vmrun), win_vmx_path=str(vmx), win_snapshot="clean", guest_user="analyst",
        guest_password=PASSWORD, tools_timeout_seconds=9,
    )


async def no_sleep(_seconds):
    return None


def make(settings, **stub_kwargs):
    stub = VmrunStub(settings.win_vmx_path, **stub_kwargs)
    return VmwareController(settings, runner=stub, sleep=no_sleep), stub


# --------------------------------------------------------------------------- configuration
def test_config_problems_lists_every_missing_setting():
    problems = config_problems(VmwareSettings())
    assert [p.split(" ")[0] for p in problems] == [
        "VMWARE_VMRUN_PATH", "VMWARE_WIN_VMX_PATH", "VMWARE_WIN_SNAPSHOT", "VMWARE_GUEST_USER", "VMWARE_GUEST_PASSWORD",
    ]


def test_config_problems_rejects_paths_that_do_not_exist(tmp_path):
    s = VmwareSettings(vmrun_path=str(tmp_path / "nope"), win_vmx_path=str(tmp_path / "nope.vmx"),
                       win_snapshot="c", guest_user="u", guest_password="p")
    assert [p for p in config_problems(s) if "existing file" in p] and len(config_problems(s)) == 2


def test_complete_settings_have_no_problems(settings):
    assert config_problems(settings) == []
    assert all(problem is None for _, _, problem in tool_report(settings))


def test_tool_report_flags_a_nat_adapter(settings, paths):
    paths[1].write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "nat"\n')
    rows = {name: problem for name, _, problem in tool_report(settings)}
    assert rows["vm_network"] and "nat" in rows["vm_network"] and rows["windows_vm"] is None


def test_guest_sample_dir_trailing_slash_is_removed():
    assert VmwareSettings(guest_sample_dir="C:\\Samples\\\\").guest_sample_dir == "C:\\Samples"


def test_sample_goes_to_the_guest_users_desktop_unless_a_folder_is_set():
    assert VmwareSettings(guest_user="analyst").sample_dir == "C:\\Users\\analyst\\Desktop"
    assert VmwareSettings(guest_user="analyst", guest_sample_dir="C:\\Samples").sample_dir == "C:\\Samples"


def test_manual_inspection_window_defaults_to_ten_minutes():
    assert VmwareSettings().inspection_seconds == 600


def test_application_window_wait_defaults_to_sixty_seconds():
    assert VmwareSettings().window_timeout_seconds == 60


# ------------------------------------------------------------------------------ network check
@pytest.mark.parametrize(
    "vmx_text, expected",
    [
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"', None),
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "custom"\nethernet0.vnet = "VMnet2"', None),
        ('ethernet0.present = "FALSE"\nethernet0.connectionType = "nat"', None),
        ('displayName = "no network adapter"', None),
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "nat"', "nat"),
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "bridged"', "bridged"),
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "custom"\nethernet0.vnet = "VMnet8"', "vmnet8"),
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "custom"\nethernet0.vnet = "VMnet0"', "vmnet0"),
        ('ethernet0.present = "TRUE"', "no recognised"),
        ('ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\n'
         'ethernet1.present = "TRUE"\nethernet1.connectionType = "nat"', "ethernet1"),
    ],
)
def test_network_problem(tmp_path, vmx_text, expected):
    f = tmp_path / "a.vmx"
    f.write_text(vmx_text)
    problem = network_problem(read_vmx(f))
    assert (problem is None) if expected is None else (expected in problem)


def test_vmx_keys_are_case_insensitive(tmp_path):
    f = tmp_path / "a.vmx"
    f.write_text('Ethernet0.Present = "TRUE"\nEthernet0.ConnectionType = "NAT"')
    assert network_problem(read_vmx(f)) is not None


# ------------------------------------------------------------------------------- vmrun steps
async def test_revert_runs_the_documented_command(settings):
    vm, stub = make(settings)
    await vm.revert_to_clean_snapshot()
    assert stub.calls == [[settings.vmrun_path, "-T", "ws", "revertToSnapshot", settings.win_vmx_path, "clean"]]


async def test_failed_command_error_has_no_password_or_host_path(settings):
    leaked = f"Error: bad guest login {PASSWORD} for {settings.win_vmx_path} and D:\\Samples\\x.bin"
    vm, _ = make(settings, fail_on={"revertToSnapshot": (1, leaked)})
    with pytest.raises(VmwareError) as exc:
        await vm.revert_to_clean_snapshot()
    message = str(exc.value)
    assert message.startswith("vmrun revertToSnapshot failed")
    assert PASSWORD not in message and settings.win_vmx_path not in message and "D:\\" not in message


async def test_output_starting_with_error_counts_as_failure_even_with_exit_code_zero(settings):
    from app.engines.dynamic.vmware import VmrunResult

    controller = VmwareController(settings, runner=lambda a, t: VmrunResult(0, "Error: The snapshot does not exist"), sleep=no_sleep)
    with pytest.raises(VmwareError, match="snapshot does not exist"):
        await controller.revert_to_clean_snapshot()


async def test_starts_the_vm_only_when_it_is_not_running(settings):
    vm, stub = make(settings, running=False)
    assert await vm.ensure_started() == "started"
    assert stub.commands == ["list", "start"] and stub.calls[1][-1] == "gui"
    vm2, stub2 = make(settings, running=True)
    assert await vm2.ensure_started() == "already_running"
    assert stub2.commands == ["list"]


async def test_start_timeout_continues_if_vmrun_started_the_vm(settings):
    stub = VmrunStub(settings.win_vmx_path)

    def runner(argv, timeout):
        if VmrunStub.command_of(argv) == "start":
            stub.calls.append(list(argv))
            stub.running = True
            raise VmrunTimeoutError("vmrun did not finish within 180s")
        return stub(argv, timeout)

    vm = VmwareController(settings, runner=runner, sleep=no_sleep)
    assert await vm.ensure_started() == "started"
    assert stub.commands == ["list", "start", "list"]


async def test_start_timeout_fails_if_vm_is_not_running(settings):
    stub = VmrunStub(settings.win_vmx_path)

    def runner(argv, timeout):
        if VmrunStub.command_of(argv) == "start":
            stub.calls.append(list(argv))
            raise VmrunTimeoutError("vmrun did not finish within 180s")
        return stub(argv, timeout)

    vm = VmwareController(settings, runner=runner, sleep=no_sleep)
    with pytest.raises(VmrunTimeoutError, match="did not finish within 180s"):
        await vm.ensure_started()


async def test_start_mode_nogui_is_passed_through(settings):
    s = settings.model_copy(update={"start_mode": "nogui"})
    vm, stub = make(s)
    await vm.ensure_started()
    assert stub.calls[1][-1] == "nogui"


async def test_wait_for_tools_polls_until_running(settings):
    vm, stub = make(settings, tools=("unknown", "installed", "running"))
    await vm.wait_for_tools()
    assert stub.commands == ["checkToolsState"] * 3


async def test_wait_for_tools_stops_at_not_installed(settings):
    vm, stub = make(settings, tools=("notInstalled",))
    with pytest.raises(VmwareError, match="not installed"):
        await vm.wait_for_tools()
    assert len(stub.calls) == 1


async def test_wait_for_tools_gives_up_after_the_timeout(settings):
    vm, stub = make(settings, tools=("installed",))
    with pytest.raises(VmwareError, match="did not report ready within 9s \\(last state: installed\\)"):
        await vm.wait_for_tools()
    assert len(stub.calls) == 3  # 9s timeout / 3s poll


async def test_copy_sends_the_guest_login_before_the_command(settings, tmp_path):
    sample = tmp_path / "abc"
    sample.write_bytes(b"x")
    vm, stub = make(settings)
    await vm.copy_sample_to_guest(sample, "C:\\Users\\Public\\sentinel_1")
    assert stub.commands == [
        "copyFileFromHostToGuest",
        "fileExistsInGuest",
    ]
    assert stub.calls[0][3:] == [
        "-gu", "analyst", "-gp", PASSWORD, "copyFileFromHostToGuest",
        settings.win_vmx_path, str(sample), "C:\\Users\\Public\\sentinel_1",
    ]


async def test_copy_retries_then_succeeds(settings, tmp_path):
    vm, stub = make(settings, fail_on={"copyFileFromHostToGuest": ([1, 1, 0], "Error: guest not ready")})
    await vm.copy_sample_to_guest(tmp_path / "s", "C:\\x")
    assert stub.commands == [
        "copyFileFromHostToGuest",
        "copyFileFromHostToGuest",
        "copyFileFromHostToGuest",
        "fileExistsInGuest",
    ]


async def test_copy_does_not_retry_invalid_guest_credentials(settings, tmp_path):
    vm, stub = make(
        settings,
        fail_on={
            "copyFileFromHostToGuest": (
                1,
                "Error: Invalid user name or password for the guest OS",
            )
        },
    )
    with pytest.raises(VmwareError, match="Invalid user name or password"):
        await vm.copy_sample_to_guest(tmp_path / "sample", "C:\\Users\\analyst\\Desktop\\sentinel_sample.exe")
    assert stub.commands == ["copyFileFromHostToGuest"]


async def test_copy_gives_up_after_five_attempts_without_leaking(settings, tmp_path):
    vm, stub = make(settings, fail_on={"copyFileFromHostToGuest": (1, f"Error: {PASSWORD} {tmp_path / 's'}")})
    with pytest.raises(VmwareError) as exc:
        await vm.copy_sample_to_guest(tmp_path / "s", "C:\\x")
    assert stub.commands.count("copyFileFromHostToGuest") == 5
    assert "after 5 attempts" in str(exc.value)
    assert PASSWORD not in str(exc.value) and str(tmp_path) not in str(exc.value)


async def test_hash_sample_in_guest_reads_the_copy_back_and_hashes_it(settings):
    content = b"staged sample bytes"
    expected = hashlib.sha256(content).hexdigest()
    vm, stub = make(settings, guest_file_bytes=content)
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"

    assert await vm.hash_sample_in_guest(guest_path) == expected
    assert stub.commands == ["copyFileFromGuestToHost"]
    assert stub.calls[0][3:8] == [
        "-gu", "analyst", "-gp", PASSWORD, "copyFileFromGuestToHost",
    ]
    assert stub.calls[0][8:10] == [settings.win_vmx_path, guest_path]
    assert not Path(stub.calls[0][-1]).exists()  # the host temp file is removed


async def test_hash_sample_in_guest_accepts_samples_larger_than_the_script_cap(settings):
    content = b"x" * (9 * 1024 * 1024)
    expected = hashlib.sha256(content).hexdigest()
    vm, _ = make(settings, guest_file_bytes=content)

    assert await vm.hash_sample_in_guest("C:\\Users\\analyst\\Desktop\\big.exe") == expected


async def test_hash_guest_file_honours_an_explicit_size_limit(settings):
    vm, _ = make(settings, guest_file_bytes=b"y" * 64)
    with pytest.raises(VmwareError) as exc:
        await vm.hash_guest_file("C:\\Sentinel\\collector\\launch-sample.ps1", max_bytes=32)
    assert "larger than the 32-byte limit" in str(exc.value)


async def test_hash_sample_in_guest_reports_a_failed_copy_without_leaking(settings):
    vm, _ = make(
        settings,
        fail_on={"copyFileFromGuestToHost": (1, f"Error: {PASSWORD} C:\\Users\\analyst\\Desktop\\x.exe")},
    )
    with pytest.raises(VmwareError) as exc:
        await vm.hash_sample_in_guest("C:\\Users\\analyst\\Desktop\\x.exe")
    message = str(exc.value)
    assert message.startswith("vmrun copyFileFromGuestToHost failed")
    assert PASSWORD not in message and "C:\\Users" not in message


async def test_fetch_guest_telemetry_returns_bytes_and_removes_the_temp_file(settings):
    content = b'{"EventID":1,"UtcTime":"2026-01-01 10:00:00.000"}\n'
    vm, stub = make(settings, guest_file_content={"C:\\telemetry\\sysmon.jsonl": content})

    assert await vm.fetch_guest_telemetry("C:\\telemetry\\sysmon.jsonl", 1024) == content
    assert stub.commands == ["copyFileFromGuestToHost"]
    assert not Path(stub.calls[0][-1]).exists()


async def test_fetch_guest_telemetry_refuses_an_oversized_export(settings):
    vm, _ = make(settings, guest_file_content={"C:\\t.jsonl": b"x" * 100})
    with pytest.raises(VmwareError) as exc:
        await vm.fetch_guest_telemetry("C:\\t.jsonl", 50)
    assert "larger than the 50-byte limit" in str(exc.value)


async def test_fetch_guest_telemetry_reports_a_missing_export(settings):
    vm, _ = make(settings, guest_missing={"C:\\t.jsonl"})
    with pytest.raises(VmwareError):
        await vm.fetch_guest_telemetry("C:\\t.jsonl", 1024)


async def test_remove_sample_from_guest_deletes_only_when_present(settings):
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, stub = make(settings)
    stub.guest_files.add(guest_path)

    assert await vm.remove_sample_from_guest(guest_path) is True
    assert stub.commands == ["fileExistsInGuest", "deleteFileInGuest", "fileExistsInGuest"]
    assert guest_path not in stub.guest_files

    vm2, stub2 = make(settings)  # nothing staged: the "not found" answer is not an error
    assert await vm2.remove_sample_from_guest(guest_path) is False
    assert stub2.commands == ["fileExistsInGuest"]


async def test_remove_sample_clears_a_read_only_attribute_and_retries_once(settings):
    """The staged copy inherits the host sample's read-only flag; Windows refuses to delete it."""
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, stub = make(
        settings,
        fail_on={"deleteFileInGuest": ([1, 0], "Error: Access is denied")},
    )
    stub.guest_files.add(guest_path)

    assert await vm.remove_sample_from_guest(guest_path) is True
    assert stub.commands == [
        "fileExistsInGuest",
        "deleteFileInGuest",
        "runProgramInGuest",
        "deleteFileInGuest",
        "fileExistsInGuest",
    ]
    attrib = next(call for call in stub.calls if VmrunStub.command_of(call) == "runProgramInGuest")
    assert attrib[-2:] == [_CLEAR_READ_ONLY_SCRIPT, guest_path]
    assert "attrib.exe" not in attrib  # direct `attrib -R` is a no-op through runProgramInGuest
    assert guest_path not in stub.guest_files


async def test_remove_sample_handles_the_exact_real_vmrun_read_only_message(settings):
    """The real failure on the configured VM was phrased like this, not "Access is denied"."""
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, stub = make(
        settings,
        fail_on={"deleteFileInGuest": ([1, 0], "Error: You do not have access rights to this file")},
    )
    stub.guest_files.add(guest_path)

    assert await vm.remove_sample_from_guest(guest_path) is True
    assert stub.commands == [
        "fileExistsInGuest",
        "deleteFileInGuest",
        "runProgramInGuest",
        "deleteFileInGuest",
        "fileExistsInGuest",
    ]
    attrib = next(call for call in stub.calls if VmrunStub.command_of(call) == "runProgramInGuest")
    assert attrib[-2:] == [_CLEAR_READ_ONLY_SCRIPT, guest_path]
    assert guest_path not in stub.guest_files


async def test_remove_sample_retries_a_transient_refusal_after_clearing_read_only(settings):
    """A scanner can hold the file briefly; the bounded retry must not give up on the first refusal."""
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, stub = make(
        settings,
        fail_on={"deleteFileInGuest": ([1, 1, 0], "Error: Access is denied")},
    )
    stub.guest_files.add(guest_path)

    assert await vm.remove_sample_from_guest(guest_path) is True
    assert stub.commands.count("deleteFileInGuest") == 3
    assert guest_path not in stub.guest_files


async def test_remove_sample_keeps_failing_when_the_guest_cannot_be_asked(settings):
    """A powered-off guest is an error, never an empty guest: cleanup must not claim success."""
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, _ = make(
        settings,
        fail_on={"fileExistsInGuest": (1, "Error: The virtual machine is not powered on")},
    )

    with pytest.raises(VmwareError, match="not powered on"):
        await vm.remove_sample_from_guest(guest_path)


def test_guest_unreachable_only_matches_power_and_tools_states():
    assert guest_unreachable("vmrun fileExistsInGuest failed: Error: The virtual machine is not powered on")
    assert guest_unreachable("Error: VMware Tools are not running in the guest")
    # A refused login or a refused delete is a real failure and must keep the quarantine.
    assert not guest_unreachable("Error: Invalid user name or password for the guest")
    assert not guest_unreachable("Error: You do not have access rights to this file")


def test_read_only_clear_is_a_fixed_property_write_not_a_quoted_switch():
    """Real VM: `attrib.exe -R` through runProgramInGuest exits 0 but leaves the flag set."""
    assert "IsReadOnly" in _CLEAR_READ_ONLY_SCRIPT
    assert "attrib" not in _CLEAR_READ_ONLY_SCRIPT.lower()
    assert "$args[0]" in _CLEAR_READ_ONLY_SCRIPT  # the path is an argv, never interpolated


async def test_remove_sample_reports_when_read_only_cannot_be_cleared(settings):
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, stub = make(
        settings,
        fail_on={
            "deleteFileInGuest": (1, "Error: Access is denied"),
            "runProgramInGuest": (1, "Error: The operation was canceled"),
        },
    )
    stub.guest_files.add(guest_path)

    with pytest.raises(VmwareError) as exc:
        await vm.remove_sample_from_guest(guest_path)
    assert "read-only attribute could not be cleared" in str(exc.value)
    assert guest_path in stub.guest_files  # still there: cleanup must not claim success


async def test_remove_sample_fails_if_the_file_is_still_present_after_delete(settings):
    from app.engines.dynamic.vmware import VmrunResult

    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    stub = VmrunStub(settings.win_vmx_path)
    stub.guest_files.add(guest_path)

    def runner(argv, timeout):
        if VmrunStub.command_of(argv) == "deleteFileInGuest":
            stub.calls.append(list(argv))
            return VmrunResult(0, "")  # pretend success but leave the file in place
        return stub(argv, timeout)

    vm = VmwareController(settings, runner=runner, sleep=no_sleep)
    with pytest.raises(VmwareError, match="still present in the guest after deleteFileInGuest"):
        await vm.remove_sample_from_guest(guest_path)


async def test_remove_sample_from_guest_reports_a_failed_delete_without_leaking(settings):
    guest_path = "C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe"
    vm, stub = make(settings, fail_on={"deleteFileInGuest": (1, f"Error: {PASSWORD} {guest_path}")})
    stub.guest_files.add(guest_path)

    with pytest.raises(VmwareError) as exc:
        await vm.remove_sample_from_guest(guest_path)
    message = str(exc.value)
    assert message.startswith("vmrun deleteFileInGuest failed")
    assert PASSWORD not in message and "C:\\Users" not in message


async def test_guest_file_exists_raises_a_real_failure_instead_of_saying_absent(settings):
    vm, _ = make(settings, fail_on={"fileExistsInGuest": (1, "Error: VMware Tools is not running")})
    with pytest.raises(VmwareError, match="VMware Tools is not running"):
        await vm.guest_file_exists("C:\\Users\\analyst\\Desktop\\SENTINEL-sample.exe")


async def test_stop_vm_force_uses_a_hard_power_off(settings):
    vm, stub = make(settings, running=True)
    assert await vm.stop_vm(force=True) is True
    assert stub.commands == ["list", "stop", "list"]
    assert stub.calls[1][-1] == "hard" and stub.running is False


async def test_stop_vm_uses_graceful_shutdown_and_detects_already_stopped(settings):
    vm, stub = make(settings, running=True)
    assert await vm.stop_vm() is True
    assert stub.commands == ["list", "stop", "list"]
    assert stub.calls[1][-1] == "soft"

    vm, stub = make(settings, running=False)
    assert await vm.stop_vm() is False
    assert stub.commands == ["list"]


async def test_refused_network_powers_the_vm_off(settings, paths):
    paths[1].write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "nat"\n')
    vm, stub = make(settings, running=True)
    with pytest.raises(VmwareError, match="network_not_isolated"):
        await vm.ensure_network_isolated()
    assert stub.commands == ["stop"] and stub.calls[0][-1] == "hard" and stub.running is False


async def test_accepted_network_runs_no_command(settings):
    vm, stub = make(settings)
    await vm.ensure_network_isolated()
    assert stub.calls == []


# ------------------------------------------------------------------------------ real runner
def test_real_runner_timeout_error_does_not_contain_the_arguments():
    with pytest.raises(VmwareError) as exc:
        default_runner([sys.executable, "-c", "import time; time.sleep(5)", "-gp", PASSWORD], 0.3)
    assert PASSWORD not in str(exc.value) and "did not finish within" in str(exc.value)
    assert exc.value.__cause__ is None


def test_real_runner_timeout_does_not_wait_for_child_inheriting_output_handles():
    script = (
        "import subprocess,sys,time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2)']); "
        "time.sleep(5)"
    )
    started = time.monotonic()
    with pytest.raises(VmwareError, match="did not finish within"):
        default_runner([sys.executable, "-c", script], 0.2)
    assert time.monotonic() - started < 1.5


def test_real_runner_reports_a_missing_executable(tmp_path):
    with pytest.raises(VmwareError, match="could not be started"):
        default_runner([str(tmp_path / "no-such-vmrun")], 5)


# ------------------------------------------------------------------ controlled execution helpers
def test_execution_enabled_requires_guest_telemetry_path(settings):
    exec_settings = settings.model_copy(update={"execution_enabled": True, "guest_telemetry_path": ""})
    problems = config_problems(exec_settings)
    assert any("VMWARE_GUEST_TELEMETRY_PATH" in p for p in problems)
    rows = {name: problem for name, _, problem in tool_report(exec_settings)}
    assert rows["guest_telemetry"] == "VMWARE_GUEST_TELEMETRY_PATH is not set"


def test_verify_vm_identity_checks_display_name_and_uuid(settings, paths):
    paths[1].write_text(
        'displayName = "Sentinel-Win10"\n'
        'uuid.bios = "56 4d 12 34-56 78"\n'
        'ethernet0.present = "TRUE"\nethernet0.connectionType = "hostonly"\n'
    )
    vm, _ = make(settings.model_copy(update={"expected_vm_name": "Sentinel-Win10", "expected_vm_uuid": "56 4d 12 34-56 78"}))
    ident = vm.verify_vm_identity()
    assert ident["display_name"] == "Sentinel-Win10"

    bad_name, _ = make(settings.model_copy(update={"expected_vm_name": "OtherVM"}))
    with pytest.raises(VmwareError, match="vm_identity_mismatch"):
        bad_name.verify_vm_identity()

    bad_uuid, _ = make(settings.model_copy(update={"expected_vm_uuid": "00 00"}))
    with pytest.raises(VmwareError, match="vm_identity_mismatch"):
        bad_uuid.verify_vm_identity()


async def test_verify_snapshot_exists_checks_list_snapshots(settings):
    vm, stub = make(settings, snapshots=["other", "clean"])
    await vm.verify_snapshot_exists()
    assert stub.commands == ["listSnapshots"]

    vm_missing, _ = make(settings, snapshots=["other"])
    with pytest.raises(VmwareError, match="snapshot_missing"):
        await vm_missing.verify_snapshot_exists()


async def test_run_guest_powershell_passes_fixed_non_shell_argv(settings):
    vm, stub = make(settings)
    await vm.run_guest_powershell(r"C:\Sentinel\collector\preflight-check.ps1", "-ReportPath", r"C:\Sentinel\run\preflight.json")
    assert stub.commands == ["runProgramInGuest"]
    call = stub.calls[0]
    assert call[7:15] == [
        "runProgramInGuest",
        settings.win_vmx_path,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ]
    assert call[15:] == [
        r"C:\Sentinel\collector\preflight-check.ps1",
        "-ReportPath",
        r"C:\Sentinel\run\preflight.json",
    ]


async def test_probe_guest_window_is_hidden_and_does_not_activate(settings):
    vm, stub = make(settings)
    await vm.probe_guest_window(4242, r"C:\Sentinel\run\window-state.json")
    assert stub.commands == ["runProgramInGuest"]
    call = stub.calls[0]
    assert "-interactive" in call
    assert "-activeWindow" not in call
    assert "-WindowStyle" in call and "Hidden" in call
    assert "-Command" in call
    index = call.index("-Command")
    script = call[index + 1]
    assert "SentinelWindowProbe" in script
    # The probe only reports facts; it must never terminate, click, or activate anything.
    for forbidden in ("Stop-Process", "kill", "SendKeys", "SetForegroundWindow", "ShowWindow"):
        assert forbidden not in script
    assert call[index + 2 : index + 4] == ["4242", r"C:\Sentinel\run\window-state.json"]


async def test_list_and_kill_guest_processes(settings):
    vm, stub = make(
        settings,
        guest_processes=[
            {"pid": 100, "owner": "analyst", "cmd": "explorer.exe"},
            {"pid": 4242, "owner": "analyst", "cmd": "SENTINEL-sample.exe"},
        ],
    )
    procs = await vm.list_guest_processes()
    assert [p["pid"] for p in procs] == [100, 4242]
    await vm.kill_guest_process(4242)
    after = await vm.list_guest_processes()
    assert [p["pid"] for p in after] == [100]


async def test_probe_targets_are_scrubbed_from_errors(settings):
    s = settings.model_copy(update={"host_isolation_probe_targets": "192.168.50.1:445"})
    vm, _ = make(s, fail_on={"runProgramInGuest": (1, "Error: connect 192.168.50.1:445 failed")})
    with pytest.raises(VmwareError) as exc:
        await vm.run_guest_program("cmd.exe")
    assert "192.168.50.1" not in str(exc.value)
    assert "<probe_target>" in str(exc.value)
