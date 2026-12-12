"""Controls the Windows analysis VM through VMware's `vmrun` command-line tool.

This is the only file that talks to VMware. The dynamic engine (engine.py) calls the methods of
`VmwareController` in order; each method runs one `vmrun` command and raises `VmwareError`
with a short, safe message when it fails. Nothing is searched for: the `vmrun` path, the .vmx
path, the snapshot name and the guest login all come from the VMWARE_ settings in `.env`.

What the controller can do:
- `revert_to_clean_snapshot`: restore the VM to the clean snapshot (`revertToSnapshot`).
- `ensure_network_isolated`: read the VM's .vmx file and refuse a VM whose network adapter is
  NAT or bridged (details below). If the check fails the VM is powered off before the error.
- `ensure_started`: power the VM on, unless the restored snapshot already left it running.
- `wait_for_tools`: wait until VMware Tools in the guest report "running" (guest file copy
  needs them).
- `copy_sample_to_guest`: copy one file from the host into the guest (`copyFileFromHostToGuest`),
  retrying a few times because the guest can need a moment after VMware Tools start.
- `hash_sample_in_guest`: read the staged file back from the guest (`copyFileFromGuestToHost`)
  and return its SHA-256, so the caller can compare it with the uploaded sample.
- `fetch_guest_telemetry`: read the reviewed collector's telemetry export back from the guest
  (`copyFileFromGuestToHost`) into a bounded host temporary file and return its bytes. The bytes
  are parsed by engines/dynamic/telemetry.py; nothing is executed.
- `remove_sample_from_guest`: delete the staged file from the guest (`deleteFileInGuest`),
  clearing the inherited Windows read-only property with a fixed PowerShell write when the delete
  is refused, then confirm it is gone (`fileExistsInGuest`) and report whether it was there, so a
  run can leave nothing behind. A guest that cannot be asked is an error, never an empty guest;
  `guest_unreachable` tells recovery which failures mean "VM is off / Tools down".
- `stop_vm`: power the VM off, either gracefully or with a forced hard stop. The forced stop is
  used after a failed reset or cleanup, when the guest can no longer be trusted.

Also here: `config_problems` (what is missing in `.env`) and `tool_report` (one row per
requirement, used by the startup `[OK]/[MISSING]` table).

Safety rules:
- `vmrun` is started with an argument list, never through a shell, with a time limit. It is run
  in a worker thread so the API stays responsive.
- The guest password is passed to `vmrun` as the `-gp` argument, which other local users can
  see in the process list. Use a dedicated low-privilege guest account. The password, the .vmx
  path and any drive-letter path are removed from every error message before it is raised, so
  they cannot reach logs, the database or the API.
- The network check reads only the adapter settings in the .vmx file. It catches NAT and
  bridged adapters and the default NAT/bridged VMnet numbers (VMnet8, VMnet0). It cannot prove
  isolation: VMnet numbers can be remapped in VMware's Virtual Network Editor. It is run after
  the snapshot is restored, because restoring a snapshot can change the VM's hardware settings.
  If the snapshot was taken while the VM was powered on, the restored VM is already running
  (with its network) before this check can stop it. Take the clean snapshot with the VM off,
  or on an isolated adapter.

Limits: this was written against the documented `vmrun` commands and tested only against a
stand-in for `vmrun`. It has not been run against real VMware yet.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.config import VmwareSettings
from app.utils.tools import configured_file

_TOOLS_POLL_SECONDS = 3
_COPY_ATTEMPTS = 5
_COPY_RETRY_SECONDS = 5
# `deleteFileInGuest` is retried after the read-only attribute is cleared: a scanner or a just
# closed handle can hold the file for a moment, and the retry is bounded so cleanup cannot hang.
_DELETE_ATTEMPTS = 2
_DELETE_RETRY_SECONDS = 1
# Clear the read-only attribute through a fixed PowerShell program. Running `attrib.exe -R` via
# runProgramInGuest looks like it works (exit 0) but does not: vmrun quotes each argument, so the
# guest sees `"-R"`, which attrib rejects. Reading the file property is unaffected by that quoting.
# The path is passed as a separate argument and never interpolated into the script.
_CLEAR_READ_ONLY_SCRIPT = (
    "& { $p = $args[0]; "
    "if (Test-Path -LiteralPath $p) { "
    "$i = Get-Item -LiteralPath $p -Force -ErrorAction Stop; "
    "if ($i.IsReadOnly) { $i.IsReadOnly = $false } } }"
)
# A fixed, reviewed probe for one launched PID's interactive application window. It runs in the
# guest console session (the window exists there) without activating anything, and writes a
# small JSON report that the host reads. Neither the PID nor the output path is interpolated into
# the script; both are separate arguments, like the read-only helper above.
#
# The window is found by enumerating top-level windows with user32 (EnumWindows) and matching the
# PID, so a medium-integrity probe can see the window of an elevated sample whose process object
# it may not be allowed to open. Liveness uses the WMI process list for the same reason; an
# unanswered liveness query keeps the probe `pending` instead of falsely claiming the process
# exited. The probe never clicks, activates, or answers a UAC prompt.
_WINDOW_PROBE_CS = (
    "using System;using System.Runtime.InteropServices;using System.Text;"
    "public class SentinelWindowProbe{"
    "public delegate bool EnumWindowsProc(IntPtr hWnd,IntPtr lParam);"
    "[DllImport(\"user32.dll\")]public static extern bool EnumWindows(EnumWindowsProc cb,IntPtr lParam);"
    "[DllImport(\"user32.dll\")]public static extern uint GetWindowThreadProcessId(IntPtr hWnd,out uint pid);"
    "[DllImport(\"user32.dll\")]public static extern bool IsWindowVisible(IntPtr hWnd);"
    "[DllImport(\"user32.dll\",CharSet=CharSet.Unicode)]public static extern int GetWindowText("
    "IntPtr hWnd,StringBuilder text,int count);"
    "[DllImport(\"user32.dll\")]public static extern IntPtr GetWindow(IntPtr hWnd,uint cmd);"
    "public static string Find(int target){IntPtr found=IntPtr.Zero;"
    "EnumWindows(delegate(IntPtr h,IntPtr l){uint pid;GetWindowThreadProcessId(h,out pid);"
    "if(pid==(uint)target&&IsWindowVisible(h)&&GetWindow(h,4)==IntPtr.Zero){found=h;return false;}"
    "return true;},IntPtr.Zero);if(found==IntPtr.Zero){return \"\";}"
    "StringBuilder sb=new StringBuilder(512);GetWindowText(found,sb,sb.Capacity);"
    "return found.ToInt64().ToString()+\"|\"+sb.ToString();}}"
)
_WINDOW_PROBE_SCRIPT = (
    "& { $targetPid = [int]$args[0]; $outputPath = [string]$args[1]; "
    "$state = 'unknown'; $title = $null; $handle = [int64]0; $proc = $null; "
    "$probe = $null; "
    "try { Add-Type -TypeDefinition '"
    + _WINDOW_PROBE_CS
    + "' -ErrorAction Stop; $probe = [SentinelWindowProbe] } catch { $probe = $null }; "
    "if ($null -ne $probe) { "
    "$found = $probe::Find($targetPid); "
    "$alive = $null; "
    "try { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $targetPid) "
    "-ErrorAction Stop; $alive = $null -ne $proc } catch { $alive = $null }; "
    "if ($alive -eq $false) { $state = 'exited' } "
    "elseif ($found) { $parts = $found.Split('|', 2); $handle = [int64]$parts[0]; "
    "if ($parts.Length -gt 1) { $title = [string]$parts[1] }; $state = 'ready' } "
    "else { $state = 'pending' } } "
    "else { "
    "try { $proc = Get-Process -Id $targetPid -ErrorAction Stop; "
    "if ($proc.HasExited) { $state = 'exited' } else { "
    "$handle = [int64]$proc.MainWindowHandle; "
    "if ($handle -ne 0) { $state = 'ready'; $title = [string]$proc.MainWindowTitle } "
    "else { $state = 'pending' } } } catch { $state = 'unknown' } }; "
    "$procName = $null; "
    "if ($null -ne $proc) { "
    "if ($proc.PSObject.Properties['Name']) { $procName = [string]$proc.Name } "
    "elseif ($proc.PSObject.Properties['ProcessName']) { $procName = [string]$proc.ProcessName } }; "
    "$payload = [ordered]@{ checked_at_utc = (Get-Date).ToUniversalTime().ToString('o'); "
    "pid = $targetPid; status = $state; window_handle = $handle; window_title = $title; "
    "process_name = $procName }; "
    "$directory = Split-Path -Parent $outputPath; "
    "if ($directory -and -not (Test-Path -LiteralPath $directory -PathType Container)) { "
    "New-Item -ItemType Directory -Path $directory -Force | Out-Null }; "
    "$json = $payload | ConvertTo-Json -Depth 4 -Compress; "
    "[System.IO.File]::WriteAllText($outputPath, $json, (New-Object System.Text.UTF8Encoding($false))) }"
)
# vmrun/VMware Tools answers that mean the guest could not be asked at all (for example the VM is
# powered off), as opposed to the guest refusing a specific path.
_UNREACHABLE_MARKERS = (
    "not powered on",
    "powered off",
    "is not running",
    "not running",
    "tools are not running",
    "tools is not running",
    "tools are not installed",
    "tools is not installed",
    "guest operating system is not running",
    "no guest operating system",
)
_READ_ONLY_MARKERS = ("access", "denied", "rights", "read-only", "read only", "readonly", "permission")
_NIC_PRESENT = re.compile(r"^ethernet(\d+)\.present$")
_WINDOWS_PATH = re.compile(r"[A-Za-z]:[\\/][^\s\"']+")
_PROC_LINE = re.compile(r"^pid=(\d+),\s*owner=([^,]*),\s*cmd=(.*)$", re.IGNORECASE)
_POWERSHELL_EXE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
# VMware's default NAT and bridged virtual networks. Anything on them can reach the internet.
_OPEN_VNETS = {"vmnet0", "vmnet8"}


class VmwareError(Exception):
    """A vmrun step failed. The message is already cleaned of secrets and host paths."""


class VmrunTimeoutError(VmwareError):
    """A vmrun command exceeded its timeout."""


def guest_unreachable(error: Exception | str) -> bool:
    """Whether an error means the guest could not be asked, rather than the guest refusing a path.

    Recovery uses this to tell "the VM is powered off, so guest files cannot be inspected" from
    "the guest is reachable and a delete failed". It never guesses: anything not on this fixed
    list (for example a refused login) is treated as a real failure and keeps the quarantine.
    """
    text = str(error).lower()
    return any(marker in text for marker in _UNREACHABLE_MARKERS)


def _read_only_refusal(error: Exception | str) -> bool:
    """Whether a delete failed because of the Windows Read-only attribute / a permission denial."""
    text = str(error).lower()
    return any(marker in text for marker in _READ_ONLY_MARKERS)


@dataclass(frozen=True)
class VmrunResult:
    returncode: int
    output: str


Runner = Callable[[list[str], float], VmrunResult]
Sleeper = Callable[[float], Awaitable[None]]


def default_runner(argv: list[str], timeout: float) -> VmrunResult:
    """Run vmrun with an argument list (never a shell). The argument list is never put in errors."""
    try:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            try:
                process = subprocess.Popen(
                    argv,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    stdin=subprocess.DEVNULL,
                )
            except OSError as exc:
                raise VmwareError(
                    f"vmrun could not be started: {exc.strerror or exc.__class__.__name__}"
                ) from None
            try:
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise VmrunTimeoutError(f"vmrun did not finish within {timeout:g}s") from None
            stdout_file.seek(0)
            stderr_file.seek(0)
            output = (stdout_file.read() + stderr_file.read()).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        raise VmwareError(f"vmrun output could not be collected: {exc.strerror or exc.__class__.__name__}") from None
    return VmrunResult(returncode, output)


# ----------------------------------------------------------------------- configuration checks
def config_problems(s: VmwareSettings) -> list[str]:
    """Everything missing or wrong in the VMWARE_ settings; an empty list means ready."""
    problems = []
    for setting, value in (("VMWARE_VMRUN_PATH", s.vmrun_path), ("VMWARE_WIN_VMX_PATH", s.win_vmx_path)):
        if not value:
            problems.append(f"{setting} is not set")
        elif configured_file(value) is None:
            problems.append(f"{setting} does not point to an existing file")
    if not s.win_snapshot.strip():
        problems.append("VMWARE_WIN_SNAPSHOT is not set")
    if not s.guest_user.strip():
        problems.append("VMWARE_GUEST_USER is not set")
    if not s.guest_password.get_secret_value():
        problems.append("VMWARE_GUEST_PASSWORD is not set")
    if s.execution_enabled and not s.guest_telemetry_path.strip():
        problems.append("VMWARE_GUEST_TELEMETRY_PATH is required when VMWARE_EXECUTION_ENABLED is true")
    return problems


def read_vmx(path: Path) -> dict[str, str]:
    """The .vmx file as a dict. Keys are lower-cased and values lose their quotes."""
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip().lower()] = value.strip().strip('"')
    return values


def network_problem(vmx: dict[str, str]) -> str | None:
    """Why the VM's network is not acceptable, or None. Only host-only and custom adapters pass.

    A VM with no network adapter at all also passes. A custom adapter on VMnet0 or VMnet8 (the
    default bridged and NAT networks) does not.
    """
    for key in sorted(vmx):
        match = _NIC_PRESENT.match(key)
        if not match or vmx[key].lower() != "true":
            continue
        n = match.group(1)
        kind = vmx.get(f"ethernet{n}.connectiontype", "").lower()
        if kind == "hostonly":
            continue
        if kind == "custom":
            vnet = vmx.get(f"ethernet{n}.vnet", "").lower()
            if vnet in _OPEN_VNETS:
                return f"adapter ethernet{n} is on {vnet}, which reaches the internet by default"
            continue
        if kind in ("nat", "bridged"):
            return f"adapter ethernet{n} is {kind}; use a host-only or isolated custom network"
        return f"adapter ethernet{n} has no recognised connection type"
    return None


def tool_report(s: VmwareSettings) -> list[tuple[str, str, str | None]]:
    """(name, role, problem) rows for the startup check; problem is None when ready."""
    vmrun = (
        "VMWARE_VMRUN_PATH is not set"
        if not s.vmrun_path
        else None
        if configured_file(s.vmrun_path)
        else "VMWARE_VMRUN_PATH does not point to an existing file"
    )
    if not s.win_vmx_path:
        vm, network = "VMWARE_WIN_VMX_PATH is not set", "needs the VM file"
    elif configured_file(s.win_vmx_path) is None:
        vm, network = "VMWARE_WIN_VMX_PATH does not point to an existing file", "needs the VM file"
    else:
        vm = None
        try:
            network = network_problem(read_vmx(Path(s.win_vmx_path)))
        except OSError:
            network = "the VM file could not be read"
    guest = next((p for p in config_problems(s) if "GUEST_USER" in p or "GUEST_PASSWORD" in p), None)
    snapshot = None if s.win_snapshot.strip() else "VMWARE_WIN_SNAPSHOT is not set"
    telemetry = (
        "VMWARE_GUEST_TELEMETRY_PATH is not set"
        if s.execution_enabled and not s.guest_telemetry_path.strip()
        else None
    )
    rows: list[tuple[str, str, str | None]] = [
        ("vmrun", "required for dynamic", vmrun),
        ("windows_vm", "required for dynamic", vm),
        ("clean_snapshot", "required for dynamic", snapshot),
        ("guest_login", "required for dynamic", guest),
        ("vm_network", "required for dynamic", network),
    ]
    if s.execution_enabled:
        rows.append(("guest_telemetry", "required for execution", telemetry))
    return rows


# ------------------------------------------------------------------------------- controller
class VmwareController:
    def __init__(
        self,
        settings: VmwareSettings,
        runner: Runner = default_runner,
        sleep: Sleeper = asyncio.sleep,
    ) -> None:
        self._s = settings
        self._runner = runner
        self._sleep = sleep

    # ---------------------------------------------------------------- vmrun plumbing
    def _scrub(self, text: str, *paths: str) -> str:
        """Remove the password, the .vmx path, given paths and any drive-letter path from text."""
        cleaned = text
        password = self._s.guest_password.get_secret_value()
        if password:
            cleaned = cleaned.replace(password, "<password>")
        for target in self._s.probe_targets_list:
            cleaned = cleaned.replace(target, "<probe_target>")
            host_only = target.split(":", 1)[0].strip()
            if host_only:
                cleaned = cleaned.replace(host_only, "<probe_target>")
        for path in (self._s.win_vmx_path, *paths):
            if path:
                for form in {path, Path(path).as_posix(), path.replace("/", "\\")}:
                    cleaned = cleaned.replace(form, "<path>")
        return _WINDOWS_PATH.sub("<path>", cleaned)

    async def _vmrun(self, *args: str, guest: bool = False, timeout: float | None = None, paths=()) -> str:
        argv = [self._s.vmrun_path, "-T", "ws"]
        if guest:
            argv += ["-gu", self._s.guest_user, "-gp", self._s.guest_password.get_secret_value()]
        argv += list(args)
        result = await asyncio.to_thread(self._runner, argv, timeout or self._s.command_timeout_seconds)
        failed = result.returncode != 0 or result.output.lower().startswith("error")
        if failed:
            detail = self._scrub(result.output, *paths)[:300] or "no output"
            raise VmwareError(f"vmrun {args[0]} failed: {detail}")
        return result.output

    # ---------------------------------------------------------------------- steps
    async def revert_to_clean_snapshot(self) -> None:
        await self._vmrun("revertToSnapshot", self._s.win_vmx_path, self._s.win_snapshot)

    def verify_vm_identity(self) -> dict[str, str]:
        """Validate .vmx identity fields (and optional expected name/UUID) before booting."""
        try:
            vmx = read_vmx(Path(self._s.win_vmx_path))
        except OSError:
            raise VmwareError("vm_identity_unreadable: the VM configuration file could not be read") from None
        display_name = vmx.get("displayname", "").strip()
        uuid_bios = vmx.get("uuid.bios", "").strip()
        expected_name = self._s.expected_vm_name.strip()
        if expected_name and display_name != expected_name:
            raise VmwareError(
                f"vm_identity_mismatch: expected displayName '{expected_name}', got '{display_name or 'unset'}'"
            )
        expected_uuid = self._s.expected_vm_uuid.strip().lower()
        if expected_uuid and uuid_bios.lower() != expected_uuid:
            raise VmwareError("vm_identity_mismatch: VM uuid.bios does not match VMWARE_EXPECTED_VM_UUID")
        return {"display_name": display_name or Path(self._s.win_vmx_path).stem, "uuid_bios": uuid_bios}

    async def list_snapshots(self) -> list[str]:
        output = await self._vmrun("listSnapshots", self._s.win_vmx_path)
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if lines and lines[0].lower().startswith("total snapshots"):
            lines = lines[1:]
        return lines

    async def verify_snapshot_exists(self) -> None:
        snapshots = await self.list_snapshots()
        if self._s.win_snapshot not in snapshots:
            raise VmwareError(
                f"snapshot_missing: configured snapshot '{self._s.win_snapshot}' was not found on the VM"
            )

    async def is_running(self) -> bool:
        return await self._is_running()

    async def ensure_network_isolated(self) -> None:
        try:
            problem = network_problem(read_vmx(Path(self._s.win_vmx_path)))
        except OSError:
            problem = "the VM file could not be read"
        if problem is None:
            return
        try:
            await self._vmrun("stop", self._s.win_vmx_path, "hard")  # do not leave it running
        except VmwareError:
            pass
        raise VmwareError(f"network_not_isolated: {problem}")

    async def _is_running(self) -> bool:
        output = await self._vmrun("list")
        target = os.path.normcase(os.path.abspath(self._s.win_vmx_path))
        return any(
            os.path.normcase(os.path.abspath(line.strip())) == target
            for line in output.splitlines()[1:]  # first line is "Total running VMs: N"
            if line.strip()
        )

    async def ensure_started(self) -> str:
        """Power the VM on. Returns "started" or "already_running" (a snapshot taken powered on)."""
        if await self._is_running():
            return "already_running"
        try:
            await self._vmrun("start", self._s.win_vmx_path, self._s.start_mode)
        except VmrunTimeoutError as start_error:
            try:
                if await self._is_running():
                    return "started"
            except VmwareError as status_error:
                raise VmwareError(
                    f"{start_error}; could not confirm VM state: {status_error}"
                ) from None
            raise
        return "started"

    async def stop_vm(self, force: bool = False) -> bool:
        """Power off the VM. Return False if it was already stopped.

        `force=True` uses `vmrun stop ... hard`, which does not wait for the guest to shut down.
        It is used when the guest cannot be trusted (a failed reset or cleanup), so it is not
        left running with a staged sample.
        """
        if not await self._is_running():
            return False
        if force:
            await self._vmrun("stop", self._s.win_vmx_path, "hard")
            if await self._is_running():
                raise VmwareError("the VM is still running after a hard power-off")
            return True
        await self._vmrun("stop", self._s.win_vmx_path, "soft")
        attempts = max(1, self._s.command_timeout_seconds // _TOOLS_POLL_SECONDS)
        for attempt in range(attempts):
            if not await self._is_running():
                return True
            if attempt < attempts - 1:
                await self._sleep(_TOOLS_POLL_SECONDS)
        raise VmwareError(f"VM did not stop within {self._s.command_timeout_seconds}s")

    async def wait_for_tools(self) -> None:
        attempts = max(1, self._s.tools_timeout_seconds // _TOOLS_POLL_SECONDS)
        last_state = "no response"
        for attempt in range(attempts):
            state = (await self._vmrun("checkToolsState", self._s.win_vmx_path)).strip().lower()
            last_state = state or "empty response"
            if state == "running":
                return
            if state == "notinstalled":
                raise VmwareError("VMware Tools is not installed in the VM; install it and take a new clean snapshot")
            if attempt < attempts - 1:
                await self._sleep(_TOOLS_POLL_SECONDS)
        raise VmwareError(
            f"VMware Tools did not report ready within {self._s.tools_timeout_seconds}s "
            f"(last state: {last_state})"
        )

    async def copy_sample_to_guest(self, host_path: Path, guest_path: str) -> None:
        last: VmwareError | None = None
        for attempt in range(_COPY_ATTEMPTS):
            try:
                await self._vmrun(
                    "copyFileFromHostToGuest",
                    self._s.win_vmx_path,
                    str(host_path),
                    guest_path,
                    guest=True,
                    paths=(str(host_path),),
                )
                await self._vmrun(
                    "fileExistsInGuest",
                    self._s.win_vmx_path,
                    guest_path,
                    guest=True,
                    paths=(guest_path,),
                )
                return
            except VmwareError as exc:
                if "invalid user name or password" in str(exc).lower():
                    raise
                last = exc
                if attempt < _COPY_ATTEMPTS - 1:
                    await self._sleep(_COPY_RETRY_SECONDS)
        raise VmwareError(f"{last} (after {_COPY_ATTEMPTS} attempts)")

    async def hash_guest_file(self, guest_path: str, max_bytes: int | None = None) -> str:
        """Return the SHA-256 of a guest file verified from the host side.

        The file is copied back to a host temporary file and hashed there. When `max_bytes` is
        given, a larger file is refused before it is hashed. The temporary file is removed.
        This checks the bytes actually present in the guest without running anything inside it.
        The caller compares the result with a pinned hash.
        """
        with tempfile.TemporaryDirectory() as tmp:
            host_copy = Path(tmp) / "guest-file.bin"
            await self._vmrun(
                "copyFileFromGuestToHost",
                self._s.win_vmx_path,
                guest_path,
                str(host_copy),
                guest=True,
                paths=(guest_path, str(host_copy)),
            )
            try:
                if max_bytes is not None and host_copy.stat().st_size > max_bytes:
                    raise VmwareError(f"the guest file is larger than the {max_bytes}-byte limit")
                return hashlib.sha256(host_copy.read_bytes()).hexdigest()
            except OSError:
                raise VmwareError("the file copied back from the guest could not be read") from None

    async def hash_sample_in_guest(self, guest_path: str) -> str:
        """Return the SHA-256 of the staged file as it exists in the guest.

        The caller compares the result with the uploaded sample's hash. The bytes are read by
        the host, so this does not trust anything running inside the guest.
        """
        return await self.hash_guest_file(guest_path)

    async def fetch_guest_telemetry(self, guest_path: str, max_bytes: int) -> bytes:
        """Read the collector's telemetry export from the guest, refusing anything too large.

        The export is copied to a host temporary file first; its size is checked there before it
        is read, so an unexpectedly large file is not loaded into memory. The caller parses the
        bytes. A missing export is a `VmwareError`; the engine records it as a coverage gap.
        """
        with tempfile.TemporaryDirectory() as tmp:
            host_copy = Path(tmp) / "guest-telemetry.jsonl"
            await self._vmrun(
                "copyFileFromGuestToHost",
                self._s.win_vmx_path,
                guest_path,
                str(host_copy),
                guest=True,
                paths=(guest_path, str(host_copy)),
            )
            try:
                size = host_copy.stat().st_size
            except OSError:
                raise VmwareError("the guest telemetry export could not be read") from None
            if size > max_bytes:
                raise VmwareError(
                    f"the guest telemetry export is larger than the {max_bytes}-byte limit"
                )
            try:
                return host_copy.read_bytes()
            except OSError:
                raise VmwareError("the guest telemetry export could not be read") from None

    async def guest_file_exists(self, guest_path: str) -> bool:
        """Whether the path exists in the guest. A plain "not found" is False, not an error.

        Any other failure (VMware Tools not running, a refused login) is raised, so cleanup
        cannot mistake an unreachable guest for an empty one.
        """
        try:
            await self._vmrun(
                "fileExistsInGuest",
                self._s.win_vmx_path,
                guest_path,
                guest=True,
                paths=(guest_path,),
            )
            return True
        except VmwareError as exc:
            text = str(exc).lower()
            if any(marker in text for marker in ("not found", "does not exist", "no such file")):
                return False
            raise

    async def run_guest_program(
        self,
        program: str,
        *args: str,
        no_wait: bool = False,
        interactive: bool = False,
        active_window: bool = True,
        timeout: float | None = None,
    ) -> str:
        """Execute a fixed program inside the guest via vmrun runProgramInGuest (never a shell).

        ``interactive`` runs the program in the guest's console session and foregrounds its
        window. That is required for a sample that raises a UAC prompt: without it the program
        runs in a non-interactive session where the prompt can never be shown or approved.
        ``active_window=False`` keeps the console session but does not steal focus, which is used
        for the fixed window probe.
        """
        cmd: list[str] = ["runProgramInGuest", self._s.win_vmx_path]
        if no_wait:
            cmd.append("-noWait")
        if interactive:
            cmd.append("-interactive")
            if active_window:
                cmd.append("-activeWindow")
        cmd.append(program)
        cmd.extend(args)
        return await self._vmrun(
            *cmd,
            guest=True,
            timeout=timeout or self._s.guest_script_timeout_seconds,
            paths=(program, *args),
        )

    async def run_guest_powershell(
        self,
        script_path: str,
        *args: str,
        no_wait: bool = False,
        interactive: bool = False,
        active_window: bool = True,
        hidden: bool = False,
        timeout: float | None = None,
    ) -> str:
        """Run a fixed, reviewed PowerShell script inside the guest with explicit argument list."""
        program_args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
        if hidden:
            program_args.extend(["-WindowStyle", "Hidden"])
        program_args.extend(["-File", script_path, *args])
        return await self.run_guest_program(
            _POWERSHELL_EXE,
            *program_args,
            no_wait=no_wait,
            interactive=interactive,
            active_window=active_window,
            timeout=timeout,
        )

    async def probe_guest_window(self, pid: int, report_path: str) -> None:
        """Write a fixed guest-side report for one launched PID's interactive window.

        The probe runs in the guest console session so a window created there is visible to it.
        It does not activate the window, click anything, or answer a UAC prompt; it only reports
        whether the process exists and has a top-level window.
        """
        await self.run_guest_program(
            _POWERSHELL_EXE,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-Command",
            _WINDOW_PROBE_SCRIPT,
            str(int(pid)),
            report_path,
            interactive=True,
            active_window=False,
            timeout=self._s.guest_script_timeout_seconds,
        )

    async def read_guest_json(self, guest_path: str, max_bytes: int = 1024 * 1024) -> dict[str, Any]:
        """Copy a structured JSON report from the guest and parse it on the host."""
        raw = await self.fetch_guest_telemetry(guest_path, max_bytes)
        text = raw.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
        if not text:
            raise VmwareError("guest JSON report was empty")
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            raise VmwareError("guest JSON report was not valid JSON") from None
        if not isinstance(data, dict):
            raise VmwareError("guest JSON report must be a JSON object")
        return data

    async def list_guest_processes(self) -> list[dict[str, Any]]:
        """List active guest processes via vmrun listProcessesInGuest."""
        output = await self._vmrun("listProcessesInGuest", self._s.win_vmx_path, guest=True)
        processes: list[dict[str, Any]] = []
        for line in output.splitlines():
            stripped = line.strip()
            match = _PROC_LINE.match(stripped)
            if match:
                processes.append(
                    {
                        "pid": int(match.group(1)),
                        "owner": match.group(2).strip(),
                        "cmd": match.group(3).strip(),
                    }
                )
        return processes

    async def kill_guest_process(self, pid: int) -> None:
        """Terminate a guest process by numeric PID via vmrun killProcessInGuest."""
        await self._vmrun("killProcessInGuest", self._s.win_vmx_path, str(int(pid)), guest=True)

    async def _delete_guest_file(self, guest_path: str, description: str) -> bool:
        """Delete one guest file, clearing a read-only attribute if that is why it was refused.

        `copyFileFromHostToGuest` preserves the host sample's read-only attribute, and Windows
        refuses `DeleteFile` on a read-only file even when the ACL allows deletion. On that
        specific failure a fixed PowerShell program clears the file's read-only property (the path
        is a separate argument, never interpolated) and the delete is retried a bounded number of
        times. Clearing the property this way is deliberate: a direct `attrib.exe -R`
        `runProgramInGuest` call reports success but does not clear the attribute, because vmrun
        quotes the `-R` switch. Any other failure is raised unchanged. The caller never sees
        success unless `fileExistsInGuest` confirms the file is gone; a guest that cannot be asked
        is an error, not an empty guest.
        """
        if not await self.guest_file_exists(guest_path):
            return False
        try:
            await self._vmrun(
                "deleteFileInGuest",
                self._s.win_vmx_path,
                guest_path,
                guest=True,
                paths=(guest_path,),
            )
        except VmwareError as exc:
            if not _read_only_refusal(exc):
                raise
            try:
                await self.run_guest_program(
                    _POWERSHELL_EXE,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    _CLEAR_READ_ONLY_SCRIPT,
                    guest_path,
                )
            except VmwareError as clear_error:
                raise VmwareError(
                    f"the {description} could not be deleted and its read-only attribute "
                    f"could not be cleared ({clear_error})"
                ) from None
            last: VmwareError | None = None
            for attempt in range(_DELETE_ATTEMPTS):
                if attempt:
                    await self._sleep(_DELETE_RETRY_SECONDS)
                try:
                    await self._vmrun(
                        "deleteFileInGuest",
                        self._s.win_vmx_path,
                        guest_path,
                        guest=True,
                        paths=(guest_path,),
                    )
                    last = None
                    break
                except VmwareError as retry_error:
                    last = retry_error
            if last is not None:
                raise VmwareError(
                    f"the {description} could not be deleted after clearing read-only "
                    f"({last})"
                ) from None
        if await self.guest_file_exists(guest_path):
            raise VmwareError(
                f"the {description} is still present in the guest after deleteFileInGuest"
            )
        return True

    async def remove_guest_file(self, guest_path: str) -> bool:
        """Delete a file from the guest and confirm it is gone. Return False if already absent."""
        return await self._delete_guest_file(guest_path, "guest file")

    async def remove_sample_from_guest(self, guest_path: str) -> bool:
        """Delete the staged sample from the guest. Return False if it was already absent.

        The deletion is confirmed with `fileExistsInGuest` before returning, so cleanup cannot
        claim success while the sample is still there. Raises VmwareError when the guest cannot
        be asked, the delete fails, or the file is still present afterwards.
        """
        return await self._delete_guest_file(guest_path, "staged sample")
