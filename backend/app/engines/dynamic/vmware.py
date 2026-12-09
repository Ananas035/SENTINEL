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
  confirm it is gone (`fileExistsInGuest`), and report whether it was there, so a run can leave
  nothing behind.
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
import ntpath
import os
import re
import subprocess
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from app.core.config import VmwareSettings
from app.utils.tools import configured_file

_TOOLS_POLL_SECONDS = 3
_COPY_ATTEMPTS = 5
_COPY_RETRY_SECONDS = 5
_NIC_PRESENT = re.compile(r"^ethernet(\d+)\.present$")
_WINDOWS_PATH = re.compile(r"[A-Za-z]:[\\/][^\s\"']+")
# VMware's default NAT and bridged virtual networks. Anything on them can reach the internet.
_OPEN_VNETS = {"vmnet0", "vmnet8"}


class VmwareError(Exception):
    """A vmrun step failed. The message is already cleaned of secrets and host paths."""


class VmrunTimeoutError(VmwareError):
    """A vmrun command exceeded its timeout."""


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
    guest = next((p for p in config_problems(s) if "GUEST" in p), None)
    snapshot = None if s.win_snapshot.strip() else "VMWARE_WIN_SNAPSHOT is not set"
    return [
        ("vmrun", "required for dynamic", vmrun),
        ("windows_vm", "required for dynamic", vm),
        ("clean_snapshot", "required for dynamic", snapshot),
        ("guest_login", "required for dynamic", guest),
        ("vm_network", "required for dynamic", network),
    ]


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
        poll_seconds = self._s.tools_poll_seconds
        attempts = max(1, int(self._s.command_timeout_seconds / poll_seconds))
        for attempt in range(attempts):
            if not await self._is_running():
                return True
            if attempt < attempts - 1:
                await self._sleep(poll_seconds)
        raise VmwareError(f"VM did not stop within {self._s.command_timeout_seconds}s")

    async def wait_for_tools(self) -> None:
        poll_seconds = self._s.tools_poll_seconds
        attempts = max(1, int(self._s.tools_timeout_seconds / poll_seconds))
        last_state = "no response"
        for attempt in range(attempts):
            state = (await self._vmrun("checkToolsState", self._s.win_vmx_path)).strip().lower()
            last_state = state or "empty response"
            if state == "running":
                return
            if state == "notinstalled":
                raise VmwareError("VMware Tools is not installed in the VM; install it and take a new clean snapshot")
            if attempt < attempts - 1:
                await self._sleep(poll_seconds)
        raise VmwareError(
            f"VMware Tools did not report ready within {self._s.tools_timeout_seconds}s "
            f"(last state: {last_state})"
        )

    async def copy_sample_to_guest(self, host_path: Path, guest_path: str) -> None:
        guest_path = ntpath.normpath(guest_path.replace("/", "\\"))
        drive, tail = ntpath.splitdrive(guest_path)
        if not drive or not tail.startswith("\\"):
            raise VmwareError("guest sample path must be an absolute Windows path")
        last: VmwareError | None = None
        staging_dir_repaired = False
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
                if "file name is not valid" in str(exc).lower() and not staging_dir_repaired:
                    staging_dir_repaired = True
                    try:
                        await self._ensure_guest_directory(ntpath.dirname(guest_path))
                    except VmwareError as repair_error:
                        raise VmwareError(
                            f"{exc}; guest staging directory could not be prepared ({repair_error})"
                        ) from None
                    continue
                last = exc
                if attempt < _COPY_ATTEMPTS - 1:
                    await self._sleep(self._s.copy_retry_seconds)
        raise VmwareError(f"{last} (after {_COPY_ATTEMPTS} attempts)")

    async def _ensure_guest_directory(self, guest_dir: str) -> None:
        """Create missing guest path components, checking each parent before creating its child."""
        guest_dir = ntpath.normpath(guest_dir.replace("/", "\\"))
        drive, tail = ntpath.splitdrive(guest_dir)
        if not drive or not tail.startswith("\\"):
            raise VmwareError("guest staging directory must be an absolute Windows path")
        current = drive + "\\"
        for part in (p for p in tail.split("\\") if p):
            current = ntpath.join(current, part)
            try:
                await self._vmrun(
                    "directoryExistsInGuest",
                    self._s.win_vmx_path,
                    current,
                    guest=True,
                    paths=(current,),
                )
            except VmwareError:
                # createDirectoryInGuest creates one level; build parents from the drive down.
                await self._vmrun(
                    "createDirectoryInGuest",
                    self._s.win_vmx_path,
                    current,
                    guest=True,
                    paths=(current,),
                )

    async def hash_sample_in_guest(self, guest_path: str) -> str:
        """Return the SHA-256 of the staged file as it exists in the guest.

        The file is copied back to a host temporary file and hashed there, then the temporary
        file is removed. This checks the bytes actually present in the guest without running
        anything inside it. The caller compares the result with the uploaded sample's hash.
        """
        with tempfile.TemporaryDirectory() as tmp:
            host_copy = Path(tmp) / "guest-sample.bin"
            await self._vmrun(
                "copyFileFromGuestToHost",
                self._s.win_vmx_path,
                guest_path,
                str(host_copy),
                guest=True,
                paths=(guest_path, str(host_copy)),
            )
            try:
                return hashlib.sha256(host_copy.read_bytes()).hexdigest()
            except OSError:
                raise VmwareError("the sample copied back from the guest could not be read") from None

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

    async def remove_sample_from_guest(self, guest_path: str) -> bool:
        """Delete the staged sample from the guest. Return False if it was already absent.

        The deletion is confirmed with `fileExistsInGuest` before returning, so cleanup cannot
        claim success while the sample is still there. Raises VmwareError when the guest cannot
        be asked, the delete fails, or the file is still present afterwards.
        """
        if not await self.guest_file_exists(guest_path):
            return False
        await self._vmrun(
            "deleteFileInGuest",
            self._s.win_vmx_path,
            guest_path,
            guest=True,
            paths=(guest_path,),
        )
        if await self.guest_file_exists(guest_path):
            raise VmwareError("the staged sample is still present in the guest after deleteFileInGuest")
        return True
