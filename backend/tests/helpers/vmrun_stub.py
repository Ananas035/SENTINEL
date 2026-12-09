"""A stand-in for the `vmrun` command, used by the dynamic-engine tests.

It is a plain Python callable with the same shape as `app.engines.dynamic.vmware.default_runner`,
passed to `VmwareController(runner=...)`. It is not an executable and it is never a substitute
for the real tool: it only lets tests check the order of commands, the arguments, failure
handling and secret removal without VMware. It records every call in `calls` (the full
argument list, including the guest login flags) and answers each vmrun command from simple state:

- `list` reports the VM as running only if `running` is True (and `start` turns it on).
- `checkToolsState` returns the values of `tools` one by one (the last one repeats).
- `fail_on` maps a command name to (exit code, output) to make that command fail.
- `delay` makes every call take that many seconds, so tests can make two runs really overlap.
- `copyFileFromHostToGuest` remembers the bytes it was given and records the guest path;
  `fileExistsInGuest` and `deleteFileInGuest` act on that record (a missing file is a normal
  "not found" failure), and `copyFileFromGuestToHost` writes the bytes back to the host path (or
  `guest_file_bytes` when set), so the hash and cleanup checks can be tested.
- `guest_file_content` maps a specific guest path to bytes. `copyFileFromGuestToHost` uses the
  matching entry first, so a telemetry export can coexist with the staged sample and the sample
  hash check still sees the real sample bytes; those paths also count as existing.

Nothing here proves the real vmrun behaves this way; see STATUS.md.
"""

from __future__ import annotations

import time
from pathlib import Path

from app.engines.dynamic.vmware import VmrunResult


class VmrunStub:
    def __init__(
        self,
        vmx_path: str,
        tools=("running",),
        running: bool = False,
        fail_on=None,
        delay: float = 0,
        guest_file_bytes: bytes | None = None,
        guest_file_content: dict[str, bytes] | None = None,
        guest_missing: set[str] | None = None,
        guest_directories: set[str] | None = None,
    ) -> None:
        self.vmx_path = vmx_path
        self.tools = list(tools)
        self.running = running
        self.fail_on = dict(fail_on or {})
        self.delay = delay
        self.guest_file_bytes = guest_file_bytes
        self.guest_file_content = dict(guest_file_content or {})
        self.guest_missing = set(guest_missing or {})
        self.guest_directories = set(
            {"C:\\", "C:\\Users\\analyst\\Desktop"}
            if guest_directories is None
            else guest_directories
        )
        self.copied_bytes: bytes | None = None
        self.guest_files: set[str] = set()
        self.calls: list[list[str]] = []

    @property
    def commands(self) -> list[str]:
        return [self.command_of(argv) for argv in self.calls]

    @staticmethod
    def command_of(argv: list[str]) -> str:
        return argv[7] if argv[3] == "-gu" else argv[3]

    def __call__(self, argv: list[str], timeout: float) -> VmrunResult:
        self.calls.append(list(argv))
        time.sleep(self.delay)
        command = self.command_of(argv)
        if command in self.fail_on:
            code, output = self.fail_on[command]
            if isinstance(code, list):  # fail only for the first N calls: [first_codes...]
                code = code.pop(0) if code else 0
            if code != 0:
                return VmrunResult(code, output)
        if command == "list":
            return VmrunResult(0, f"Total running VMs: {int(self.running)}" + (f"\n{self.vmx_path}" if self.running else ""))
        if command == "start":
            self.running = True
        if command == "stop":
            self.running = False
        if command == "copyFileFromHostToGuest":
            try:
                self.copied_bytes = Path(argv[-2]).read_bytes()
            except OSError:
                self.copied_bytes = None
            self.guest_files.add(argv[-1])  # the copy command itself succeeded
        if command == "fileExistsInGuest":
            if argv[-1] not in self.guest_files and argv[-1] not in self.guest_file_content:
                return VmrunResult(1, "Error: The file was not found in the guest")
        if command == "directoryExistsInGuest" and argv[-1] not in self.guest_directories:
            return VmrunResult(1, "Error: The directory was not found in the guest")
        if command == "createDirectoryInGuest":
            parent = str(Path(argv[-1]).parent)
            if parent not in self.guest_directories:
                return VmrunResult(1, "Error: A file was not found")
            self.guest_directories.add(argv[-1])
        if command == "deleteFileInGuest":
            if argv[-1] not in self.guest_files and argv[-1] not in self.guest_file_content:
                return VmrunResult(1, "Error: The file was not found in the guest")
            self.guest_files.discard(argv[-1])
            self.guest_file_content.pop(argv[-1], None)
        if command == "copyFileFromGuestToHost":
            source = argv[-2]
            if source in self.guest_missing:
                return VmrunResult(1, "Error: The file was not found in the guest")
            if source in self.guest_file_content:
                data = self.guest_file_content[source]
            else:
                data = self.guest_file_bytes if self.guest_file_bytes is not None else (self.copied_bytes or b"")
            Path(argv[-1]).write_bytes(data)
        if command == "checkToolsState":
            return VmrunResult(0, self.tools.pop(0) if len(self.tools) > 1 else self.tools[0])
        return VmrunResult(0, "")
