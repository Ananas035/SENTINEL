"""A stand-in for the `vmrun` command, used by the dynamic-engine tests.

It is a plain Python callable with the same shape as `app.engines.dynamic.vmware.default_runner`,
passed to `VmwareController(runner=...)`. It is not an executable and it is never a substitute
for the real tool: it only lets tests check the order of commands, the arguments, failure
handling and secret removal without VMware. It records every call in `calls` (the full
argument list, including the guest login flags) and answers each vmrun command from simple state.

Nothing here proves the real vmrun behaves the same way; see STATUS.md.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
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
        snapshots: list[str] | None = None,
        guest_processes: list[dict] | None = None,
        kill_removes_process: bool = True,
        on_run_program: Callable[[list[str], "VmrunStub"], VmrunResult | None] | None = None,
    ) -> None:
        self.vmx_path = vmx_path
        self.tools = list(tools)
        self.running = running
        self.fail_on = dict(fail_on or {})
        self.delay = delay
        self.guest_file_bytes = guest_file_bytes
        self.guest_file_content = dict(guest_file_content or {})
        self.guest_missing = set(guest_missing or {})
        self.snapshots = list(snapshots if snapshots is not None else ["clean-base", "clean"])
        self.guest_processes = list(guest_processes or [])
        self.kill_removes_process = kill_removes_process
        self.on_run_program = on_run_program
        self.copied_bytes: bytes | None = None
        self.guest_files: set[str] = set()
        self.calls: list[list[str]] = []

    @property
    def commands(self) -> list[str]:
        return [self.command_of(argv) for argv in self.calls]

    @staticmethod
    def command_of(argv: list[str]) -> str:
        return argv[7] if len(argv) > 3 and argv[3] == "-gu" else argv[3]

    def __call__(self, argv: list[str], timeout: float) -> VmrunResult:
        self.calls.append(list(argv))
        if self.delay:
            time.sleep(self.delay)
        command = self.command_of(argv)
        if command in self.fail_on:
            code, output = self.fail_on[command]
            if isinstance(code, list):
                code = code.pop(0) if code else 0
            if code != 0:
                return VmrunResult(code, output)
        if command == "list":
            return VmrunResult(
                0,
                f"Total running VMs: {int(self.running)}" + (f"\n{self.vmx_path}" if self.running else ""),
            )
        if command == "listSnapshots":
            lines = [f"Total snapshots: {len(self.snapshots)}", *self.snapshots]
            return VmrunResult(0, "\n".join(lines))
        if command == "start":
            self.running = True
        if command == "stop":
            self.running = False
        if command == "copyFileFromHostToGuest":
            try:
                self.copied_bytes = Path(argv[-2]).read_bytes()
            except OSError:
                self.copied_bytes = None
            self.guest_files.add(argv[-1])
        if command == "fileExistsInGuest":
            if argv[-1] not in self.guest_files and argv[-1] not in self.guest_file_content:
                return VmrunResult(1, "Error: The file was not found in the guest")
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
        if command == "listProcessesInGuest":
            lines = [f"Process list: {len(self.guest_processes)}"]
            for proc in self.guest_processes:
                lines.append(f"pid={proc['pid']}, owner={proc.get('owner', 'analyst')}, cmd={proc.get('cmd', '')}")
            return VmrunResult(0, "\n".join(lines))
        if command == "killProcessInGuest":
            try:
                pid = int(argv[-1])
            except ValueError:
                return VmrunResult(1, "Error: Invalid process ID")
            if self.kill_removes_process:
                self.guest_processes = [p for p in self.guest_processes if p.get("pid") != pid]
            return VmrunResult(0, "")
        if command == "runProgramInGuest":
            if self.on_run_program is not None:
                custom = self.on_run_program(argv, self)
                if custom is not None:
                    return custom
            return VmrunResult(0, "")
        return VmrunResult(0, "")


def write_guest_json(stub: VmrunStub, guest_path: str, payload: dict) -> None:
    stub.guest_file_content[guest_path] = json.dumps(payload).encode("utf-8")
