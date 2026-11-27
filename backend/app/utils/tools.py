"""Shared plumbing for running external command-line tools such as DIE and capa.

Provides four things:
- `configured_file`: check the path a tool setting points to. It returns the path when the file
  exists, otherwise None. Nothing is searched for: the path comes only from `.env`, and an
  empty or wrong path means the tool is missing.
- `run_tool`: run a tool with an argument list (never through a shell, so nothing in a file name
  can be interpreted as a command), with a time limit. It returns the output text, or raises one
  of the errors below. The output size is checked after the tool finishes.
- `tool_version`: ask a tool for its version, or return "unknown".
- `hash_dir` and `cached_dir_hash`: a fingerprint of a rules or signature folder (sorted file
  names plus file hashes), recorded in each result so it is clear which rules were used. The
  cached version computes it once per process.

Failures are typed so analyzers report the correct status: `ToolUnavailable` means the analyzer
is `unavailable`, while `ToolTimeout` and `ToolOutputError` (non-zero exit, empty, oversized or
wrongly shaped output) mean it `failed`. A missing or failed tool is never reported as "found
nothing".
"""

from __future__ import annotations

import hashlib
import subprocess
from functools import lru_cache
from pathlib import Path


class ToolError(Exception):
    """Base for external-tool failures."""


class ToolUnavailable(ToolError):
    """The tool is missing or cannot be started."""


class ToolTimeout(ToolError):
    """The tool did not finish within its time limit."""


class ToolOutputError(ToolError):
    """Non-zero exit, empty output, oversized output, or output of an unrecognised shape."""


def configured_file(path: str) -> Path | None:
    """The file named by a setting, or None when the setting is empty or the file does not exist."""
    if not path:
        return None
    p = Path(path)
    return p if p.is_file() else None


def run_tool(argv: list[str], timeout: float, max_output_bytes: int, name: str) -> str:
    """Run a tool with an argument array (never a shell) and return stdout, or raise a ToolError."""
    try:
        p = subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolTimeout(f"{name} timed out after {timeout:g}s") from exc
    except OSError as exc:
        raise ToolUnavailable(f"{name} could not be started: {exc}") from exc
    if p.returncode != 0:
        detail = (p.stderr or p.stdout or "").strip()[-500:]
        raise ToolOutputError(f"{name} exited {p.returncode}: {detail}")
    if len(p.stdout) > max_output_bytes:
        raise ToolOutputError(f"{name} output exceeded the {max_output_bytes}-byte limit")
    if not p.stdout.strip():
        raise ToolOutputError(f"{name} produced no output")
    return p.stdout


def tool_version(exe: Path, flags: tuple[str, ...] = ("--version", "-v")) -> str:
    for flag in flags:
        try:
            p = subprocess.run(
                [str(exe), flag],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
        except (subprocess.TimeoutExpired, OSError):
            continue
        text = (p.stdout or p.stderr).strip()
        if p.returncode == 0 and text:
            return text.splitlines()[0][:200]
    return "unknown"


def hash_dir(directory: Path, suffixes: tuple[str, ...] | None = None, max_files: int = 50000) -> str:
    """Deterministic content hash of a directory (sorted relative paths + file hashes)."""
    digest = hashlib.sha256()
    count = 0
    for f in sorted(p for p in directory.rglob("*") if p.is_file()):
        if suffixes and f.suffix.lower() not in suffixes:
            continue
        count += 1
        if count > max_files:
            digest.update(b"TRUNCATED")
            break
        digest.update(f.relative_to(directory).as_posix().encode())
        digest.update(hashlib.sha256(f.read_bytes()).digest())
    return digest.hexdigest()


@lru_cache(maxsize=16)
def cached_dir_hash(directory: str, suffixes: tuple[str, ...] | None = None) -> str:
    """hash_dir cached per process (rule/signature sets are large and rarely change while running)."""
    return hash_dir(Path(directory), suffixes)
