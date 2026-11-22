"""Shared plumbing for external command-line tools (DIE, capa, ...): locate, run, version, hash.

Failures are typed so analyzers can map them to distinct statuses:
ToolUnavailable -> unavailable, ToolTimeout / ToolOutputError -> failed.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

MAX_SEARCH_DEPTH = 3


class ToolError(Exception):
    """Base for external-tool failures."""


class ToolUnavailable(ToolError):
    """The tool is missing or cannot be started."""


class ToolTimeout(ToolError):
    """The tool did not finish within its time limit."""


class ToolOutputError(ToolError):
    """Non-zero exit, empty output, oversized output, or output of an unrecognised shape."""


def find_executable(configured: str, names: tuple[str, ...], external_dir: Path) -> Path | None:
    """Order: explicit setting, then the external tools folder (a few levels deep), then PATH."""
    if configured:
        p = Path(configured)
        if p.is_file():
            return p
        found = shutil.which(configured)
        return Path(found) if found else None
    wanted = {n.lower() for n in names}
    if external_dir.is_dir():
        base_depth = len(external_dir.parts)
        for candidate in sorted(external_dir.rglob("*")):
            if (
                candidate.is_file()
                and candidate.name.lower() in wanted
                and len(candidate.parts) - base_depth <= MAX_SEARCH_DEPTH + 1
            ):
                return candidate
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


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
