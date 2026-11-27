"""Analyzer contract and the failure-isolating runner used by every static analyzer.

What is defined here:
  - AnalyzerContext: what an analyzer is given (sample path, file type, sha256, settings).
  - AnalyzerOutcome: what an analyzer returns (status, findings, reason, raw data, tool and
    database versions for provenance).
  - Analyzer: the abstract base class. A subclass sets its name, which file types it applies to
    (applies_to), where it is required (required_for), and implements run().
  - run_analyzer(): runs one analyzer safely and returns a RunOutput (ledger record + outcome).

Rules:
  - An analyzer only reports observations as Finding objects with evidence. It never computes a
    score; scoring lives in one place (engines/static/scoring.py).
  - Statuses are distinct and never merged: success (ran, even with zero findings), skipped (not
    applicable to this file type), unavailable (tool or library missing), failed (crashed, timed
    out or bad output), partial (some output but not all).
  - run_analyzer() catches every exception and enforces a wall-clock timeout, because parsers
    must be assumed able to fail on hostile files. A crash, timeout or missing tool is never
    reported as "success with no findings".
  - Availability is checked lazily when the analyzer runs, never at import time, so a missing
    tool cannot crash the application at startup.
  - Analyzers do blocking work, so run_analyzer() executes them in a worker thread.

Known limit: the timeout stops waiting for a Python analyzer but cannot forcibly kill its thread;
external tools are killed by their own subprocess timeout (see utils/tools.py).
"""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from app.core.config import StaticSettings
from app.schemas.static import AnalyzerRecord, AnalyzerStatus, ErrorRecord, Finding


@dataclass(frozen=True)
class AnalyzerContext:
    sample_path: Path
    file_type: str  # "pe" | "elf" | "pdf" | "office"
    sha256: str
    settings: StaticSettings


@dataclass
class AnalyzerOutcome:
    status: AnalyzerStatus = AnalyzerStatus.success
    findings: list[Finding] = field(default_factory=list)
    reason: str | None = None
    detections_count: int | None = None
    # Provenance / raw output / versions to be copied into the StaticResult.
    raw: object | None = None
    versions: dict[str, str] = field(default_factory=dict)
    db_versions: dict[str, str] = field(default_factory=dict)
    scan_settings: dict[str, str] = field(default_factory=dict)


class Analyzer(ABC):
    name: str = ""
    # True where missing/failed coverage must block a benign verdict (DIE on PE/ELF).
    required_for: frozenset[str] = frozenset()
    applies_to: frozenset[str] = frozenset({"pe", "elf", "pdf", "office"})

    def is_required(self, file_type: str) -> bool:
        return file_type in self.required_for

    def applicable(self, file_type: str) -> bool:
        return file_type in self.applies_to

    def not_applicable_reason(self, file_type: str) -> str:
        return f"not applicable to {file_type}"

    def timeout(self, settings: StaticSettings) -> float:
        """Wall-clock limit enforced by the runner. Slow analyzers (capa) override this."""
        return settings.analyzer_timeout_seconds

    def check_available(self, settings: StaticSettings) -> str | None:
        """Return None if usable, else a human-readable reason. Called lazily, never at import."""
        return None

    @abstractmethod
    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        """Blocking analysis. May raise; the runner isolates every exception."""


log = logging.getLogger(__name__)


@dataclass
class RunOutput:
    record: AnalyzerRecord
    outcome: AnalyzerOutcome
    error: ErrorRecord | None = None


async def run_analyzer(analyzer: Analyzer, ctx: AnalyzerContext, timeout: float) -> RunOutput:
    required = analyzer.is_required(ctx.file_type)

    def _record(
        status: AnalyzerStatus, reason: str | None = None, ms: int | None = None, count: int | None = None
    ) -> AnalyzerRecord:
        return AnalyzerRecord(
            name=analyzer.name,
            status=status,
            required=required,
            reason=reason,
            detections_count=count,
            duration_ms=ms,
        )

    if not analyzer.applicable(ctx.file_type):
        reason = analyzer.not_applicable_reason(ctx.file_type)
        return RunOutput(
            _record(AnalyzerStatus.skipped, reason), AnalyzerOutcome(AnalyzerStatus.skipped, reason=reason)
        )

    try:
        unavailable = analyzer.check_available(ctx.settings)
    except Exception as exc:  # noqa: BLE001
        unavailable = f"availability check failed: {exc}"
    if unavailable:
        log.warning("analyzer_unavailable", extra={"analyzer": analyzer.name, "reason": unavailable})
        return RunOutput(
            _record(AnalyzerStatus.unavailable, unavailable),
            AnalyzerOutcome(AnalyzerStatus.unavailable, reason=unavailable),
            ErrorRecord(module=analyzer.name, message=unavailable),
        )

    started = time.monotonic()
    try:
        outcome = await asyncio.wait_for(asyncio.to_thread(analyzer.run, ctx), timeout=timeout)
    except asyncio.TimeoutError:
        reason = f"timed out after {timeout:g}s"
        return _failed(analyzer, _record, started, reason)
    except Exception as exc:  # noqa: BLE001 - parser bugs on hostile input are expected
        log.warning("analyzer_failed", extra={"analyzer": analyzer.name, "error": repr(exc)})
        return _failed(analyzer, _record, started, f"{exc.__class__.__name__}: {exc}")

    ms = int((time.monotonic() - started) * 1000)
    count = outcome.detections_count if outcome.detections_count is not None else len(outcome.findings)
    err = None
    if outcome.status in (AnalyzerStatus.partial, AnalyzerStatus.failed, AnalyzerStatus.unavailable):
        err = ErrorRecord(module=analyzer.name, message=outcome.reason or str(outcome.status))
    return RunOutput(_record(outcome.status, outcome.reason, ms, count), outcome, err)


def _failed(analyzer, _record, started, reason) -> RunOutput:
    ms = int((time.monotonic() - started) * 1000)
    return RunOutput(
        _record(AnalyzerStatus.failed, reason, ms),
        AnalyzerOutcome(AnalyzerStatus.failed, reason=reason),
        ErrorRecord(module=analyzer.name, message=reason),
    )
