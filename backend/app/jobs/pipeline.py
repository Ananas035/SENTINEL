"""Runs one analysis from start to finish and owns its status changes.

`AnalysisPipeline.run(analysis_id)` loads the run, picks the engine for its mode (static or
dynamic), and moves the status through queued, running and completed or failed. The engine does
the analysis and stores the result; the pipeline only decides the status.

Honesty rules:
- If the mode has no engine installed (dynamic until phase 3), the run is marked failed with
  `engine_not_implemented`. No result is made up.
- If the engine raises any exception, the run is marked failed with the error text and the
  exception is logged. One failing analysis can never crash the worker or the API.
- A run that does not exist is logged and skipped.

Called by the job runner (`inprocess_runner.py`). It reads and writes through
`AnalysisRepository` only.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from app.engines.base import AnalysisEngine
from app.repositories.analysis_repository import AnalysisRepository
from app.schemas.common import AnalysisMode

if TYPE_CHECKING:
    from app.engines.reporting.engine import ReportingEngine

log = logging.getLogger(__name__)


class AnalysisPipeline:
    def __init__(
        self,
        analyses: AnalysisRepository,
        engines: dict[AnalysisMode, AnalysisEngine] | None = None,
        reporting: ReportingEngine | None = None,
    ) -> None:
        self._analyses = analyses
        self._engines = engines or {}
        self._reporting = reporting

    async def run(self, analysis_id: str) -> None:
        analysis = await self._analyses.get_internal(analysis_id)
        if analysis is None:
            log.error("pipeline_missing_analysis", extra={"analysis_id": analysis_id})
            return

        mode = AnalysisMode(analysis["mode"])
        engine = self._engines.get(mode)
        if engine is None:
            # Honest failure: no engine, no result. Nothing is fabricated.
            await self._analyses.set_failed(
                analysis_id,
                f"engine_not_implemented: the {mode.value} analysis engine is not installed yet",
                stage="engine_unavailable",
            )
            log.warning("engine_unavailable", extra={"analysis_id": analysis_id, "mode": mode.value})
            return

        try:
            await self._analyses.set_running(analysis_id, "starting")
            await engine.run(analysis)
            if self._reporting is not None and analysis.get("options", {}).get("generate_report", True):
                await self._analyses.set_stage(analysis_id, "reporting")
                try:
                    await self._reporting.generate_for_analysis(analysis)
                except Exception:  # noqa: BLE001 - reporting failure must never hide analysis results
                    log.exception("reporting_failed", extra={"analysis_id": analysis_id})
            await self._analyses.set_completed(analysis_id)
        except Exception as exc:  # noqa: BLE001 - a failing engine must never kill the worker
            log.exception("analysis_failed", extra={"analysis_id": analysis_id})
            await self._analyses.set_failed(analysis_id, str(exc) or exc.__class__.__name__)
