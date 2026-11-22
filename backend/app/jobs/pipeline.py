"""Runs one analysis end-to-end and owns its status transitions."""

from __future__ import annotations

import logging

from app.engines.base import AnalysisEngine
from app.repositories.analysis_repository import AnalysisRepository
from app.schemas.common import AnalysisMode

log = logging.getLogger(__name__)


class AnalysisPipeline:
    def __init__(
        self,
        analyses: AnalysisRepository,
        engines: dict[AnalysisMode, AnalysisEngine] | None = None,
    ) -> None:
        self._analyses = analyses
        self._engines = engines or {}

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
            await self._analyses.set_completed(analysis_id)
        except Exception as exc:  # noqa: BLE001 - a failing engine must never kill the worker
            log.exception("analysis_failed", extra={"analysis_id": analysis_id})
            await self._analyses.set_failed(analysis_id, str(exc) or exc.__class__.__name__)
