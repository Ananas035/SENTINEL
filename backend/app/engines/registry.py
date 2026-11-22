"""Builds the default engine set. Engines that are not implemented yet are simply absent."""

from __future__ import annotations

from app.core.config import Settings
from app.engines.base import AnalysisEngine
from app.engines.static.engine import StaticEngine
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.common import AnalysisMode


def build_engines(settings: Settings, db) -> dict[AnalysisMode, AnalysisEngine]:
    return {
        AnalysisMode.STATIC: StaticEngine(settings.static, ResultRepository(db), AnalysisRepository(db)),
        # AnalysisMode.DYNAMIC arrives in phase 3.
    }
