"""Integration-level unit tests for ReportingEngine.generate_for_analysis().

Uses a mocked ResultRepository and LlmSettings(enabled=False) so no real DB or LLM
is needed. Verifies the deterministic path end-to-end.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from app.core.config import LlmSettings
from app.engines.reporting.engine import ReportingEngine


# ---------------------------------------------------------------------------
# Minimal fixtures
# ---------------------------------------------------------------------------


def _llm_settings(enabled: bool = False) -> LlmSettings:
    return LlmSettings(enabled=enabled)


ANALYSIS = {
    "analysis_id": "a1",
    "sample_id": "s1",
    "original_filename": "sample.exe",
    "file_type": "PE32",
    "mode": "static",
    "status": "completed",
}

STATIC_RESULT = {
    "analysis_id": "a1",
    "schema_version": "4.1",
    "result_revision": 1,
    "static_verdict": "suspicious",
    "findings": [
        {
            "finding_id": "f-s1",
            "description": "High-entropy section",
            "module": "entropy",
            "source": "static",
            "observed_or_inferred": "observed",
            "confidence": "high",
            "severity_contribution": 20,
            "verdict_effect": "suspicious",
            "evidence": [],
        }
    ],
    "coverage": {"status": "complete", "required_analyzers_complete": True, "gaps": []},
    "scoring": {"static_threat_score": 50, "score_status": "final", "config_version": "v1"},
    "raw": {},
}


def _mock_repo() -> MagicMock:
    repo = MagicMock()
    # latest_static returns a coroutine-like
    repo.latest_static = AsyncMock(return_value=STATIC_RESULT)
    repo.latest_dynamic = AsyncMock(return_value=None)
    repo.insert_report = AsyncMock()
    repo.next_report_revision = AsyncMock(return_value=1)
    return repo


# ---------------------------------------------------------------------------
# Engine construction
# ---------------------------------------------------------------------------


def test_engine_constructs_without_llm():
    repo = _mock_repo()
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    assert engine is not None


# ---------------------------------------------------------------------------
# Returns None when no results
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_returns_none_when_no_results():
    repo = _mock_repo()
    repo.latest_static = AsyncMock(return_value=None)
    repo.latest_dynamic = AsyncMock(return_value=None)
    engine = ReportingEngine(_llm_settings(), repo)
    result = await engine.generate_for_analysis(ANALYSIS)
    assert result is None


# ---------------------------------------------------------------------------
# Deterministic path (LLM disabled)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_deterministic_report_stored():
    repo = _mock_repo()
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    report = await engine.generate_for_analysis(ANALYSIS)
    # insert_report must have been called once
    repo.insert_report.assert_awaited_once()
    # Returned report must have required fields
    assert report is not None
    assert report.get("analysis_id") == "a1"
    assert "narrative_summary" in report
    assert "claims" in report
    assert "recommendations" in report
    assert "graph" in report
    assert report.get("generation", {}).get("path") == "deterministic"


@pytest.mark.asyncio
async def test_deterministic_report_has_evidence_graph():
    repo = _mock_repo()
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    report = await engine.generate_for_analysis(ANALYSIS)
    graph = report.get("graph") or {}
    assert isinstance(graph.get("nodes"), list)
    assert isinstance(graph.get("edges"), list)
    # At least the sample node is present
    sample_nodes = [n for n in graph["nodes"] if n.get("type") == "sample"]
    assert len(sample_nodes) == 1


@pytest.mark.asyncio
async def test_deterministic_report_has_claims():
    repo = _mock_repo()
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    report = await engine.generate_for_analysis(ANALYSIS)
    # We have one finding → at least one claim
    assert len(report.get("claims", [])) >= 1


@pytest.mark.asyncio
async def test_deterministic_report_has_recommendations():
    repo = _mock_repo()
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    report = await engine.generate_for_analysis(ANALYSIS)
    # suspicious verdict + findings → at least one recommendation
    assert len(report.get("recommendations", [])) >= 1


# ---------------------------------------------------------------------------
# Report revision increments
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_report_stores_revision():
    repo = _mock_repo()
    repo.next_report_revision = AsyncMock(return_value=3)
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    report = await engine.generate_for_analysis(ANALYSIS)
    assert report.get("report_revision") == 3


# ---------------------------------------------------------------------------
# generate_for_analysis passes static_result & dynamic_result kwargs
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_generate_with_explicit_results_skips_db_fetch():
    """When static_result is supplied directly, the repo should NOT be queried."""
    repo = _mock_repo()
    engine = ReportingEngine(_llm_settings(enabled=False), repo)
    report = await engine.generate_for_analysis(
        ANALYSIS,
        static_result=STATIC_RESULT,
        dynamic_result=None,
    )
    # Repo.latest_static should NOT have been called
    repo.latest_static.assert_not_awaited()
    assert report is not None
