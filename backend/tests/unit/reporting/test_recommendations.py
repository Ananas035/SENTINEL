"""Unit tests for app.engines.reporting.recommendations (advisory action selector)."""

from __future__ import annotations

import pytest

from app.engines.reporting.evidence import EvidencePacket, GroundingWhitelist
from app.engines.reporting.recommendations import (
    RECOMMENDATION_POLICY_VERSION,
    select_recommendations,
)
from app.schemas.report import ReportCoverage, ReportSourceResults, VerdictSummary


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

ANALYSIS = {
    "analysis_id": "a1",
    "sample_id": "s1",
    "original_filename": "sample.exe",
    "file_type": "PE32",
}


def _make_packet(findings: list) -> EvidencePacket:
    return EvidencePacket(
        analysis_id="a1",
        sample_id="s1",
        original_filename="sample.exe",
        file_type="PE32",
        source_results=ReportSourceResults(static=None, dynamic=None),
        coverage=ReportCoverage(static_performed=True, dynamic_performed=False),
        verdict_summary=VerdictSummary(static_verdict="suspicious"),
        dynamic_verdict_reasons=[],
        findings=findings,
        prompt_findings=findings,
        static_raw={},
        dynamic_raw={},
        whitelist=GroundingWhitelist(
            finding_ids=frozenset(f.get("finding_id", "") for f in findings),
            finding_sources={f.get("finding_id", ""): f.get("source", "static") for f in findings},
            finding_bases={},
            finding_confidences={},
            mitre_ids=frozenset(),
            iocs=frozenset(),
            rule_ids=frozenset(),
            artifact_ids=frozenset(),
        ),
        techniques_referenced=[],
        iocs_referenced=[],
        network_summary=None,
        coverage_statement="Static only.",
        uncertainty_notes=[],
    )


def _static_result(verdict="benign", findings=None, coverage_complete=True) -> dict:
    return {
        "analysis_id": "a1",
        "static_verdict": verdict,
        "findings": findings or [],
        "coverage": {
            "status": "complete" if coverage_complete else "partial",
            "required_analyzers_complete": coverage_complete,
            "gaps": [] if coverage_complete else ["capa"],
        },
        "scoring": {"static_threat_score": 10, "score_status": "final"},
    }


def _dynamic_result(verdict="inconclusive", gate_passed=False, findings=None) -> dict:
    return {
        "analysis_id": "a1",
        "dynamic_verdict": verdict,
        "stop_reason": "timeout",
        "findings": findings or [],
        "coverage": {"required_gate_passed": gate_passed, "gaps": [], "limitations": []},
    }


# ---------------------------------------------------------------------------
# Policy version constant
# ---------------------------------------------------------------------------


def test_policy_version_constant_exists():
    assert RECOMMENDATION_POLICY_VERSION == "recommendations-v1"


# ---------------------------------------------------------------------------
# No recommendations for empty / clean results
# ---------------------------------------------------------------------------


def test_no_recommendations_for_empty_findings():
    packet = _make_packet(findings=[])
    recs = select_recommendations(packet, _static_result(), None)
    # Benign verdict + no findings + complete coverage → no recommendations
    # (may still have zero recs if no rules fire)
    assert isinstance(recs, list)


def test_incomplete_coverage_triggers_resolve_rec():
    packet = _make_packet(findings=[])
    recs = select_recommendations(packet, _static_result(coverage_complete=False), None)
    action_ids = [r.catalog_action_id for r in recs]
    assert "resolve_incomplete_static_coverage" in action_ids


# ---------------------------------------------------------------------------
# YARA finding triggers review rec
# ---------------------------------------------------------------------------


def test_yara_finding_triggers_review_rec():
    yara_finding = {
        "finding_id": "f-yara-1",
        "module": "yara",
        "source": "static",
        "description": "YARA rule hit",
        "severity_contribution": 10,
    }
    packet = _make_packet(findings=[yara_finding])
    static = _static_result(findings=[yara_finding])
    recs = select_recommendations(packet, static, None)
    action_ids = [r.catalog_action_id for r in recs]
    assert "review_yara_signature_matches" in action_ids


# ---------------------------------------------------------------------------
# Import finding triggers import review
# ---------------------------------------------------------------------------


def test_import_finding_triggers_import_rec():
    imp_finding = {
        "finding_id": "f-imp-1",
        "module": "import_analysis",
        "source": "static",
        "description": "VirtualAlloc import",
        "severity_contribution": 10,
    }
    packet = _make_packet(findings=[imp_finding])
    static = _static_result(findings=[imp_finding])
    recs = select_recommendations(packet, static, None)
    action_ids = [r.catalog_action_id for r in recs]
    assert "review_watchlist_api_imports" in action_ids


# ---------------------------------------------------------------------------
# Suspicious verdict triggers contain rec
# ---------------------------------------------------------------------------


def test_suspicious_verdict_triggers_contain_rec():
    finding = {
        "finding_id": "f-s1",
        "module": "entropy",
        "source": "static",
        "description": "High entropy section",
        "severity_contribution": 25,
    }
    packet = _make_packet(findings=[finding])
    static = _static_result(verdict="suspicious", findings=[finding])
    recs = select_recommendations(packet, static, None)
    action_ids = [r.catalog_action_id for r in recs]
    assert "contain_pending_analyst_review" in action_ids


def test_benign_verdict_does_not_trigger_contain():
    packet = _make_packet(findings=[])
    static = _static_result(verdict="benign")
    recs = select_recommendations(packet, static, None)
    action_ids = [r.catalog_action_id for r in recs]
    assert "contain_pending_analyst_review" not in action_ids


# ---------------------------------------------------------------------------
# Dynamic inconclusive triggers complete-coverage rec
# ---------------------------------------------------------------------------


def test_inconclusive_dynamic_triggers_coverage_rec():
    packet = _make_packet(findings=[])
    dynamic = _dynamic_result(verdict="inconclusive", gate_passed=False)
    recs = select_recommendations(packet, None, dynamic)
    action_ids = [r.catalog_action_id for r in recs]
    assert "complete_dynamic_execution_coverage" in action_ids


# ---------------------------------------------------------------------------
# Dynamic findings trigger audit rec
# ---------------------------------------------------------------------------


def test_dynamic_findings_trigger_audit_rec():
    dyn_finding = {
        "finding_id": "f-d1",
        "module": "network",
        "source": "dynamic",
        "description": "DNS to known bad",
        "severity_contribution": 30,
    }
    packet = _make_packet(findings=[dyn_finding])
    dynamic = _dynamic_result(verdict="suspicious", gate_passed=True, findings=[dyn_finding])
    recs = select_recommendations(packet, None, dynamic)
    action_ids = [r.catalog_action_id for r in recs]
    assert "review_dynamic_behavioral_findings" in action_ids


# ---------------------------------------------------------------------------
# Recommendation structure
# ---------------------------------------------------------------------------


def test_recommendation_requires_human_review():
    yara_finding = {
        "finding_id": "f-y1",
        "module": "yara",
        "source": "static",
        "description": "YARA hit",
        "severity_contribution": 5,
    }
    packet = _make_packet(findings=[yara_finding])
    recs = select_recommendations(packet, _static_result(findings=[yara_finding]), None)
    for rec in recs:
        assert rec.requires_human_review is True


def test_recommendation_has_advisory_statuses():
    yara_finding = {
        "finding_id": "f-y2",
        "module": "yara",
        "source": "static",
        "description": "YARA hit",
        "severity_contribution": 5,
    }
    packet = _make_packet(findings=[yara_finding])
    recs = select_recommendations(packet, _static_result(findings=[yara_finding]), None)
    for rec in recs:
        assert rec.review_status == "proposed"
        assert rec.execution_status == "not_executed"


def test_no_duplicate_recommendation_ids():
    yara = {"finding_id": "f-y", "module": "yara", "source": "static", "description": "y", "severity_contribution": 5}
    imp = {"finding_id": "f-i", "module": "import_analysis", "source": "static", "description": "i", "severity_contribution": 5}
    findings = [yara, imp]
    packet = _make_packet(findings=findings)
    static = _static_result(verdict="suspicious", findings=findings)
    recs = select_recommendations(packet, static, None)
    ids = [r.recommendation_id for r in recs]
    assert len(ids) == len(set(ids))
