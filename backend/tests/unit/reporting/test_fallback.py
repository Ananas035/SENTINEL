"""Unit tests for app.engines.reporting.fallback (deterministic report builder)."""

from __future__ import annotations

import pytest

from app.engines.reporting.evidence import EvidencePacket, GroundingWhitelist
from app.engines.reporting.fallback import build_deterministic_report_content
from app.schemas.report import Claim, ReportCoverage, ReportSourceResults, VerdictSummary


def _make_packet(
    findings=None,
    static_performed=True,
    dynamic_performed=False,
    static_verdict="suspicious",
    dynamic_verdict=None,
    static_threat_score=55,
    static_raw=None,
    dynamic_verdict_reasons=None,
    stop_reason=None,
    cleanup_status=None,
) -> EvidencePacket:
    findings = findings or []
    return EvidencePacket(
        analysis_id="a1",
        sample_id="s1",
        original_filename="sample.exe",
        file_type="PE32",
        source_results=ReportSourceResults(static=None, dynamic=None),
        coverage=ReportCoverage(
            static_performed=static_performed,
            dynamic_performed=dynamic_performed,
        ),
        verdict_summary=VerdictSummary(
            static_verdict=static_verdict,
            static_threat_score=static_threat_score,
            static_score_status="final",
            dynamic_verdict=dynamic_verdict,
            dynamic_stop_reason=stop_reason,
            dynamic_cleanup_status=cleanup_status,
        ),
        dynamic_verdict_reasons=dynamic_verdict_reasons or [],
        findings=findings,
        prompt_findings=findings[:25],
        static_raw=static_raw or {},
        dynamic_raw={},
        whitelist=GroundingWhitelist(
            finding_ids=frozenset(f["finding_id"] for f in findings if "finding_id" in f),
            finding_sources={f["finding_id"]: f.get("source", "static") for f in findings if "finding_id" in f},
            finding_bases={f["finding_id"]: f.get("observed_or_inferred", "inferred") for f in findings if "finding_id" in f},
            finding_confidences={f["finding_id"]: f.get("confidence", "low") for f in findings if "finding_id" in f},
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


SAMPLE_FINDING = {
    "finding_id": "f1",
    "description": "High-entropy section detected",
    "module": "entropy",
    "source": "static",
    "observed_or_inferred": "observed",
    "confidence": "high",
    "severity_contribution": 20,
    "verdict_effect": "suspicious",
    "evidence": [],
}


# ---------------------------------------------------------------------------
# Return shape
# ---------------------------------------------------------------------------


def test_returns_tuple_of_claims_and_narrative():
    packet = _make_packet()
    result = build_deterministic_report_content(packet)
    assert isinstance(result, tuple)
    claims, narrative = result
    assert isinstance(claims, list)
    assert isinstance(narrative, str)


# ---------------------------------------------------------------------------
# No findings
# ---------------------------------------------------------------------------


def test_no_findings_produces_empty_claims():
    packet = _make_packet(findings=[])
    claims, narrative = build_deterministic_report_content(packet)
    assert claims == []


def test_no_findings_narrative_mentions_no_risk_findings():
    packet = _make_packet(findings=[])
    _, narrative = build_deterministic_report_content(packet)
    assert "no risk" in narrative.lower() or "no findings" in narrative.lower() or "not recorded" in narrative.lower()


# ---------------------------------------------------------------------------
# With findings
# ---------------------------------------------------------------------------


def test_findings_produce_claims():
    packet = _make_packet(findings=[SAMPLE_FINDING])
    claims, narrative = build_deterministic_report_content(packet)
    assert len(claims) >= 1
    assert isinstance(claims[0], Claim)


def test_claim_text_matches_finding_description():
    packet = _make_packet(findings=[SAMPLE_FINDING])
    claims, _ = build_deterministic_report_content(packet)
    assert claims[0].text == SAMPLE_FINDING["description"]


def test_claim_references_finding_id():
    packet = _make_packet(findings=[SAMPLE_FINDING])
    claims, _ = build_deterministic_report_content(packet)
    assert "f1" in claims[0].evidence_finding_ids


def test_observed_basis_produces_observed_claim():
    finding = {**SAMPLE_FINDING, "observed_or_inferred": "observed"}
    packet = _make_packet(findings=[finding])
    claims, _ = build_deterministic_report_content(packet)
    assert claims[0].claim_type == "observed"


def test_inferred_basis_produces_inferred_claim():
    finding = {**SAMPLE_FINDING, "observed_or_inferred": "inferred"}
    packet = _make_packet(findings=[finding])
    claims, _ = build_deterministic_report_content(packet)
    assert claims[0].claim_type == "inferred"


# ---------------------------------------------------------------------------
# Narrative content
# ---------------------------------------------------------------------------


def test_narrative_includes_verdict():
    packet = _make_packet(findings=[SAMPLE_FINDING])
    _, narrative = build_deterministic_report_content(packet)
    assert "suspicious" in narrative


def test_narrative_includes_filename():
    packet = _make_packet(findings=[])
    _, narrative = build_deterministic_report_content(packet)
    assert "sample.exe" in narrative


def test_narrative_mentions_pe_info_when_present():
    static_raw = {
        "pe_structure": {
            "pe_format": "PE32+",
            "is_dll": False,
            "machine": "AMD64",
            "section_count": 7,
            "file_entropy": 7.5,
        }
    }
    packet = _make_packet(findings=[], static_raw=static_raw)
    _, narrative = build_deterministic_report_content(packet)
    assert "PE32+" in narrative or "pe" in narrative.lower()


def test_narrative_includes_authenticode_state():
    static_raw = {
        "authenticode": {"state": "signed_valid", "signer_subject": "ACME Corp"},
    }
    packet = _make_packet(findings=[], static_raw=static_raw)
    _, narrative = build_deterministic_report_content(packet)
    assert "signed_valid" in narrative


# ---------------------------------------------------------------------------
# Dynamic coverage
# ---------------------------------------------------------------------------


def test_dynamic_verdict_in_narrative():
    packet = _make_packet(
        static_performed=False,
        dynamic_performed=True,
        dynamic_verdict="malicious",
        stop_reason="timeout",
        cleanup_status="clean",
    )
    _, narrative = build_deterministic_report_content(packet)
    assert "malicious" in narrative


def test_dynamic_verdict_reasons_in_narrative():
    packet = _make_packet(
        static_performed=False,
        dynamic_performed=True,
        dynamic_verdict="suspicious",
        dynamic_verdict_reasons=["Persistence registry key created"],
        stop_reason="completed",
        cleanup_status="clean",
    )
    _, narrative = build_deterministic_report_content(packet)
    assert "Persistence registry key created" in narrative


# ---------------------------------------------------------------------------
# Confidence normalization
# ---------------------------------------------------------------------------


def test_unknown_confidence_normalized_to_low():
    finding = {**SAMPLE_FINDING, "confidence": "ultra-high"}
    packet = _make_packet(findings=[finding])
    claims, _ = build_deterministic_report_content(packet)
    assert claims[0].confidence == "low"


def test_valid_confidence_values_preserved():
    for conf in ("low", "medium", "high"):
        finding = {**SAMPLE_FINDING, "confidence": conf}
        packet = _make_packet(findings=[finding])
        claims, _ = build_deterministic_report_content(packet)
        assert claims[0].confidence == conf
