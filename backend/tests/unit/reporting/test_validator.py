"""Unit tests for app.engines.reporting.validator (claim extraction and grounding checks)."""

from __future__ import annotations

import json

import pytest

from app.engines.reporting.evidence import EvidencePacket, GroundingWhitelist
from app.engines.reporting.validator import ValidationOutcome, extract_and_validate_claims
from app.schemas.report import ReportCoverage, ReportSourceResults, VerdictSummary


# ---------------------------------------------------------------------------
# Helpers to build a minimal EvidencePacket with a custom whitelist
# ---------------------------------------------------------------------------


def _make_whitelist(
    *,
    finding_ids=("f1",),
    finding_sources=None,
    finding_bases=None,
    finding_confidences=None,
    mitre_ids=(),
    iocs=(),
) -> GroundingWhitelist:
    if finding_sources is None:
        finding_sources = {fid: "static" for fid in finding_ids}
    if finding_bases is None:
        finding_bases = {fid: "observed" for fid in finding_ids}
    if finding_confidences is None:
        finding_confidences = {fid: "high" for fid in finding_ids}
    return GroundingWhitelist(
        finding_ids=frozenset(finding_ids),
        finding_sources=finding_sources,
        finding_bases=finding_bases,
        finding_confidences=finding_confidences,
        mitre_ids=frozenset(mitre_ids),
        iocs=frozenset(iocs),
        rule_ids=frozenset(),
        artifact_ids=frozenset(),
    )


def _make_packet(whitelist: GroundingWhitelist, findings: list | None = None) -> EvidencePacket:
    packet_findings = findings if findings is not None else [{"finding_id": "f1", "description": "test"}]
    return EvidencePacket(
        analysis_id="a1",
        sample_id="s1",
        original_filename="sample.exe",
        file_type="PE32",
        source_results=ReportSourceResults(static=None, dynamic=None),
        coverage=ReportCoverage(static_performed=True, dynamic_performed=False),
        verdict_summary=VerdictSummary(
            static_verdict="suspicious",
            static_threat_score=55,
            static_score_status="final",
        ),
        dynamic_verdict_reasons=[],
        findings=packet_findings,
        prompt_findings=packet_findings,
        static_raw={},
        dynamic_raw={},
        whitelist=whitelist,
        techniques_referenced=[],
        iocs_referenced=[],
        network_summary=None,
        coverage_statement="Static only.",
        uncertainty_notes=[],
    )


def _valid_output(claims=None, narrative="Analysis complete.") -> str:
    return json.dumps({"claims": claims or [], "narrative_summary": narrative})


def _claim(
    *,
    text="Packed section found.",
    claim_type="observed",
    source="static",
    fids=("f1",),
) -> dict:
    return {
        "text": text,
        "claim_type": claim_type,
        "source": source,
        "evidence_finding_ids": list(fids),
    }


# ---------------------------------------------------------------------------
# Structural failures
# ---------------------------------------------------------------------------


def test_invalid_json_returns_failure():
    wl = _make_whitelist()
    packet = _make_packet(wl)
    outcome = extract_and_validate_claims("not json at all", packet)
    assert outcome.passed is False
    assert "not valid JSON" in outcome.failure_reason


def test_missing_narrative_returns_failure():
    wl = _make_whitelist()
    packet = _make_packet(wl)
    bad = json.dumps({"claims": [], "narrative_summary": ""})
    outcome = extract_and_validate_claims(bad, packet)
    assert outcome.passed is False


def test_missing_claims_key_returns_failure():
    wl = _make_whitelist()
    packet = _make_packet(wl)
    bad = json.dumps({"narrative_summary": "ok"})
    outcome = extract_and_validate_claims(bad, packet)
    assert outcome.passed is False


# ---------------------------------------------------------------------------
# Valid claim passes
# ---------------------------------------------------------------------------


def test_valid_claim_passes():
    wl = _make_whitelist()
    packet = _make_packet(wl)
    raw = _valid_output(claims=[_claim()])
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is True
    assert len(outcome.claims) == 1
    assert outcome.claims[0].text == "Packed section found."


def test_no_claims_no_findings_passes():
    wl = _make_whitelist(finding_ids=())
    packet = _make_packet(wl, findings=[])
    raw = _valid_output(claims=[])
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is True


# ---------------------------------------------------------------------------
# Finding-ID validation
# ---------------------------------------------------------------------------


def test_nonexistent_finding_id_rejected():
    wl = _make_whitelist(finding_ids=("f1",))
    packet = _make_packet(wl)
    raw = _valid_output(claims=[_claim(fids=("NONEXISTENT",))])
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is False or outcome.dropped_count >= 1


def test_wrong_source_rejected():
    wl = _make_whitelist(
        finding_ids=("f1",),
        finding_sources={"f1": "dynamic"},  # finding is dynamic
    )
    packet = _make_packet(wl)
    # claim says source="static" but finding is "dynamic"
    raw = _valid_output(claims=[_claim(source="static", fids=("f1",))])
    outcome = extract_and_validate_claims(raw, packet)
    # should drop claim
    assert outcome.dropped_count >= 1


def test_observed_claiming_inferred_finding_rejected():
    wl = _make_whitelist(
        finding_ids=("f-inferred",),
        finding_sources={"f-inferred": "static"},
        finding_bases={"f-inferred": "inferred"},
        finding_confidences={"f-inferred": "low"},
    )
    packet = _make_packet(wl, findings=[{"finding_id": "f-inferred", "description": "x"}])
    raw = _valid_output(claims=[_claim(claim_type="observed", fids=("f-inferred",))])
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.dropped_count >= 1


# ---------------------------------------------------------------------------
# Ungrounded MITRE / URL / IP in narrative
# ---------------------------------------------------------------------------


def test_ungrounded_mitre_in_narrative_fails():
    wl = _make_whitelist(mitre_ids=())
    packet = _make_packet(wl)
    raw = _valid_output(claims=[], narrative="Sample uses T9999 technique.")
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is False
    assert "T9999" in (outcome.failure_reason or "")


def test_grounded_mitre_in_narrative_passes():
    wl = _make_whitelist(mitre_ids=("T9999",), finding_ids=())
    packet = _make_packet(wl, findings=[])
    raw = _valid_output(claims=[], narrative="Sample uses T9999 technique.")
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is True


def test_ungrounded_url_in_claim_text_rejected():
    wl = _make_whitelist(iocs=())
    packet = _make_packet(wl)
    claim = _claim(text="Connects to http://malicious.example.com/cmd")
    raw = _valid_output(claims=[claim])
    outcome = extract_and_validate_claims(raw, packet)
    # claim should be dropped
    assert outcome.dropped_count >= 1


# ---------------------------------------------------------------------------
# Drop ratio threshold
# ---------------------------------------------------------------------------


def test_high_drop_ratio_fails():
    # 3 claims, all invalid → 100% drop > 50% threshold
    wl = _make_whitelist(finding_ids=("real-f",))
    packet = _make_packet(wl)
    bad_claims = [_claim(fids=("FAKE",)) for _ in range(3)]
    raw = _valid_output(claims=bad_claims)
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is False


def test_low_drop_ratio_passes():
    # 1 invalid out of 4 claims (25% drop, below 50% threshold)
    wl = _make_whitelist(finding_ids=("f1", "f2", "f3"))
    wl2 = GroundingWhitelist(
        finding_ids=frozenset(["f1", "f2", "f3"]),
        finding_sources={"f1": "static", "f2": "static", "f3": "static"},
        finding_bases={"f1": "observed", "f2": "observed", "f3": "observed"},
        finding_confidences={"f1": "medium", "f2": "medium", "f3": "medium"},
        mitre_ids=frozenset(),
        iocs=frozenset(),
        rule_ids=frozenset(),
        artifact_ids=frozenset(),
    )
    packet = _make_packet(wl2, findings=[
        {"finding_id": "f1", "description": "a"},
        {"finding_id": "f2", "description": "b"},
        {"finding_id": "f3", "description": "c"},
    ])
    good_claims = [
        _claim(text="Finding f1.", fids=("f1",)),
        _claim(text="Finding f2.", fids=("f2",)),
        _claim(text="Finding f3.", fids=("f3",)),
    ]
    bad_claims = [_claim(fids=("FAKE",))]
    raw = _valid_output(claims=good_claims + bad_claims)
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is True
    assert len(outcome.claims) == 3


# ---------------------------------------------------------------------------
# Confidence derivation
# ---------------------------------------------------------------------------


def test_claim_confidence_set_to_minimum_of_findings():
    wl = GroundingWhitelist(
        finding_ids=frozenset(["f-high", "f-low"]),
        finding_sources={"f-high": "static", "f-low": "static"},
        finding_bases={"f-high": "observed", "f-low": "observed"},
        finding_confidences={"f-high": "high", "f-low": "low"},
        mitre_ids=frozenset(),
        iocs=frozenset(),
        rule_ids=frozenset(),
        artifact_ids=frozenset(),
    )
    packet = _make_packet(wl, findings=[
        {"finding_id": "f-high", "description": "x"},
        {"finding_id": "f-low", "description": "y"},
    ])
    claim = _claim(text="Two findings.", fids=("f-high", "f-low"))
    raw = _valid_output(claims=[claim])
    outcome = extract_and_validate_claims(raw, packet)
    assert outcome.passed is True
    assert outcome.claims[0].confidence == "low"  # min(high, low)


# ---------------------------------------------------------------------------
# Code-fence stripping
# ---------------------------------------------------------------------------


def test_code_fence_stripped_before_parse():
    wl = _make_whitelist(finding_ids=())
    packet = _make_packet(wl, findings=[])
    inner = json.dumps({"claims": [], "narrative_summary": "ok"})
    wrapped = f"```json\n{inner}\n```"
    outcome = extract_and_validate_claims(wrapped, packet)
    assert outcome.passed is True
