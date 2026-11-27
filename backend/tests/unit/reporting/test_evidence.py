"""Unit tests for app.engines.reporting.evidence (EvidencePacket builder)."""

from __future__ import annotations

import pytest

from app.engines.reporting.evidence import (
    MAX_PROMPT_FINDINGS,
    EvidencePacket,
    GroundingWhitelist,
    build_evidence_packet,
)


# ---------------------------------------------------------------------------
# Minimal fixtures
# ---------------------------------------------------------------------------

ANALYSIS = {
    "analysis_id": "a1",
    "sample_id": "s1",
    "original_filename": "sample.exe",
    "file_type": "PE32",
}

FINDING_STATIC = {
    "finding_id": "f-static-1",
    "description": "High-entropy section detected",
    "module": "entropy",
    "source": "static",
    "observed_or_inferred": "observed",
    "confidence": "high",
    "severity": "high",
    "severity_contribution": 20,
    "verdict_effect": "suspicious",
    "mitre_technique": "T1027",
    "evidence": [{"type": "url", "value": "http://evil.example.com/payload"}],
}

FINDING_DYNAMIC = {
    "finding_id": "f-dyn-1",
    "description": "Network connection to external host",
    "module": "network",
    "source": "dynamic",
    "observed_or_inferred": "observed",
    "confidence": "medium",
    "severity_contribution": 15,
    "verdict_effect": "malicious",
    "evidence": [],
}

STATIC_RESULT = {
    "analysis_id": "a1",
    "schema_version": "4.1",
    "result_revision": 1,
    "static_verdict": "suspicious",
    "findings": [FINDING_STATIC],
    "coverage": {"status": "complete", "required_analyzers_complete": True, "gaps": []},
    "scoring": {
        "static_threat_score": 42,
        "score_status": "final",
        "config_version": "v1.0",
    },
    "raw": {
        "pe_structure": {
            "pe_format": "PE32",
            "is_dll": False,
            "machine": "I386",
            "section_count": 5,
            "file_entropy": 6.8,
        },
        "authenticode": {"state": "signed_valid", "signer_subject": "ACME Corp"},
    },
}

DYNAMIC_RESULT = {
    "analysis_id": "a1",
    "schema_version": "dynamic-0.1",
    "result_revision": 1,
    "dynamic_verdict": "suspicious",
    "stop_reason": "timeout",
    "processing_status": "complete",
    "cleanup_status": "clean",
    "findings": [FINDING_DYNAMIC],
    "verdict_reasons": ["network activity"],
    "coverage": {"required_gate_passed": True, "gaps": [], "limitations": []},
    "network_analysis": {
        "capture_artifact_id": "pcap-1",
        "alerts_total": 3,
    },
    "artifacts": [{"artifact_id": "art-1"}],
    "process_tree": {"nodes": [], "edges": []},
    "environment": {"vm_name": "win10-baseline"},
}


# ---------------------------------------------------------------------------
# Error cases
# ---------------------------------------------------------------------------


def test_build_evidence_packet_requires_at_least_one_result():
    with pytest.raises(ValueError, match="At least one"):
        build_evidence_packet(analysis=ANALYSIS)


# ---------------------------------------------------------------------------
# Static-only packet
# ---------------------------------------------------------------------------


def test_static_only_packet_basic_shape():
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=STATIC_RESULT)
    assert isinstance(packet, EvidencePacket)
    assert packet.analysis_id == "a1"
    assert packet.sample_id == "s1"
    assert packet.original_filename == "sample.exe"
    assert packet.file_type == "PE32"
    assert packet.coverage.static_performed is True
    assert packet.coverage.dynamic_performed is False


def test_static_only_whitelist():
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=STATIC_RESULT)
    wl = packet.whitelist
    assert isinstance(wl, GroundingWhitelist)
    assert "f-static-1" in wl.finding_ids
    assert wl.finding_sources["f-static-1"] == "static"
    assert wl.finding_bases["f-static-1"] == "observed"
    assert wl.finding_confidences["f-static-1"] == "high"
    assert "T1027" in wl.mitre_ids
    assert "http://evil.example.com/payload" in wl.iocs


def test_static_only_verdict_summary():
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=STATIC_RESULT)
    vs = packet.verdict_summary
    assert vs.static_verdict == "suspicious"
    assert vs.static_threat_score == 42
    assert vs.static_score_status == "final"
    assert vs.dynamic_verdict is None


def test_static_only_coverage_statement_mentions_static():
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=STATIC_RESULT)
    assert "static" in packet.coverage_statement.lower()
    assert "dynamic" not in packet.coverage_statement.lower()


# ---------------------------------------------------------------------------
# Dynamic-only packet
# ---------------------------------------------------------------------------


def test_dynamic_only_packet():
    packet = build_evidence_packet(analysis=ANALYSIS, dynamic_result=DYNAMIC_RESULT)
    assert packet.coverage.static_performed is False
    assert packet.coverage.dynamic_performed is True
    wl = packet.whitelist
    assert "f-dyn-1" in wl.finding_ids
    assert wl.finding_sources["f-dyn-1"] == "dynamic"
    assert packet.network_summary is not None
    assert packet.network_summary["capture_status"] == "recorded"
    assert packet.network_summary["alerts_total"] == 3


# ---------------------------------------------------------------------------
# Combined packet
# ---------------------------------------------------------------------------


def test_combined_packet_has_both_findings():
    packet = build_evidence_packet(
        analysis=ANALYSIS,
        static_result=STATIC_RESULT,
        dynamic_result=DYNAMIC_RESULT,
    )
    assert packet.coverage.static_performed is True
    assert packet.coverage.dynamic_performed is True
    fids = packet.whitelist.finding_ids
    assert "f-static-1" in fids
    assert "f-dyn-1" in fids
    # source isolation
    assert packet.whitelist.finding_sources["f-static-1"] == "static"
    assert packet.whitelist.finding_sources["f-dyn-1"] == "dynamic"


def test_combined_coverage_statement_mentions_both():
    packet = build_evidence_packet(
        analysis=ANALYSIS,
        static_result=STATIC_RESULT,
        dynamic_result=DYNAMIC_RESULT,
    )
    stmt = packet.coverage_statement.lower()
    assert "static" in stmt
    assert "dynamic" in stmt


# ---------------------------------------------------------------------------
# Prompt cap
# ---------------------------------------------------------------------------


def _make_findings(n: int) -> list[dict]:
    return [
        {
            "finding_id": f"f-{i}",
            "description": f"Finding {i}",
            "module": "entropy",
            "source": "static",
            "observed_or_inferred": "observed",
            "confidence": "low",
            "severity_contribution": i,
            "verdict_effect": "suspicious" if i % 2 == 0 else "informational",
            "evidence": [],
        }
        for i in range(n)
    ]


def test_prompt_findings_capped():
    many = _make_findings(MAX_PROMPT_FINDINGS + 10)
    large_static = {**STATIC_RESULT, "findings": many}
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=large_static)
    assert len(packet.prompt_findings) == MAX_PROMPT_FINDINGS
    assert len(packet.findings) == MAX_PROMPT_FINDINGS + 10
    # Uncertainty note should mention the cap
    assert any("bounded" in note.lower() or str(MAX_PROMPT_FINDINGS) in note for note in packet.uncertainty_notes)


# ---------------------------------------------------------------------------
# IOC extraction
# ---------------------------------------------------------------------------


def test_ioc_extraction_domain_and_ip():
    finding = {
        "finding_id": "f-net",
        "description": "Network IOC",
        "module": "strings",
        "source": "static",
        "observed_or_inferred": "observed",
        "confidence": "medium",
        "severity_contribution": 5,
        "verdict_effect": "informational",
        "evidence": [
            {"type": "domain", "value": "malware.example.net"},
            {"type": "ipv4", "value": "192.168.1.1"},
        ],
    }
    static = {**STATIC_RESULT, "findings": [finding]}
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=static)
    assert "malware.example.net" in packet.whitelist.iocs
    assert "192.168.1.1" in packet.whitelist.iocs


# ---------------------------------------------------------------------------
# Priority sorting (highest severity appears first)
# ---------------------------------------------------------------------------


def test_findings_sorted_by_priority():
    findings = [
        {**FINDING_STATIC, "finding_id": "f-low", "severity_contribution": 1, "verdict_effect": "informational", "mitre_technique": None},
        {**FINDING_STATIC, "finding_id": "f-high", "severity_contribution": 50, "verdict_effect": "malicious"},
    ]
    static = {**STATIC_RESULT, "findings": findings}
    packet = build_evidence_packet(analysis=ANALYSIS, static_result=static)
    # prompt_findings are sorted descending; highest severity first
    assert packet.prompt_findings[0]["finding_id"] == "f-high"


# ---------------------------------------------------------------------------
# Artifact IDs from dynamic result
# ---------------------------------------------------------------------------


def test_artifact_ids_in_whitelist():
    packet = build_evidence_packet(analysis=ANALYSIS, dynamic_result=DYNAMIC_RESULT)
    assert "art-1" in packet.whitelist.artifact_ids
