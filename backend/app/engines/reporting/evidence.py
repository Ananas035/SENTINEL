"""Bounded evidence packet builder and grounding whitelist for the AI Reporting Engine.

Collects selected StaticResult and/or DynamicResult records without altering verdicts or
scores, extracts the deterministic grounding whitelist (finding IDs, MITRE IDs, IOCs, rules),
and constructs coverage statements and uncertainty notes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.schemas.report import (
    ReportCoverage,
    ReportSourceResults,
    SourceResultRef,
    VerdictSummary,
)

MAX_PROMPT_FINDINGS = 40
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class GroundingWhitelist:
    finding_ids: frozenset[str]
    finding_sources: dict[str, str]
    finding_bases: dict[str, str]
    finding_confidences: dict[str, str]
    mitre_ids: frozenset[str]
    iocs: frozenset[str]
    rule_ids: frozenset[str]
    artifact_ids: frozenset[str]


@dataclass
class EvidencePacket:
    analysis_id: str
    sample_id: str
    original_filename: str
    file_type: str
    source_results: ReportSourceResults
    coverage: ReportCoverage
    verdict_summary: VerdictSummary
    dynamic_verdict_reasons: list[str]
    findings: list[dict[str, Any]]
    prompt_findings: list[dict[str, Any]]
    static_raw: dict[str, Any]
    dynamic_raw: dict[str, Any]
    whitelist: GroundingWhitelist
    techniques_referenced: list[str]
    iocs_referenced: list[str]
    network_summary: dict[str, Any] | None
    coverage_statement: str
    uncertainty_notes: list[str] = field(default_factory=list)


def _priority_key(finding: dict[str, Any]) -> tuple:
    sev = int(finding.get("severity_contribution") or 0)
    effect = 1 if finding.get("verdict_effect") in ("malicious", "suspicious") else 0
    has_mitre = 1 if finding.get("mitre_technique") else 0
    conf = _CONF_RANK.get(str(finding.get("confidence", "low")).lower(), 0)
    return (effect, sev, has_mitre, conf, str(finding.get("finding_id", "")))


def _extract_iocs(finding: dict[str, Any]) -> list[str]:
    out: list[str] = []
    module = finding.get("module")
    for ev in finding.get("evidence") or []:
        etype = str(ev.get("type", "")).lower()
        val = str(ev.get("value", "")).strip()
        if not val:
            continue
        if etype in ("url", "domain", "ip", "ipv4") or (module == "strings" and etype == "string"):
            out.append(val)
    return out


def _build_coverage_and_notes(
    static_result: dict[str, Any] | None,
    dynamic_result: dict[str, Any] | None,
) -> tuple[str, list[str]]:
    parts: list[str] = []
    notes: list[str] = []

    if static_result and dynamic_result:
        parts.append("Static and dynamic results were both included for their respective recorded runs.")
    elif static_result:
        parts.append("Static analysis only; the sample was inspected without execution, so runtime behavior was not observed.")
    elif dynamic_result:
        parts.append("Dynamic analysis only; static format analyzers were not run.")

    if static_result:
        cov = static_result.get("coverage") or {}
        gaps = cov.get("gaps") or []
        scoring = static_result.get("scoring") or {}
        if cov.get("status") != "complete" or not cov.get("required_analyzers_complete"):
            parts.append(f"Static coverage is {cov.get('status', 'partial')}.")
            for g in gaps:
                notes.append(f"Static coverage gap: {g}")
        if scoring.get("score_status") == "provisional":
            notes.append("The static threat score is provisional because at least one required analyzer did not complete.")
        if str(scoring.get("config_version", "")).startswith("placeholder"):
            notes.append(f"Static scoring uses uncalibrated placeholder policy '{scoring.get('config_version')}'.")

    if dynamic_result:
        dcov = dynamic_result.get("coverage") or {}
        stop_reason = dynamic_result.get("stop_reason")
        if not dcov.get("required_gate_passed"):
            parts.append(f"Dynamic coverage gate did not pass (stop_reason={stop_reason or 'unknown'}).")
        for g in dcov.get("gaps") or []:
            if isinstance(g, dict):
                notes.append(f"Dynamic coverage gap ({g.get('name', 'source')}): {g.get('status', 'incomplete')}")
            else:
                notes.append(f"Dynamic coverage gap: {g}")
        for lim in dcov.get("limitations") or []:
            if isinstance(lim, dict):
                notes.append(f"{lim.get('name', 'Limitation')}: {lim.get('text', '')}".strip(": "))
            elif lim:
                notes.append(str(lim))

    return " ".join(parts) or "Analysis coverage details unavailable.", notes


def build_evidence_packet(
    *,
    analysis: dict[str, Any],
    static_result: dict[str, Any] | None = None,
    dynamic_result: dict[str, Any] | None = None,
) -> EvidencePacket:
    if static_result is None and dynamic_result is None:
        raise ValueError("At least one of static_result or dynamic_result is required to build a report")

    static_ref = (
        SourceResultRef(
            analysis_id=str(static_result["analysis_id"]),
            schema_version=str(static_result.get("schema_version", "4.1")),
            result_revision=int(static_result.get("result_revision", 1)),
        )
        if static_result
        else None
    )
    dynamic_ref = (
        SourceResultRef(
            analysis_id=str(dynamic_result["analysis_id"]),
            schema_version=str(dynamic_result.get("schema_version", "dynamic-0.1")),
            result_revision=int(dynamic_result.get("result_revision", 1)),
        )
        if dynamic_result
        else None
    )

    static_findings = [{**f, "source": "static"} for f in (static_result or {}).get("findings") or []]
    dynamic_findings = [{**f, "source": "dynamic"} for f in (dynamic_result or {}).get("findings") or []]
    all_findings = static_findings + dynamic_findings

    finding_ids: set[str] = set()
    finding_sources: dict[str, str] = {}
    finding_bases: dict[str, str] = {}
    finding_confidences: dict[str, str] = {}
    mitre_ids: set[str] = set()
    iocs: set[str] = set()
    rule_ids: set[str] = set()
    artifact_ids: set[str] = set()

    for f in all_findings:
        fid = str(f.get("finding_id", "")).strip()
        if not fid:
            continue
        finding_ids.add(fid)
        finding_sources[fid] = str(f.get("source", "static"))
        finding_bases[fid] = str(f.get("observed_or_inferred", "inferred"))
        finding_confidences[fid] = str(f.get("confidence", "low"))
        if f.get("mitre_technique"):
            mitre_ids.add(str(f["mitre_technique"]).strip())
        for ev in f.get("evidence") or []:
            etype = str(ev.get("type", "")).lower()
            val = str(ev.get("value", "")).strip()
            if not val:
                continue
            if etype == "attack_id":
                mitre_ids.add(val)
            elif etype in ("rule_name", "artifact_record"):
                rule_ids.add(val)
        for ioc in _extract_iocs(f):
            iocs.add(ioc)

    for art in (dynamic_result or {}).get("artifacts") or []:
        if isinstance(art, dict) and art.get("artifact_id"):
            artifact_ids.add(str(art["artifact_id"]))

    sorted_findings = sorted(all_findings, key=_priority_key, reverse=True)
    prompt_findings = sorted_findings[:MAX_PROMPT_FINDINGS]

    scoring = (static_result or {}).get("scoring") or {}
    verdict_summary = VerdictSummary(
        static_verdict=(static_result or {}).get("static_verdict"),
        static_threat_score=scoring.get("static_threat_score"),
        static_score_status=scoring.get("score_status"),
        dynamic_verdict=(dynamic_result or {}).get("dynamic_verdict"),
        dynamic_stop_reason=(dynamic_result or {}).get("stop_reason"),
        dynamic_processing_status=(dynamic_result or {}).get("processing_status"),
        dynamic_cleanup_status=(dynamic_result or {}).get("cleanup_status"),
    )

    net_summary = None
    if dynamic_result:
        net = dynamic_result.get("network_analysis") or {}
        net_summary = {
            "capture_status": "recorded" if net.get("capture_artifact_id") else "not_collected",
            "alerts_total": int(net.get("alerts_total", 0)),
            "process_attribution_available": bool(
                any(
                    (f.get("attribution") or {}).get("process_instance_id")
                    for f in dynamic_findings
                    if f.get("category") == "network"
                )
            ),
        }

    coverage_statement, uncertainty_notes = _build_coverage_and_notes(static_result, dynamic_result)
    if len(all_findings) > MAX_PROMPT_FINDINGS:
        uncertainty_notes.append(
            f"Prompt context was bounded to the top {MAX_PROMPT_FINDINGS} of {len(all_findings)} findings."
        )

    return EvidencePacket(
        analysis_id=str(analysis["analysis_id"]),
        sample_id=str(analysis["sample_id"]),
        original_filename=str(analysis.get("original_filename") or analysis["sample_id"][:12]),
        file_type=str(analysis.get("file_type") or "UNKNOWN"),
        source_results=ReportSourceResults(static=static_ref, dynamic=dynamic_ref),
        coverage=ReportCoverage(
            static_performed=static_result is not None,
            dynamic_performed=dynamic_result is not None,
        ),
        verdict_summary=verdict_summary,
        dynamic_verdict_reasons=list((dynamic_result or {}).get("verdict_reasons") or []),
        findings=all_findings,
        prompt_findings=prompt_findings,
        static_raw=(static_result or {}).get("raw") or {},
        dynamic_raw={
            "environment": (dynamic_result or {}).get("environment"),
            "steps": (dynamic_result or {}).get("steps") or [],
            "coverage": (dynamic_result or {}).get("coverage") or {},
        }
        if dynamic_result
        else {},
        whitelist=GroundingWhitelist(
            finding_ids=frozenset(finding_ids),
            finding_sources=finding_sources,
            finding_bases=finding_bases,
            finding_confidences=finding_confidences,
            mitre_ids=frozenset(mitre_ids),
            iocs=frozenset(iocs),
            rule_ids=frozenset(rule_ids),
            artifact_ids=frozenset(artifact_ids),
        ),
        techniques_referenced=sorted(mitre_ids),
        iocs_referenced=sorted(iocs)[:50],
        network_summary=net_summary,
        coverage_statement=coverage_statement,
        uncertainty_notes=uncertainty_notes,
    )
