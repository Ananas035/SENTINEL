"""Deterministic, versioned advisory recommendation catalog and selector.

Recommendations are chosen exclusively by rule predicates over recorded findings and
coverage—never invented or re-prioritized by an LLM. Every emitted action is advisory
(`review_status='proposed'`, `execution_status='not_executed'`).
"""

from __future__ import annotations

from typing import Any

from app.engines.reporting.evidence import EvidencePacket
from app.schemas.report import Recommendation

RECOMMENDATION_POLICY_VERSION = "recommendations-v1"


def _make_rec(
    *,
    idx: int,
    action_id: str,
    title: str,
    category: str,
    priority: str,
    source: str,
    finding_ids: list[str],
    description: str,
    prerequisites: list[str],
) -> Recommendation:
    return Recommendation(
        recommendation_id=f"rec-{idx}-{action_id}",
        catalog_action_id=action_id,
        catalog_revision=1,
        title=title,
        category=category,  # type: ignore[arg-type]
        priority=priority,  # type: ignore[arg-type]
        source=source,  # type: ignore[arg-type]
        supporting_finding_ids=finding_ids,
        canonical_description=description,
        prerequisites=prerequisites,
        d3fend_mapping=None,
        requires_human_review=True,
    )


def select_recommendations(
    packet: EvidencePacket,
    static_result: dict[str, Any] | None,
    dynamic_result: dict[str, Any] | None,
) -> list[Recommendation]:
    """Deterministically select advisory actions grounded in recorded findings and coverage."""
    recs: list[Recommendation] = []
    static_findings = [f for f in packet.findings if f.get("source") == "static"]
    dynamic_findings = [f for f in packet.findings if f.get("source") == "dynamic"]

    def add(action_id: str, title: str, category: str, priority: str, source: str, fids: list[str], desc: str, prereqs: list[str]) -> None:
        recs.append(
            _make_rec(
                idx=len(recs) + 1,
                action_id=action_id,
                title=title,
                category=category,
                priority=priority,
                source=source,
                finding_ids=fids[:20],
                description=desc,
                prerequisites=prereqs,
            )
        )

    if static_result:
        cov = static_result.get("coverage") or {}
        if not cov.get("required_analyzers_complete"):
            add(
                "resolve_incomplete_static_coverage",
                "Resolve incomplete static analyzer coverage",
                "investigate",
                "high",
                "static",
                [],
                "At least one required static analyzer did not complete cleanly. Re-verify tool availability or re-run before relying on a negative result.",
                ["Inspect analyzer ledger gaps and verify external tool paths"],
            )

        yara_ids = [f["finding_id"] for f in static_findings if f.get("module") == "yara"]
        if yara_ids:
            add(
                "review_yara_signature_matches",
                "Inspect matched YARA rules and offsets",
                "investigate",
                "high",
                "static",
                yara_ids,
                "Review the matched YARA rule definitions, namespaces, and byte offsets to confirm whether the match is specific to malware or shared library code.",
                ["Check rule specificity and match context before quarantining"],
            )

        imp_ids = [f["finding_id"] for f in static_findings if f.get("module") == "import_analysis"]
        if imp_ids:
            add(
                "review_watchlist_api_imports",
                "Verify usage context of flagged API imports",
                "investigate",
                "review",
                "static",
                imp_ids,
                "Static imports matched APIs frequently used for injection, persistence, or network transfer. Confirm call sites or observe behavior in an isolated sandbox.",
                ["Correlate imported APIs with capabilities or dynamic behavior"],
            )

        pack_ids = [f["finding_id"] for f in static_findings if f.get("evidence_group") == "packing"]
        if pack_ids:
            add(
                "verify_packing_or_compressed_sections",
                "Inspect high-entropy or packed sections",
                "investigate",
                "review",
                "static",
                pack_ids,
                "High entropy or packer indications can conceal payloads or reflect legitimate compressed installer resources. Inspect resources/overlay or run dynamic analysis.",
                ["Distinguish compressed installers/resources from custom packers"],
            )

        ioc_ids = [f["finding_id"] for f in static_findings if f.get("module") == "strings"]
        if ioc_ids:
            add(
                "verify_extracted_network_iocs",
                "Verify extracted URLs and IP addresses before blocking",
                "investigate",
                "review",
                "static",
                ioc_ids,
                "Review extracted strings and network indicators for benign CDN/vendor endpoints or version-string false positives prior to perimeter blocking.",
                ["Validate domain/IP ownership and relevance in environment logs"],
            )

        auth_bad = [
            f["finding_id"]
            for f in static_findings
            if f.get("module") == "authenticode"
            and any(e.get("value") in ("signed_invalid_chain", "signed_expired", "verification_error") for e in (f.get("evidence") or []))
        ]
        if auth_bad:
            add(
                "verify_authenticode_chain",
                "Verify Authenticode signature and certificate chain",
                "investigate",
                "review",
                "static",
                auth_bad,
                "The binary's Authenticode signature failed chain/digest verification or has an expired certificate. Confirm whether tampering or an offline root store caused the error.",
                ["Check certificate chain against enterprise trust policy"],
            )

        capa_attack_ids = [f["finding_id"] for f in static_findings if f.get("module") == "capa" and f.get("mitre_technique")]
        if capa_attack_ids:
            add(
                "review_capa_mapped_capabilities",
                "Review ATT&CK-mapped static capabilities",
                "investigate",
                "low",
                "static",
                capa_attack_ids,
                "Confirm whether the static capabilities identified by capa align with expected software functionality or require behavioral execution in the sandbox.",
                ["Compare capabilities against expected publisher purpose"],
            )

        if static_result.get("static_verdict") in ("suspicious", "malicious_leaning"):
            top_ids = [f["finding_id"] for f in static_findings if (f.get("severity_contribution") or 0) > 0][:10]
            add(
                "contain_pending_analyst_review",
                "Isolate sample for further review before execution on production hosts",
                "contain",
                "high",
                "static",
                top_ids,
                "Keep the sample confined to isolated analysis environments until an analyst verifies the flagged static indicators or executes it inside the sandbox.",
                ["Confirm indicators are not false positives on legitimate signed software"],
            )

    if dynamic_result:
        dcov = dynamic_result.get("coverage") or {}
        if dynamic_result.get("dynamic_verdict") == "inconclusive" or not dcov.get("required_gate_passed"):
            add(
                "complete_dynamic_execution_coverage",
                "Execute sample with telemetry capture to resolve inconclusive run",
                "investigate",
                "review",
                "dynamic",
                [],
                "The dynamic coverage gate did not pass (or the sample was only staged). Complete execution and host/network telemetry collection before drawing behavioral conclusions.",
                ["Ensure Sysmon/PCAP capture and execution window complete cleanly"],
            )
        if dynamic_findings:
            dyn_ids = [f["finding_id"] for f in dynamic_findings[:10]]
            add(
                "review_dynamic_behavioral_findings",
                "Audit observed host and network detections from sandbox session",
                "investigate",
                "high",
                "dynamic",
                dyn_ids,
                "Review the recorded sandbox process lineage and session-scoped network alerts before initiating host or perimeter containment.",
                ["Verify process attribution and simulated vs real destination context"],
            )

    return recs
