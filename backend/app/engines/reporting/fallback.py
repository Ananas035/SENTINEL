"""Deterministic template fallback for report narrative and grounded claims.

Used whenever `LLM_ENABLED=false`, the local LLM is unreachable, or LLM output fails
claim validation after retries. Produces zero unvalidated assertions.
"""

from __future__ import annotations

from app.engines.reporting.evidence import EvidencePacket
from app.schemas.report import Claim


def build_deterministic_report_content(packet: EvidencePacket) -> tuple[list[Claim], str]:
    """Return (claims, narrative_summary) built directly from recorded evidence."""
    claims: list[Claim] = []
    for f in packet.prompt_findings[:25]:
        fid = str(f.get("finding_id", "")).strip()
        desc = str(f.get("description", "")).strip()
        if not fid or not desc:
            continue
        basis = f.get("observed_or_inferred")
        conf = f.get("confidence")
        source = f.get("source")
        claims.append(
            Claim(
                text=desc,
                claim_type="observed" if basis == "observed" else "inferred",
                source="dynamic" if source == "dynamic" else "static",
                evidence_finding_ids=[fid],
                confidence=conf if conf in ("low", "medium", "high") else "low",
            )
        )

    lines: list[str] = []
    vs = packet.verdict_summary

    if packet.coverage.static_performed:
        score_txt = (
            f"with a Static Threat Score of {vs.static_threat_score}/100 ({vs.static_score_status})"
            if vs.static_threat_score is not None
            else "(score not computed)"
        )
        lines.append(
            f"Static analysis of '{packet.original_filename}' ({packet.file_type}) completed with verdict "
            f"'{vs.static_verdict}' {score_txt}."
        )
        pe = packet.static_raw.get("pe_structure") or {}
        if pe:
            ent = pe.get("file_entropy")
            ent_txt = f", file entropy {ent:.2f}/8.00" if isinstance(ent, (int, float)) else ""
            lines.append(
                f"PE inspection identified {pe.get('pe_format', 'PE')} ({'DLL' if pe.get('is_dll') else 'EXE'}, "
                f"{pe.get('machine', 'unknown arch')}, {pe.get('section_count', 0)} sections{ent_txt})."
            )
        auth = packet.static_raw.get("authenticode") or {}
        if auth.get("state"):
            signer = f" ({auth['signer_subject']})" if auth.get("signer_subject") else ""
            lines.append(f"Authenticode status: {auth['state']}{signer}.")

    if packet.coverage.dynamic_performed:
        lines.append(
            f"Dynamic analysis recorded verdict '{vs.dynamic_verdict}' "
            f"(stop reason: {vs.dynamic_stop_reason}, cleanup: {vs.dynamic_cleanup_status})."
        )
        if packet.dynamic_verdict_reasons:
            lines.append("Dynamic verdict reasons: " + "; ".join(packet.dynamic_verdict_reasons))

    if claims:
        top_highlights = "; ".join(c.text for c in claims[:5])
        lines.append(f"Key recorded findings ({len(packet.findings)} total): {top_highlights}")
    else:
        lines.append("No risk or metadata findings were recorded by the executed analyzers.")

    lines.append(packet.coverage_statement)
    return claims, "\n\n".join(lines)
