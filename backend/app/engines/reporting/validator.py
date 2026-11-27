"""Deterministic claim extraction and evidence-grounding validation.

Checks every LLM claim against the EvidencePacket's GroundingWhitelist:
  - valid JSON shape with `claims` and `narrative_summary`
  - every cited `finding_id` exists and matches `claim.source`
  - `observed` claims do not cite `inferred` findings
  - MITRE technique IDs and URL/IP IOC tokens in text exist in `grounding_whitelist`
  - claim confidence is conservatively assigned in code (minimum of cited findings)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.engines.reporting.evidence import EvidencePacket
from app.schemas.report import Claim

_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>\\^`{|}]+", re.I)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOMAIN_RE = re.compile(r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?\b")
_FILE_SUFFIXES = {
    "7z", "bin", "dat", "dll", "doc", "docx", "drv", "elf", "exe", "evtx", "json",
    "log", "ocx", "pdf", "pcap", "ppt", "pptx", "rar", "so", "sys", "txt", "xls",
    "xlsx", "xml", "zip",
}
_CONF_ORDER = {"low": 0, "medium": 1, "high": 2}
_CONF_NAMES = {0: "low", 1: "medium", 2: "high"}


@dataclass
class ValidationOutcome:
    passed: bool
    claims: list[Claim]
    narrative_summary: str
    dropped_count: int
    failure_reason: str | None = None


def _strip_code_fence(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()
    return text


def _ungrounded_citations(text: str, packet: EvidencePacket) -> list[str]:
    bad: list[str] = []
    grounded_iocs = {ioc.casefold().rstrip(".") for ioc in packet.whitelist.iocs}
    grounded_hosts = set(grounded_iocs)
    for ioc in packet.whitelist.iocs:
        if ioc.lower().startswith(("http://", "https://")):
            host = urlsplit(ioc).hostname
            if host:
                grounded_hosts.add(host.casefold().rstrip("."))

    for tid in _MITRE_RE.findall(text):
        if tid not in packet.whitelist.mitre_ids:
            bad.append(f"ungrounded MITRE ID '{tid}'")
    for url in _URL_RE.findall(text):
        cleaned = url.rstrip(".,;:)")
        if cleaned not in packet.whitelist.iocs and url not in packet.whitelist.iocs:
            bad.append(f"ungrounded URL '{cleaned}'")
    for ip in _IPV4_RE.findall(text):
        if ip.casefold() not in grounded_hosts:
            bad.append(f"ungrounded IPv4 '{ip}'")
    text_without_urls = _URL_RE.sub(" ", text)
    for domain in _DOMAIN_RE.findall(text_without_urls):
        normalized = domain.casefold().rstrip(".")
        if normalized.rsplit(".", 1)[-1] in _FILE_SUFFIXES:
            continue
        if normalized not in grounded_hosts:
            bad.append(f"ungrounded domain '{normalized}'")
    return bad


def extract_and_validate_claims(
    raw_output: str,
    packet: EvidencePacket,
    *,
    max_rejection_ratio: float = 0.5,
) -> ValidationOutcome:
    """Parse raw LLM JSON and validate every claim and citation against `packet.whitelist`."""
    try:
        parsed = json.loads(_strip_code_fence(raw_output))
    except json.JSONDecodeError as exc:
        return ValidationOutcome(False, [], "", 0, f"LLM output is not valid JSON: {exc}")

    if not isinstance(parsed, dict):
        return ValidationOutcome(False, [], "", 0, "LLM output must be a JSON object")

    raw_claims = parsed.get("claims")
    narrative = parsed.get("narrative_summary")
    if not isinstance(raw_claims, list) or not isinstance(narrative, str) or not narrative.strip():
        return ValidationOutcome(False, [], "", 0, "LLM output must include 'claims' list and non-empty 'narrative_summary'")

    narrative_bad = _ungrounded_citations(narrative, packet)
    if narrative_bad:
        return ValidationOutcome(False, [], "", len(raw_claims), "; ".join(narrative_bad[:5]))

    valid_claims: list[Claim] = []
    reasons: list[str] = []
    dropped = 0
    wl = packet.whitelist

    for idx, item in enumerate(raw_claims):
        if not isinstance(item, dict):
            dropped += 1
            reasons.append(f"claim[{idx}] is not an object")
            continue
        text = str(item.get("text", "")).strip()
        claim_type = item.get("claim_type")
        source = item.get("source")
        fids = item.get("evidence_finding_ids")
        if not text or claim_type not in ("observed", "inferred") or source not in ("static", "dynamic"):
            dropped += 1
            reasons.append(f"claim[{idx}] missing required fields")
            continue
        if not isinstance(fids, list) or not fids:
            dropped += 1
            reasons.append(f"claim[{idx}] has empty evidence_finding_ids")
            continue

        fid_strs = [str(fid).strip() for fid in fids if str(fid).strip()]
        missing = [fid for fid in fid_strs if fid not in wl.finding_ids]
        if missing:
            dropped += 1
            reasons.append(f"claim[{idx}] cites nonexistent finding_id(s): {missing[:3]}")
            continue

        wrong_source = [fid for fid in fid_strs if wl.finding_sources.get(fid) != source]
        if wrong_source:
            dropped += 1
            reasons.append(f"claim[{idx}] source mismatch for finding_id(s): {wrong_source[:3]}")
            continue

        if claim_type == "observed":
            inferred_refs = [fid for fid in fid_strs if wl.finding_bases.get(fid) != "observed"]
            if inferred_refs:
                dropped += 1
                reasons.append(f"claim[{idx}] declared 'observed' but cites inferred finding(s): {inferred_refs[:3]}")
                continue

        text_bad = _ungrounded_citations(text, packet)
        if text_bad:
            dropped += 1
            reasons.append(f"claim[{idx}] {', '.join(text_bad[:3])}")
            continue

        min_conf_rank = min(_CONF_ORDER.get(wl.finding_confidences.get(fid, "low"), 0) for fid in fid_strs)
        valid_claims.append(
            Claim(
                text=text,
                claim_type=claim_type,
                source=source,
                evidence_finding_ids=fid_strs,
                confidence=_CONF_NAMES[min_conf_rank],  # type: ignore[arg-type]
            )
        )

    total = len(raw_claims)
    if total > 0 and (dropped / total) > max_rejection_ratio:
        return ValidationOutcome(
            False,
            valid_claims,
            narrative.strip(),
            dropped,
            f"{dropped}/{total} claims failed validation: {'; '.join(reasons[:3])}",
        )
    if packet.findings and not valid_claims:
        return ValidationOutcome(
            False,
            [],
            narrative.strip(),
            dropped,
            f"no valid claims extracted despite {len(packet.findings)} findings ({'; '.join(reasons[:3])})",
        )

    return ValidationOutcome(True, valid_claims, narrative.strip(), dropped)
