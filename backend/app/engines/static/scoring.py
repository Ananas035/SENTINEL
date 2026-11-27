"""The only scoring computation in the static engine: policy loading, scorer and verdict rules.

Three parts live here:
  1. ScoringPolicy / load_policy(): a versioned JSON file (engines/static/config/<version>.json)
     holding confidence factors, per-module weights, caps and verdict thresholds. Nothing about
     weighting is hardcoded in code, so a new calibrated policy is just a new version file.
  2. compute_score(): a pure function. The same findings and the same policy always give the
     same score. For each finding: severity x confidence factor x module weight.
  3. decide(): turns the score into a verdict tier and decides whether it is final or
     provisional.

Overlap control (so one thing found by several tools is not counted several times):
  findings share one cap by evidence_group if they have one (for example "packing"), else by
  MITRE technique, else (untagged) by module. Only the capped amount is added to the score.

Polarity: findings marked higher_is_safer (for example a valid signature) are mitigation. They
are capped and subtracted, never added with the risk sign. Non-static findings are rejected.

Verdict rules: benign_leaning, suspicious, malicious_leaning by threshold. If the file could not
be parsed there is no score and the verdict is insufficient_evidence. If a required analyzer did
not complete, the score is provisional and a benign outcome is replaced by insufficient_evidence.

Called by: engines/static/engine.py. Known gap: the shipped policy "placeholder-v0" is a
placeholder, not calibrated against a labeled dataset yet; its weights and thresholds are only
a starting point.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.schemas.static import Finding, Polarity


class Thresholds(BaseModel):
    suspicious: float
    malicious_leaning: float


class ScoringPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    label: str
    score_max: int = Field(default=100, gt=0)
    confidence_factor: dict[str, float]
    module_weight: dict[str, float] = Field(default_factory=dict)
    default_module_weight: float = 1.0
    group_caps: dict[str, float] = Field(default_factory=dict)
    technique_cap: float
    untagged_module_cap: float
    mitigation_cap: float
    thresholds: Thresholds

    @model_validator(mode="after")
    def _check(self) -> "ScoringPolicy":
        if set(self.confidence_factor) != {"low", "medium", "high"}:
            raise ValueError("confidence_factor must define low, medium and high")
        if not self.thresholds.suspicious < self.thresholds.malicious_leaning:
            raise ValueError("thresholds must satisfy suspicious < malicious_leaning")
        return self

    @property
    def is_placeholder(self) -> bool:
        return self.version.startswith("placeholder")


def load_policy(config_dir: Path, version: str) -> ScoringPolicy:
    path = config_dir / f"{version}.json"
    if not path.is_file():
        raise FileNotFoundError(f"scoring config '{version}' not found at {path}")
    policy = ScoringPolicy.model_validate(json.loads(path.read_text(encoding="utf-8")))
    if policy.version != version:
        raise ValueError(f"config file declares version '{policy.version}', expected '{version}'")
    return policy


@dataclass
class ScoreResult:
    score: int
    risk_raw: float
    mitigation: float
    breakdown: list[dict] = field(default_factory=list)


def _weighted(f: Finding, policy: ScoringPolicy) -> float:
    w = policy.module_weight.get(f.module, policy.default_module_weight)
    return f.severity_contribution * policy.confidence_factor[f.confidence] * w


def _group_key(f: Finding) -> tuple[str, str]:
    if f.evidence_group:
        return ("group", f.evidence_group)
    if f.mitre_technique:
        return ("technique", f.mitre_technique)
    return ("module", f.module)


def _cap(kind: str, name: str, policy: ScoringPolicy) -> float:
    if kind == "group":
        return policy.group_caps.get(name, policy.technique_cap)
    if kind == "technique":
        return policy.technique_cap
    return policy.untagged_module_cap


def compute_score(findings: Iterable[Finding], policy: ScoringPolicy) -> ScoreResult:
    risk_groups: dict[tuple[str, str], list[Finding]] = {}
    safe_total = 0.0
    safe_ids: list[str] = []
    for f in findings:
        if f.source != "static":
            raise ValueError(f"static scorer rejects non-static finding (source={f.source!r})")
        if f.polarity == Polarity.higher_is_safer:
            safe_total += _weighted(f, policy)
            safe_ids.append(f.finding_id)
        else:
            risk_groups.setdefault(_group_key(f), []).append(f)

    breakdown: list[dict] = []
    risk_total = 0.0
    for key in sorted(risk_groups):
        members = risk_groups[key]
        raw = sum(_weighted(f, policy) for f in members)
        if raw <= 0:
            continue
        capped = min(raw, _cap(*key, policy))
        risk_total += capped
        breakdown.append(
            {
                "group": f"{key[0]}:{key[1]}",
                "raw": round(raw, 2),
                "counted": round(capped, 2),
                "findings": sorted(f.finding_id for f in members),
            }
        )

    mitigation = min(safe_total, policy.mitigation_cap)
    if mitigation > 0:
        breakdown.append(
            {
                "group": "mitigation",
                "raw": round(safe_total, 2),
                "counted": -round(mitigation, 2),
                "findings": sorted(safe_ids),
            }
        )
    score = max(0, min(policy.score_max, math.floor(risk_total - mitigation + 0.5)))
    return ScoreResult(score=score, risk_raw=risk_total, mitigation=mitigation, breakdown=breakdown)


BENIGN = "benign_leaning"
SUSPICIOUS = "suspicious"
MALICIOUS = "malicious_leaning"
INSUFFICIENT = "insufficient_evidence"


@dataclass(frozen=True)
class Verdict:
    verdict: str
    score_status: str  # final | provisional | not_computed
    notes: tuple[str, ...] = ()


def tier_for(score: int, policy: ScoringPolicy) -> str:
    if score >= policy.thresholds.malicious_leaning:
        return MALICIOUS
    if score >= policy.thresholds.suspicious:
        return SUSPICIOUS
    return BENIGN


def decide(score: int | None, *, parse_ok: bool, required_complete: bool, policy: ScoringPolicy) -> Verdict:
    if not parse_ok or score is None:
        return Verdict(INSUFFICIENT, "not_computed", ("the file could not be parsed; no score computed",))
    candidate = tier_for(score, policy)
    if required_complete:
        return Verdict(candidate, "final")
    notes = ["a required analyzer did not complete; the score is provisional"]
    if candidate == BENIGN:
        notes.append("a benign-leaning outcome is not allowed without complete required coverage")
        return Verdict(INSUFFICIENT, "provisional", tuple(notes))
    return Verdict(candidate, "provisional", tuple(notes))
