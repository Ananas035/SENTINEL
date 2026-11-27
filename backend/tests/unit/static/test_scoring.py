"""Tests the static scorer and the verdict rules.

The scorer is a pure function, so these tests use hand-made Finding objects and the real
placeholder-v0 policy file. Covered:
  - Determinism: the same findings in any order give the same score.
  - Confidence: a low-confidence finding adds less than a high-confidence one.
  - Polarity: a "higher_is_safer" finding only lowers the score, never raises it, and the
    reduction is capped.
  - Overlap caps: packing signals do not stack, one MITRE technique counts once, and untagged
    findings are capped per module. The score is clamped to the maximum.
  - Source: a non-static finding is rejected by the scorer.
  - Verdicts: tier thresholds; "benign_leaning" is blocked when required coverage is
    incomplete; a suspicious or malicious result is kept but marked provisional; an
    unparseable file is insufficient_evidence with no score.
  - An unknown policy version fails loudly.
Limit: the policy weights and thresholds are uncalibrated placeholders.
"""

import pytest

from app.core.config import StaticSettings
from app.engines.static.scoring import (
    BENIGN,
    INSUFFICIENT,
    MALICIOUS,
    SUSPICIOUS,
    compute_score,
    decide,
    load_policy,
)
from app.schemas.static import Evidence, Finding

POLICY = load_policy(StaticSettings().scoring_config_dir, "placeholder-v0")


def F(sev, conf="high", module="m", polarity="higher_is_riskier", group=None, mitre=None, **kw):
    return Finding(file_type="pe", module=module, category="anomaly", description="d",
                   evidence=[Evidence(type="t", value="v")], confidence=conf,
                   observed_or_inferred="observed", severity_contribution=sev,
                   polarity=polarity, evidence_group=group, mitre_technique=mitre, **kw)


def test_deterministic():
    fs = [F(20, module="a"), F(15, "low", module="b"), F(10, "medium", module="c")]
    assert compute_score(fs, POLICY).score == compute_score(list(reversed(fs)), POLICY).score


def test_confidence_discount():
    assert compute_score([F(20, "high")], POLICY).score > compute_score([F(20, "low")], POLICY).score


def test_polarity_reduces_score_never_adds():
    risky = [F(30, module="a")]
    base = compute_score(risky, POLICY).score
    with_safe = compute_score(risky + [F(10, "medium", module="sig", polarity="higher_is_safer")], POLICY).score
    assert with_safe < base
    assert compute_score([F(10, module="sig", polarity="higher_is_safer")], POLICY).score == 0


def test_mitigation_is_capped():
    safe = [F(100, module=f"s{i}", polarity="higher_is_safer") for i in range(5)]
    risky = [F(30, module="a"), F(30, module="b")]  # separate modules: 60 uncapped
    assert compute_score(risky + safe, POLICY).score == 60 - POLICY.mitigation_cap


def test_packing_signals_do_not_stack():
    packing = [F(30, group="packing", module="die"), F(15, "low", group="packing", module="entropy"),
               F(10, "low", group="packing", module="die")]
    assert compute_score(packing, POLICY).score == POLICY.group_caps["packing"]


def test_same_technique_capped_once():
    fs = [F(30, mitre="T1055", module="yara"), F(30, mitre="T1055", module="capa")]
    assert compute_score(fs, POLICY).score == POLICY.technique_cap


def test_untagged_findings_capped_per_module():
    fs = [F(30, module="strings") for _ in range(5)]
    assert compute_score(fs, POLICY).score == POLICY.untagged_module_cap


def test_score_clamped_to_max():
    fs = [F(100, module=f"m{i}") for i in range(10)]
    assert compute_score(fs, POLICY).score == POLICY.score_max


def test_non_static_finding_rejected():
    f = F(10)
    object.__setattr__(f, "source", "dynamic")
    with pytest.raises(ValueError):
        compute_score([f], POLICY)


def test_tiers():
    ok = dict(parse_ok=True, required_complete=True, policy=POLICY)
    assert decide(0, **ok).verdict == BENIGN
    assert decide(POLICY.thresholds.suspicious, **ok).verdict == SUSPICIOUS
    assert decide(POLICY.thresholds.malicious_leaning, **ok).verdict == MALICIOUS
    assert decide(0, **ok).score_status == "final"


def test_benign_blocked_when_required_coverage_incomplete():
    v = decide(0, parse_ok=True, required_complete=False, policy=POLICY)
    assert v.verdict == INSUFFICIENT and v.score_status == "provisional"


def test_positive_verdict_kept_with_provisional_status_when_incomplete():
    v = decide(70, parse_ok=True, required_complete=False, policy=POLICY)
    assert v.verdict == MALICIOUS and v.score_status == "provisional"


def test_unparseable_is_insufficient_and_not_computed():
    v = decide(None, parse_ok=False, required_complete=False, policy=POLICY)
    assert v.verdict == INSUFFICIENT and v.score_status == "not_computed"


def test_unknown_policy_version_fails_loudly():
    with pytest.raises(FileNotFoundError):
        load_policy(StaticSettings().scoring_config_dir, "nope")
