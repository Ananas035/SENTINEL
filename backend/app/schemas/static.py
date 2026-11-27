"""Models for static analysis: the Finding envelope and the StaticResult document (schema 4.1).

These are the data shapes every static analyzer and the static engine agree on. They are
defined once here so that results are stored and returned in one fixed structure.

What is in here:
  - Finding: one normalized observation made by an analyzer (module, category, description,
    evidence, confidence, MITRE technique, polarity, observed or inferred, optional
    evidence_group used to cap overlapping evidence). Analyzers only report findings; the single
    scorer in engines/static/scoring.py is the only place a score is computed.
  - Evidence, Category, Confidence, Polarity, Basis: the small building blocks of a Finding.
  - AnalyzerStatus and AnalyzerRecord: what each analyzer did (success, skipped, unavailable,
    failed or partial), whether it is required, the reason, and how long it took.
  - Coverage, Scoring, ErrorRecord: whether the required analyzers finished, the score with its
    policy version and breakdown, and recorded errors.
  - StaticResult: the complete stored result, with hashes, tool and signature database
    versions, coverage, analyzer records, findings, scoring, verdict and raw tool output.

Rules enforced by validation: a Finding must contain at least one piece of evidence, its
source must be "static" (dynamic findings are never accepted here), and its file type is stored
in upper case (PE, ELF, PDF, OFFICE). Extra fields are rejected on Finding and Evidence.

Used by: the analyzers (build findings), engines/static/engine.py (builds the StaticResult),
repositories/result_repository.py (stores it) and the API (returns it to the frontend).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Category(str, Enum):
    signature_match = "signature_match"
    capability = "capability"
    anomaly = "anomaly"
    metadata = "metadata"
    indicator = "indicator"
    posture = "posture"


class Confidence(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"


class Polarity(str, Enum):
    higher_is_riskier = "higher_is_riskier"
    higher_is_safer = "higher_is_safer"


class Basis(str, Enum):
    observed = "observed"
    inferred = "inferred"


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1)
    value: str
    detail: str | None = None


class Finding(BaseModel):
    """One normalized observation. Analyzers report; only the scorer scores."""

    model_config = ConfigDict(extra="forbid", use_enum_values=True)

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: str = "static"
    file_type: str
    module: str = Field(min_length=1)
    category: Category
    description: str = Field(min_length=1)
    evidence: list[Evidence]
    mitre_technique: str | None = None
    confidence: Confidence
    severity_contribution: int = Field(default=0, ge=0)
    polarity: Polarity = Polarity.higher_is_riskier
    observed_or_inferred: Basis
    # Stable key for capping overlapping evidence (e.g. all packing signals of one sample).
    evidence_group: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("evidence")
    @classmethod
    def _needs_evidence(cls, value: list[Evidence]) -> list[Evidence]:
        if not value:
            raise ValueError("a finding without evidence is not valid output")
        return value

    @field_validator("file_type")
    @classmethod
    def _upper_type(cls, value: str) -> str:
        return value.upper()  # PE | ELF | PDF | OFFICE per the schema

    @field_validator("source")
    @classmethod
    def _static_only(cls, value: str) -> str:
        if value != "static":
            raise ValueError("static findings must have source='static'")
        return value


SCHEMA_VERSION = "4.1"


class AnalyzerStatus(str, Enum):
    success = "success"  # ran, produced a result (zero findings is still success)
    skipped = "skipped"  # intentionally not run for this file type
    unavailable = "unavailable"  # a required tool/dependency is missing on the host
    failed = "failed"  # ran but crashed, timed out, or errored
    partial = "partial"  # produced some but not all expected output


class AnalyzerRecord(BaseModel):
    model_config = ConfigDict(use_enum_values=True)

    name: str
    status: AnalyzerStatus
    required: bool = False
    reason: str | None = None
    detections_count: int | None = None
    duration_ms: int | None = None


class ErrorRecord(BaseModel):
    module: str
    message: str


class Coverage(BaseModel):
    status: str  # complete | partial | insufficient
    required_analyzers_complete: bool
    gaps: list[str] = Field(default_factory=list)


class Scoring(BaseModel):
    static_threat_score: int | None = None
    score_status: str = "not_computed"  # final | provisional | not_computed
    score_scale: str = "0-100"
    config_version: str | None = None
    thresholds: dict[str, float] = Field(default_factory=dict)
    yara_ruleset_version: str | None = None
    capa_ruleset_version: str | None = None
    breakdown: list[dict] = Field(default_factory=list)


class StaticResult(BaseModel):
    model_config = ConfigDict(use_enum_values=True)

    schema_version: str = SCHEMA_VERSION
    sample_id: str
    analysis_id: str
    result_revision: int = 1
    mode: str = "static"
    file_type: str
    hashes: dict[str, str]
    engine_version: str
    parser_versions: dict[str, str] = Field(default_factory=dict)
    tool_versions: dict[str, str] = Field(default_factory=dict)
    signature_database_versions: dict[str, str] = Field(default_factory=dict)
    die_scan_settings: dict[str, str] = Field(default_factory=dict)
    coverage: Coverage
    analyzers: list[AnalyzerRecord]
    findings: list[Finding]
    scoring: Scoring
    static_verdict: str
    errors: list[ErrorRecord] = Field(default_factory=list)
    # Raw tool output kept for provenance (e.g. DIE), keyed by analyzer name.
    raw: dict[str, object] = Field(default_factory=dict)
    started_at: datetime
    completed_at: datetime
