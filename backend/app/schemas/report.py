"""Models for the AI Reporting Engine: claims, evidence graph, recommendations and Report (schema 5.0).

Used by `app/engines/reporting/` to build, validate and store reports, and by the API to
serialize reports and deterministic evidence graphs to the frontend.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SourceResultRef(BaseModel):
    analysis_id: str
    schema_version: str
    result_revision: int = 1


class ReportSourceResults(BaseModel):
    static: SourceResultRef | None = None
    dynamic: SourceResultRef | None = None


class ReportCoverage(BaseModel):
    static_performed: bool
    dynamic_performed: bool


class VerdictSummary(BaseModel):
    static_verdict: str | None = None
    static_threat_score: int | None = None
    static_score_status: str | None = None
    dynamic_verdict: str | None = None
    dynamic_stop_reason: str | None = None
    dynamic_processing_status: str | None = None
    dynamic_cleanup_status: str | None = None


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    text: str = Field(min_length=1)
    claim_type: Literal["observed", "inferred"]
    source: Literal["static", "dynamic"]
    evidence_finding_ids: list[str] = Field(min_length=1)
    confidence: Literal["low", "medium", "high"] = "low"


class Recommendation(BaseModel):
    recommendation_id: str
    catalog_action_id: str
    catalog_revision: int = 1
    title: str
    category: Literal["investigate", "contain", "recover", "harden"]
    priority: Literal["high", "review", "low"]
    source: Literal["static", "dynamic"]
    supporting_finding_ids: list[str] = Field(default_factory=list)
    canonical_description: str
    prerequisites: list[str] = Field(default_factory=list)
    d3fend_mapping: dict[str, str] | None = None
    requires_human_review: bool = True
    review_status: Literal["proposed"] = "proposed"
    execution_status: Literal["not_executed"] = "not_executed"


class GraphNode(BaseModel):
    id: str
    type: str  # sample | finding | technique | ioc | process | session
    label: str
    state: str | None = None
    module: str | None = None


class GraphEdge(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    source: str = Field(alias="from")
    target: str = Field(alias="to")
    relationship: str


class EvidenceGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class ReportGeneration(BaseModel):
    path: Literal["llm_grounded", "deterministic", "deterministic_fallback"]
    model: str | None = None
    attempts: int = 1
    claims_dropped_on_validation: int = 0
    error: str | None = None


class Report(BaseModel):
    schema_version: str = "5.0"
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    report_revision: int = 1
    analysis_id: str
    sample_id: str
    source_results: ReportSourceResults
    coverage: ReportCoverage
    verdict_summary: VerdictSummary
    dynamic_verdict_reasons: list[str] = Field(default_factory=list)
    claims: list[Claim] = Field(default_factory=list)
    narrative_summary: str
    recommendation_policy_version: str = "recommendations-v1"
    recommendations: list[Recommendation] = Field(default_factory=list)
    action_checklist: list[str] = Field(default_factory=list)
    graph: EvidenceGraph = Field(default_factory=EvidenceGraph)
    network_summary: dict | None = None
    techniques_referenced: list[str] = Field(default_factory=list)
    iocs_referenced: list[str] = Field(default_factory=list)
    coverage_statement: str
    uncertainty_notes: list[str] = Field(default_factory=list)
    generation: ReportGeneration
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
