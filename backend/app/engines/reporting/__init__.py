"""AI Reporting Engine package: evidence packet, graph, recommendations, LLM grounding and fallback."""

from app.engines.reporting.engine import ReportingEngine
from app.engines.reporting.graph import build_evidence_graph

__all__ = ["ReportingEngine", "build_evidence_graph"]
