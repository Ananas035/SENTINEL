"""ReportingEngine: orchestrates evidence building, graph, recommendations, LLM narration and persistence."""

from __future__ import annotations

import logging
from typing import Any

from app.core.config import LlmSettings
from app.engines.reporting.evidence import EvidencePacket, build_evidence_packet
from app.engines.reporting.fallback import build_deterministic_report_content
from app.engines.reporting.graph import build_evidence_graph
from app.engines.reporting.llm import BaseLLMProvider, LLMUnavailableError, OllamaProvider
from app.engines.reporting.prompt import build_prompts
from app.engines.reporting.recommendations import RECOMMENDATION_POLICY_VERSION, select_recommendations
from app.engines.reporting.validator import extract_and_validate_claims
from app.repositories.result_repository import ResultRepository
from app.schemas.report import Report, ReportGeneration

log = logging.getLogger(__name__)


class ReportingEngine:
    """Generates revisioned, evidence-grounded reports for completed static or dynamic analyses."""

    def __init__(
        self,
        settings: LlmSettings,
        results: ResultRepository,
        provider: BaseLLMProvider | None = None,
    ) -> None:
        self._s = settings
        self._results = results
        self._provider: BaseLLMProvider | None = provider or (
            OllamaProvider(settings) if settings.enabled else None
        )

    async def _narrate(self, packet: EvidencePacket) -> tuple[list, str, ReportGeneration]:
        if not self._s.enabled or self._provider is None:
            claims, narrative = build_deterministic_report_content(packet)
            return claims, narrative, ReportGeneration(path="deterministic", model=None, attempts=1)

        feedback: str | None = None
        last_error: str | None = None
        dropped_total = 0
        max_attempts = 1 + self._s.max_retries

        for attempt in range(1, max_attempts + 1):
            system_prompt, user_prompt = build_prompts(packet, feedback=feedback)
            try:
                raw_output = await self._provider.generate_json(system_prompt, user_prompt)
            except LLMUnavailableError as exc:
                last_error = str(exc)
                log.warning(
                    "reporting_llm_unavailable",
                    extra={"analysis_id": packet.analysis_id, "attempt": attempt, "error": last_error},
                )
                break

            outcome = extract_and_validate_claims(raw_output, packet)
            dropped_total += outcome.dropped_count
            if outcome.passed:
                return (
                    outcome.claims,
                    outcome.narrative_summary,
                    ReportGeneration(
                        path="llm_grounded",
                        model=self._provider.model_name,
                        attempts=attempt,
                        claims_dropped_on_validation=outcome.dropped_count,
                    ),
                )

            last_error = outcome.failure_reason or "claim validation failed"
            feedback = last_error
            log.warning(
                "reporting_validation_failed",
                extra={"analysis_id": packet.analysis_id, "attempt": attempt, "reason": last_error},
            )

        claims, narrative = build_deterministic_report_content(packet)
        return (
            claims,
            narrative,
            ReportGeneration(
                path="deterministic_fallback",
                model=self._provider.model_name if self._provider else None,
                attempts=max_attempts if feedback else 1,
                claims_dropped_on_validation=dropped_total,
                error=last_error,
            ),
        )

    async def generate_for_analysis(
        self,
        analysis: dict[str, Any],
        *,
        static_result: dict[str, Any] | None = None,
        dynamic_result: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Build, validate, persist and return a new Report revision for `analysis`.

        Returns None if neither a static nor dynamic result exists yet (e.g. a no-op test stub).
        """
        analysis_id = str(analysis["analysis_id"])
        if static_result is None:
            static_result = await self._results.latest_static(analysis_id)
        if dynamic_result is None:
            dynamic_result = await self._results.latest_dynamic(analysis_id)
        if static_result is None and dynamic_result is None:
            return None

        packet = build_evidence_packet(
            analysis=analysis,
            static_result=static_result,
            dynamic_result=dynamic_result,
        )
        graph = build_evidence_graph(
            sample_id=packet.sample_id,
            original_filename=packet.original_filename,
            static_result=static_result,
            dynamic_result=dynamic_result,
        )
        recommendations = select_recommendations(packet, static_result, dynamic_result)
        claims, narrative, generation = await self._narrate(packet)
        revision = await self._results.next_report_revision(analysis_id)

        report = Report(
            report_revision=revision,
            analysis_id=analysis_id,
            sample_id=packet.sample_id,
            source_results=packet.source_results,
            coverage=packet.coverage,
            verdict_summary=packet.verdict_summary,
            dynamic_verdict_reasons=packet.dynamic_verdict_reasons,
            claims=claims,
            narrative_summary=narrative,
            recommendation_policy_version=RECOMMENDATION_POLICY_VERSION,
            recommendations=recommendations,
            action_checklist=[r.recommendation_id for r in recommendations],
            graph=graph,
            network_summary=packet.network_summary,
            techniques_referenced=packet.techniques_referenced,
            iocs_referenced=packet.iocs_referenced,
            coverage_statement=packet.coverage_statement,
            uncertainty_notes=packet.uncertainty_notes,
            generation=generation,
        )
        doc = report.model_dump(by_alias=True, mode="json")
        await self._results.insert_report(doc)
        log.info(
            "report_generated",
            extra={
                "analysis_id": analysis_id,
                "report_id": report.report_id,
                "revision": revision,
                "path": generation.path,
                "claims": len(claims),
            },
        )
        return doc
