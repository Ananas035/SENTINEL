"""StaticEngine: picks the analyzer group for a file type, runs it, assembles and stores the StaticResult."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import (
    Analyzer,
    AnalyzerContext,
    RunOutput,
    run_analyzer,
)
from app.engines.static.analyzers.capa import CapaAnalyzer
from app.engines.static.analyzers.die import DieAnalyzer
from app.engines.static.analyzers.pe import (
    AuthenticodeAnalyzer,
    PeEntropyAnalyzer,
    PeImportAnalyzer,
    PeStructureAnalyzer,
)
from app.engines.static.analyzers.strings import StringIocAnalyzer
from app.engines.static.analyzers.yara_scan import YaraAnalyzer
from app.engines.static.scoring import ScoringPolicy, compute_score, decide, load_policy
from app.repositories.analysis_repository import AnalysisRepository
from app.repositories.result_repository import ResultRepository
from app.schemas.static import (
    AnalyzerStatus,
    Coverage,
    ErrorRecord,
    Finding,
    Scoring,
    StaticResult,
)


@dataclass(frozen=True)
class AnalyzerGroup:
    analyzers: tuple[Analyzer, ...]
    parse_analyzer: str  # if this one does not succeed the file is treated as unparseable


def _pe_group() -> AnalyzerGroup:
    return AnalyzerGroup(
        analyzers=(
            PeStructureAnalyzer(),
            PeEntropyAnalyzer(),
            PeImportAnalyzer(),
            AuthenticodeAnalyzer(),
            StringIocAnalyzer(),
            DieAnalyzer(),
            YaraAnalyzer(),
            CapaAnalyzer(),
        ),
        parse_analyzer="pe_structure",
    )


# Groups are added as each format's pipeline lands (ELF, PDF, Office are later steps).
_GROUPS = {"pe": _pe_group}


def group_for(file_type: str) -> AnalyzerGroup | None:
    factory = _GROUPS.get(file_type)
    return factory() if factory else None


ENGINE_VERSION = "static-engine/0.1.0"
_OK = AnalyzerStatus.success.value
_GAP_STATES = {AnalyzerStatus.failed.value, AnalyzerStatus.unavailable.value, AnalyzerStatus.partial.value}


def assemble(
    *,
    analysis: dict,
    outputs: list[RunOutput],
    parse_analyzer: str | None,
    policy: ScoringPolicy,
    started_at: datetime,
    completed_at: datetime,
    extra_errors: list[ErrorRecord] | None = None,
) -> StaticResult:
    records = [o.record for o in outputs]
    findings: list[Finding] = [f for o in outputs for f in o.outcome.findings]
    errors = [o.error for o in outputs if o.error] + list(extra_errors or [])

    parse_ok = parse_analyzer is not None and any(
        r.name == parse_analyzer and r.status == _OK for r in records
    )
    required_complete = parse_ok and all(r.status == _OK for r in records if r.required)
    gaps = [
        f"{r.name}: {r.status}" + (f" ({r.reason})" if r.reason else "")
        for r in records
        if r.status in _GAP_STATES
    ]

    if not parse_ok:
        coverage_status = "insufficient"
    else:
        coverage_status = "partial" if gaps else "complete"

    scoring = Scoring(
        config_version=policy.version,
        thresholds={
            "suspicious": policy.thresholds.suspicious,
            "malicious_leaning": policy.thresholds.malicious_leaning,
        },
    )
    score = None
    if parse_ok:
        result = compute_score(findings, policy)
        score = result.score
        scoring.breakdown = result.breakdown
    verdict = decide(score, parse_ok=parse_ok, required_complete=required_complete, policy=policy)
    scoring.static_threat_score = score
    scoring.score_status = verdict.score_status
    if policy.is_placeholder:
        scoring.breakdown.append({"group": "note", "text": f"{policy.version}: {policy.label}"})
    for note in verdict.notes:
        scoring.breakdown.append({"group": "note", "text": note})

    parser_versions: dict[str, str] = {}
    tool_versions: dict[str, str] = {}
    db_versions: dict[str, str] = {}
    scan_settings: dict[str, str] = {}
    raw: dict[str, object] = {}
    for o in outputs:
        for k, v in o.outcome.versions.items():
            (tool_versions if k.startswith(("die_", "yara_", "capa_")) else parser_versions)[k] = v
        db_versions.update(o.outcome.db_versions)
        scan_settings.update(o.outcome.scan_settings)
        if o.outcome.raw is not None:
            raw[o.record.name] = o.outcome.raw

    scoring.yara_ruleset_version = db_versions.get("yara")
    scoring.capa_ruleset_version = db_versions.get("capa")

    return StaticResult(
        sample_id=analysis["sample_id"],
        analysis_id=analysis["analysis_id"],
        file_type=analysis["file_type"],
        hashes=analysis["hashes"],
        engine_version=ENGINE_VERSION,
        parser_versions=parser_versions,
        tool_versions=tool_versions,
        signature_database_versions=db_versions,
        die_scan_settings=scan_settings,
        coverage=Coverage(status=coverage_status, required_analyzers_complete=required_complete, gaps=gaps),
        analyzers=records,
        findings=findings,
        scoring=scoring,
        static_verdict=verdict.verdict,
        errors=errors,
        raw=raw,
        started_at=started_at,
        completed_at=completed_at,
    )


log = logging.getLogger(__name__)


class StaticEngine:
    def __init__(
        self, settings: StaticSettings, results: ResultRepository, analyses: AnalysisRepository
    ) -> None:
        self._s = settings
        self._results = results
        self._analyses = analyses
        # Fails at startup (not mid-analysis) if the configured scoring version does not exist.
        self._policy = load_policy(settings.scoring_config_dir, settings.scoring_config_version)

    async def run(self, analysis: dict) -> None:
        analysis_id = analysis["analysis_id"]
        started = datetime.now(timezone.utc)
        await self._analyses.set_stage(analysis_id, "static_analysis")

        file_type = str(analysis["file_type"]).lower()  # stored as "PE"; analyzers use lowercase keys
        group = group_for(file_type)
        outputs, extra = [], []
        if group is None:
            extra.append(
                ErrorRecord(module="router", message=f"no static analyzer group for file type '{file_type}'")
            )
        else:
            ctx = AnalyzerContext(
                sample_path=Path(analysis["storage_path"]),
                file_type=file_type,
                sha256=analysis["sample_id"],
                settings=self._s,
            )
            outputs = list(
                await asyncio.gather(
                    *(run_analyzer(a, ctx, a.timeout(self._s)) for a in group.analyzers)
                )
            )

        result = assemble(
            analysis=analysis,
            outputs=outputs,
            parse_analyzer=group.parse_analyzer if group else None,
            policy=self._policy,
            started_at=started,
            completed_at=datetime.now(timezone.utc),
            extra_errors=extra,
        )
        # If this write fails the exception propagates and the run is marked failed, never "completed".
        await self._results.insert_static(result.model_dump())
        await self._analyses.set_stage(analysis_id, "static_complete")
        log.info(
            "static_analysis_done",
            extra={
                "analysis_id": analysis_id,
                "sample_id": analysis["sample_id"],
                "verdict": result.static_verdict,
                "score_status": result.scoring.score_status,
                "coverage": result.coverage.status,
                "config": self._policy.version,
            },
        )
