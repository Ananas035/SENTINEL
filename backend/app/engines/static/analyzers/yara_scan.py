"""YARA scanning with yara-python (runs inside the analysis worker, never in the API process).

Every .yar/.yara file under the rules folder is compiled (a file that fails to compile is skipped and
reported, the rest still run). One finding is produced per matched rule. No rules folder or an unusable
yara-python is `unavailable`, never "scanned, nothing found".
"""

from __future__ import annotations

import re
import threading
from pathlib import Path

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import Analyzer, AnalyzerContext, AnalyzerOutcome
from app.schemas.static import AnalyzerStatus, Evidence, Finding
from app.utils.tools import cached_dir_hash

RULE_SUFFIXES = (".yar", ".yara")
MAX_STRING_EVIDENCE = 5
_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# Externals used by common community rule sets; declared so those rules compile.
_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}

_compile_lock = threading.Lock()
_compiled: dict[str, tuple[object, list[dict]]] = {}


def _rule_files(rules_dir: Path) -> list[Path]:
    return sorted(p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in RULE_SUFFIXES)


def compile_ruleset(rules_dir: Path) -> tuple[object, list[dict]]:
    """Compile all rule files; returns (compiled rules, [{file, error}] for files that failed)."""
    import yara

    key = f"{rules_dir}:{cached_dir_hash(str(rules_dir), RULE_SUFFIXES)}"
    with _compile_lock:
        if key in _compiled:
            return _compiled[key]
        files = _rule_files(rules_dir)
        ns = {str(f.relative_to(rules_dir)): str(f) for f in files}
        failed: list[dict] = []
        try:
            rules = yara.compile(filepaths=ns, externals=_EXTERNALS)
        except yara.Error:
            good: dict[str, str] = {}
            for name, path in ns.items():
                try:
                    yara.compile(filepath=path, externals=_EXTERNALS)
                    good[name] = path
                except yara.Error as exc:
                    failed.append({"file": name, "error": str(exc)[:300]})
            rules = yara.compile(filepaths=good, externals=_EXTERNALS) if good else None
        if rules is None:
            raise RuntimeError("no YARA rule file compiled successfully")
        _compiled.clear()  # keep only the current ruleset in memory
        _compiled[key] = (rules, failed)
        return _compiled[key]


def _technique(meta: dict) -> str | None:
    for key, value in meta.items():
        if isinstance(value, str) and any(k in key.lower() for k in ("mitre", "attack", "technique")):
            m = _TECHNIQUE_RE.search(value)
            if m:
                return m.group()
    return None


class YaraAnalyzer(Analyzer):
    name = "yara"
    required_for = frozenset({"pe"})

    def timeout(self, settings: StaticSettings) -> float:
        return settings.yara_timeout_seconds + 30  # compile time on first use is on top of the scan limit

    def check_available(self, ctx: AnalyzerContext) -> str | None:
        try:
            import yara  # noqa: F401
        except Exception as exc:  # noqa: BLE001 - a broken install must degrade, not crash
            return f"yara-python is not usable: {exc}"
        rules_dir = ctx.settings.resolved_yara_rules_dir()
        if not rules_dir.is_dir() or not _rule_files(rules_dir):
            return f"no YARA rules found in {rules_dir} (set STATIC_YARA_RULES_DIR or add .yar/.yara files)"
        return None

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        import yara

        rules_dir = ctx.settings.resolved_yara_rules_dir()
        rules, failed = compile_ruleset(rules_dir)
        version = cached_dir_hash(str(rules_dir), RULE_SUFFIXES)
        meta = dict(
            versions={
                "yara_python": yara.__version__,
                "yara_engine": getattr(yara, "YARA_VERSION", "unknown"),
            },
            db_versions={"yara": version},
        )
        try:
            matches = rules.match(
                filepath=str(ctx.sample_path), timeout=ctx.settings.yara_timeout_seconds, externals=_EXTERNALS
            )
        except yara.TimeoutError:
            return AnalyzerOutcome(
                AnalyzerStatus.failed,
                reason=f"YARA scan timed out after {ctx.settings.yara_timeout_seconds}s",
                **meta,
            )
        except yara.Error as exc:
            return AnalyzerOutcome(AnalyzerStatus.failed, reason=f"YARA scan error: {exc}", **meta)

        limit = ctx.settings.yara_max_matches
        findings: list[Finding] = []
        for m in matches[:limit]:
            evidence = [Evidence(type="rule_name", value=m.rule, detail=f"namespace={m.namespace}")]
            for s in m.strings[:MAX_STRING_EVIDENCE]:
                for inst in s.instances[:1]:
                    evidence.append(Evidence(type="offset", value=f"0x{inst.offset:X}", detail=s.identifier))
            desc = str(m.meta.get("description", "")).strip()[:200]
            findings.append(
                Finding(
                    file_type=ctx.file_type,
                    module="yara",
                    category="signature_match",
                    description=f"YARA rule '{m.rule}' matched" + (f": {desc}" if desc else ""),
                    evidence=evidence,
                    mitre_technique=_technique(m.meta),
                    confidence="medium",
                    observed_or_inferred="observed",
                    severity_contribution=25,
                )
            )

        reasons = []
        if failed:
            reasons.append(f"{len(failed)} rule file(s) failed to compile and were skipped")
        if len(matches) > limit:
            reasons.append(f"{len(matches)} rules matched; only the first {limit} are reported")
        raw = {
            "rule_files": len(_rule_files(rules_dir)),
            "compile_failures": failed[:20],
            "matched_rules": len(matches),
        }
        status = AnalyzerStatus.partial if reasons else AnalyzerStatus.success
        return AnalyzerOutcome(
            status,
            findings,
            reason="; ".join(reasons) or None,
            raw=raw,
            detections_count=len(matches),
            **meta,
        )
