"""capa capability detection for PE/ELF files, using the capa command-line tool and its JSON output.

What it does:
  - Uses the capa executable named by STATIC_CAPA_PATH (nothing else is searched).
  - Runs it as `capa -j [-r rules] [-s signatures] <sample>` with an argument list (no shell),
    a timeout (STATIC_CAPA_TIMEOUT_SECONDS) and an output size cap.
  - Parses the JSON strictly, drops library rules (`lib: true`, they are helpers and not
    capabilities), and turns each capability into a Finding with the rule name, match addresses,
    MBC ids and ATT&CK ids as evidence. The first ATT&CK id becomes the finding's MITRE technique.
  - Records the capa version and a hash of the rules folder in the result for provenance.

Meaning and weight: capa says what a program can do, and benign software has many capabilities.
Findings are medium confidence and only weigh in if they map to an ATT&CK technique (the scorer
also gives the capa module a lower weight).

Failure handling: capa missing is `unavailable`; a timeout, a non-zero exit or output of an
unrecognised shape is `failed`. None of these is ever reported as "no capabilities found".
capa is optional, so it does not block a benign verdict, but it is slow and is the main reason a
result can take minutes.

Settings read: STATIC_CAPA_PATH, STATIC_CAPA_RULES_DIR, STATIC_CAPA_SIGNATURES_DIR (needed for a
pip-installed capa, bundled in the standalone exe), STATIC_CAPA_TIMEOUT_SECONDS.

Limits: the output cap is checked after capa finishes, so it does not limit memory while capa is
running. capa currently runs in the same job as the fast analyzers; separate fast and heavy
queues come with Celery.
"""

from __future__ import annotations

import json

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import Analyzer, AnalyzerContext, AnalyzerOutcome
from app.schemas.static import AnalyzerStatus, Evidence, Finding
from app.utils.tools import (
    ToolOutputError,
    ToolTimeout,
    ToolUnavailable,
    cached_dir_hash,
    configured_file,
    run_tool,
    tool_version,
)

MAX_OUTPUT_BYTES = 128 * 1024 * 1024
MAX_ADDRESSES = 5


def parse_capa_json(payload: str) -> tuple[list[dict], int, dict]:
    """Returns (capability rules, library_rule_count, capa meta). Raises ToolOutputError on wrong shape."""
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ToolOutputError(f"capa output is not valid JSON: {exc}") from exc
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("rules"), dict)
        or not isinstance(data.get("meta"), dict)
    ):
        raise ToolOutputError("capa JSON has no 'meta'/'rules' objects; output shape not recognised")
    capabilities: list[dict] = []
    libs = 0
    for key, rule in data["rules"].items():
        meta = rule.get("meta") if isinstance(rule, dict) else None
        if not isinstance(meta, dict) or not meta.get("name"):
            raise ToolOutputError(f"capa rule entry '{key}' has an unrecognised shape")
        if meta.get("lib"):
            libs += 1
            continue
        capabilities.append(
            {"meta": meta, "matches": rule.get("matches") if isinstance(rule.get("matches"), list) else []}
        )
    return capabilities, libs, data["meta"]


def _addresses(matches: list) -> list[str]:
    out: list[str] = []
    for item in matches:
        addr = item[0] if isinstance(item, list) and item else None
        if isinstance(addr, dict) and isinstance(addr.get("value"), int):
            out.append(f"0x{addr['value']:X}")
        if len(out) >= MAX_ADDRESSES:
            break
    return out


def normalize(capabilities: list[dict], file_type: str) -> list[Finding]:
    findings: list[Finding] = []
    for cap in capabilities:
        meta = cap["meta"]
        attack = [a for a in meta.get("attack", []) if isinstance(a, dict) and a.get("id")]
        mbc = [b for b in meta.get("mbc", []) if isinstance(b, dict) and b.get("id")]
        evidence = [
            Evidence(type="rule_name", value=meta["name"], detail=f"namespace={meta.get('namespace', 'n/a')}")
        ]
        evidence += [
            Evidence(type="offset", value=a, detail="match address") for a in _addresses(cap["matches"])
        ]
        evidence += [Evidence(type="mbc_id", value=b["id"], detail=b.get("behavior")) for b in mbc]
        evidence += [Evidence(type="attack_id", value=a["id"], detail=a.get("technique")) for a in attack]
        findings.append(
            Finding(
                file_type=file_type,
                module="capa",
                category="capability",
                description=f"capa: {meta['name']}",
                evidence=evidence,
                mitre_technique=attack[0]["id"] if attack else None,
                confidence="medium",
                observed_or_inferred="observed",
                severity_contribution=3 if attack else 0,
            )
        )
    return findings


class CapaAnalyzer(Analyzer):
    name = "capa"
    applies_to = frozenset({"pe", "elf"})

    def not_applicable_reason(self, file_type: str) -> str:
        return "capa analyzes executables only"

    def timeout(self, settings: StaticSettings) -> float:
        return settings.capa_timeout_seconds + 15

    def check_available(self, settings: StaticSettings) -> str | None:
        if not settings.capa_path:
            return "STATIC_CAPA_PATH is not set"
        if configured_file(settings.capa_path) is None:
            return f"capa not found at STATIC_CAPA_PATH={settings.capa_path}"
        return None

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        s = ctx.settings
        capa = configured_file(s.capa_path)
        if capa is None:  # removed after the availability check
            return AnalyzerOutcome(AnalyzerStatus.unavailable, reason="capa not found")
        rules_dir = s.capa_rules_dir
        argv = [str(capa), "-j"]
        if rules_dir:
            argv += ["-r", str(rules_dir)]
        if s.capa_signatures_dir:
            argv += ["-s", s.capa_signatures_dir]
        argv.append(str(ctx.sample_path))
        rules_version = cached_dir_hash(rules_dir, (".yml", ".yaml")) if rules_dir else "unrecorded"
        meta = dict(versions={"capa_engine": tool_version(capa)}, db_versions={"capa": rules_version})
        try:
            payload = run_tool(argv, s.capa_timeout_seconds, MAX_OUTPUT_BYTES, "capa")
            capabilities, libs, capa_meta = parse_capa_json(payload)
        except ToolUnavailable as exc:
            return AnalyzerOutcome(AnalyzerStatus.unavailable, reason=str(exc), **meta)
        except (ToolTimeout, ToolOutputError) as exc:
            return AnalyzerOutcome(AnalyzerStatus.failed, reason=str(exc), **meta)

        analysis = capa_meta.get("analysis") if isinstance(capa_meta.get("analysis"), dict) else {}
        raw = {
            "capa_version": capa_meta.get("version"),
            "format": analysis.get("format"),
            "arch": analysis.get("arch"),
            "capabilities": len(capabilities),
            "library_rules_skipped": libs,
        }
        return AnalyzerOutcome(
            findings=normalize(capabilities, ctx.file_type),
            raw=raw,
            detections_count=len(capabilities),
            **meta,
        )
