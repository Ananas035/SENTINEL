"""capa capability detection (PE/ELF), via the capa command-line tool and its JSON output.

capa describes what a program *can* do; benign software has many capabilities, so these findings carry
little weight on their own. Library rules (`lib: true`) are helpers, not capabilities, and are not reported.
A run that times out, exits non-zero or prints an unrecognised shape is `failed`, never "no capabilities".
"""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import Analyzer, AnalyzerContext, AnalyzerOutcome
from app.schemas.static import AnalyzerStatus, Evidence, Finding
from app.utils.tools import (
    ToolOutputError,
    ToolTimeout,
    ToolUnavailable,
    cached_dir_hash,
    find_executable,
    run_tool,
    tool_version,
)

CAPA_NAMES = ("capa.exe", "capa")
MAX_OUTPUT_BYTES = 128 * 1024 * 1024
MAX_ADDRESSES = 5


def find_capa(configured: str, external_dir: Path) -> Path | None:
    return find_executable(configured, CAPA_NAMES, external_dir)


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

    def _capa(self, ctx: AnalyzerContext) -> Path | None:
        return find_capa(ctx.settings.capa_path, ctx.settings.external_dir)

    def check_available(self, ctx: AnalyzerContext) -> str | None:
        if self._capa(ctx) is None:
            return (
                f"capa not found (STATIC_CAPA_PATH='{ctx.settings.capa_path}', searched "
                f"{ctx.settings.external_dir} and PATH)"
            )
        return None

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        s = ctx.settings
        capa = self._capa(ctx)
        if capa is None:
            return AnalyzerOutcome(AnalyzerStatus.unavailable, reason="capa not found")
        rules_dir = s.resolved_capa_rules_dir()
        argv = [str(capa), "-j"]
        if rules_dir:
            argv += ["-r", str(rules_dir)]
        if s.capa_signatures_dir:
            argv += ["-s", s.capa_signatures_dir]
        argv.append(str(ctx.sample_path))
        rules_version = cached_dir_hash(str(rules_dir), (".yml", ".yaml")) if rules_dir else "unrecorded"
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
