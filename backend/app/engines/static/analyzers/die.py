"""Detect It Easy (DIE) integration: compiler, linker, packer and protector identification.

What it does:
  - Uses the DIE console tool (diec / diec.exe) named by STATIC_DIEC_PATH (nothing else is
    searched).
  - Runs `diec -j <sample>` with an argument list (no shell), a timeout (STATIC_DIE_TIMEOUT_SECONDS)
    and an output size cap, then parses the JSON strictly (a "detects" list is required).
  - Normalizes each detection into a Finding:
      * named packer/protector signature -> signature_match, high confidence, observed
      * heuristic packing indication -> anomaly, low confidence, inferred (never promoted to a
        signature)
      * compiler, linker, library, unknown types -> metadata with no risk weight
    Packer-related findings share the evidence_group "packing" so they are capped together with
    entropy and YARA packer hits instead of stacking.
  - Records provenance: DIE version, a hash of the signature database folder, and a hash of the
    scan settings.

Required analyzer: DIE is required for PE and ELF and is `skipped` (not applicable to the
executable profile) for PDF and Office. If it is missing, times out, exits badly or prints
something unrecognised, the result is `unavailable` or `failed`, and a benign verdict becomes
insufficient_evidence. An empty successful scan is the only case that means "no signature
matched". Entries with an unrecognised shape make the result `partial`.

Settings read: STATIC_DIEC_PATH, STATIC_DIE_DB_DIR (optional, used for provenance),
STATIC_DIE_TIMEOUT_SECONDS.

Known gaps: the JSON parser follows the documented `-j` output shape but has NEVER been run
against the real diec; send real output for a normal and a packed file to confirm it. The output
cap is checked after the tool finishes, so it does not bound memory while diec runs.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import Analyzer, AnalyzerContext, AnalyzerOutcome
from app.schemas.static import AnalyzerStatus, Evidence, Finding
from app.utils.text import safe_decode
from app.utils.tools import (
    ToolOutputError,
    ToolTimeout,
    ToolUnavailable,
    cached_dir_hash,
    configured_file,
    run_tool,
    tool_version,
)

_HEURISTIC_RE = re.compile(r"\bheuristic", re.I)


@dataclass
class DieDetection:
    type: str
    name: str
    version: str
    options: str
    info: str
    filetype: str
    method: str  # "signature" | "heuristic"


def _str(v) -> str:
    return safe_decode(v).strip() if v not in (None, "") else ""


def classify_method(name: str, info: str, options: str) -> str:
    """A heuristic stays a heuristic. Detected from DIE's own text; never promoted to a signature."""
    if _HEURISTIC_RE.search(f"{info} {options} {name}") or name.strip().lower().startswith("unknown"):
        return "heuristic"
    return "signature"


def parse_die_json(payload: str) -> tuple[list[DieDetection], int]:
    """Returns (detections, malformed_entry_count). Raises ToolOutputError on wrong shape."""
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ToolOutputError(f"DIE output is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("detects"), list):
        raise ToolOutputError("DIE JSON has no 'detects' list; output shape not recognised")

    detections: list[DieDetection] = []
    malformed = 0
    for group in data["detects"]:
        if not isinstance(group, dict) or not isinstance(group.get("values", []), list):
            malformed += 1
            continue
        filetype = _str(group.get("filetype"))
        for v in group.get("values", []):
            if not isinstance(v, dict) or not _str(v.get("name")):
                malformed += 1
                continue
            name, info, options = _str(v.get("name")), _str(v.get("info")), _str(v.get("options"))
            detections.append(
                DieDetection(
                    type=_str(v.get("type")),
                    name=name,
                    version=_str(v.get("version")),
                    options=options,
                    info=info,
                    filetype=filetype,
                    method=classify_method(name, info, options),
                )
            )
    return detections, malformed


PACKER_TOKENS = ("packer", "protector", "sfx", "cryptor", "joiner")


def normalize(detections: list[DieDetection], file_type: str, provenance: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for d in detections:
        key = (d.type.lower(), d.name.lower(), d.version.lower())
        if key in seen:
            continue
        seen.add(key)
        label = f"{d.type or 'detection'}: {d.name}" + (f" {d.version}" if d.version else "")
        evidence = [
            Evidence(
                type="rule_name",
                value=label,
                detail=f"method={d.method}; options={d.options or 'none'}; {provenance}",
            )
        ]
        is_packer = any(t in d.type.lower() for t in PACKER_TOKENS)
        common = dict(file_type=file_type, module="die", evidence=evidence)
        if is_packer and d.method == "heuristic":
            findings.append(
                Finding(
                    **common,
                    category="anomaly",
                    description=f"DIE reported a heuristic packing/protection indication: {label}",
                    confidence="low",
                    observed_or_inferred="inferred",
                    severity_contribution=10,
                    evidence_group="packing",
                )
            )
        elif is_packer:
            findings.append(
                Finding(
                    **common,
                    category="signature_match",
                    description=f"DIE matched a named packer/protector signature: {label}",
                    confidence="high",
                    observed_or_inferred="observed",
                    severity_contribution=30,
                    evidence_group="packing",
                )
            )
        else:
            # compiler, linker, tool, library, format, and any type we do not recognise:
            # informational, never silently dropped.
            findings.append(
                Finding(
                    **common,
                    category="metadata",
                    description=f"DIE identified {label}",
                    confidence="high" if d.method == "signature" else "low",
                    observed_or_inferred="observed" if d.method == "signature" else "inferred",
                    severity_contribution=0,
                )
            )
    return findings


SCAN_ARGS = ("-j",)  # the scan profile; hashed into die_scan_settings.config_sha256
MAX_OUTPUT_BYTES = 8 * 1024 * 1024


class DieAnalyzer(Analyzer):
    name = "die"
    applies_to = frozenset({"pe", "elf", "pdf", "office"})  # non-executables are recorded as skipped
    required_for = frozenset({"pe", "elf"})
    _EXEC = frozenset({"pe", "elf"})

    def timeout(self, settings: StaticSettings) -> float:
        # Leave room for run_tool() to report and clean up a timed-out diec process.
        return settings.die_timeout_seconds + 30

    def applicable(self, file_type: str) -> bool:
        return file_type in self._EXEC

    def not_applicable_reason(self, file_type: str) -> str:
        return "not applicable to the executable profile"

    def check_available(self, settings: StaticSettings) -> str | None:
        if not settings.diec_path:
            return "STATIC_DIEC_PATH is not set"
        if configured_file(settings.diec_path) is None:
            return f"diec not found at STATIC_DIEC_PATH={settings.diec_path}"
        return None

    def run(self, ctx: AnalyzerContext) -> AnalyzerOutcome:
        diec = configured_file(ctx.settings.diec_path)
        if diec is None:  # removed after the availability check
            return AnalyzerOutcome(AnalyzerStatus.unavailable, reason="diec not found")
        version = tool_version(diec)
        db_dir = ctx.settings.die_db_dir
        db_version = cached_dir_hash(db_dir) if db_dir and Path(db_dir).is_dir() else "unrecorded"
        settings_hash = hashlib.sha256(" ".join(SCAN_ARGS).encode()).hexdigest()
        meta = dict(
            versions={"die_backend": "diec-cli", "die_engine": version},
            db_versions={"die": db_version},
            scan_settings={"profile": " ".join(SCAN_ARGS), "config_sha256": settings_hash},
        )
        try:
            payload = run_tool(
                [str(diec), *SCAN_ARGS, str(ctx.sample_path)],
                ctx.settings.die_timeout_seconds,
                MAX_OUTPUT_BYTES,
                "diec",
            )
            detections, malformed = parse_die_json(payload)
        except ToolUnavailable as exc:
            return AnalyzerOutcome(AnalyzerStatus.unavailable, reason=str(exc), **meta)
        except (ToolTimeout, ToolOutputError) as exc:
            return AnalyzerOutcome(AnalyzerStatus.failed, reason=str(exc), **meta)

        findings = normalize(detections, ctx.file_type, f"die={version}; db={db_version[:12]}")
        raw = {"detections": [d.__dict__ for d in detections][:200], "raw_excerpt": payload[:4000]}
        status, reason = AnalyzerStatus.success, None
        if malformed:
            status, reason = AnalyzerStatus.partial, f"{malformed} DIE entr(ies) had an unrecognised shape"
        return AnalyzerOutcome(
            status, findings, reason=reason, raw=raw, detections_count=len(detections), **meta
        )
