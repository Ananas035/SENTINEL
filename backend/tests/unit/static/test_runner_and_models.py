"""Tests failure isolation in the analyzer runner and the validation rules of the Finding model.

The runner (run_analyzer) must turn every outcome into an honest status, using small fake
analyzers defined in this file:
  - success with zero findings is "success";
  - a crash is "failed" and the error is recorded;
  - a missing tool is "unavailable" and the "required" flag is kept;
  - a timeout is "failed";
  - a file type the analyzer does not apply to is "skipped".
Finding validation: a Finding without evidence is rejected, and a Finding whose source is not
"static" is rejected. The startup tool report (tool_report) is also checked: with no tool paths
configured it must name each missing tool and the setting to fix, and must not raise.
No external tools, files or database are involved.
"""

import asyncio
import time

import pytest
from pydantic import ValidationError

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import (
    Analyzer,
    AnalyzerContext,
    AnalyzerOutcome,
    run_analyzer,
)
from app.engines.static.engine import tool_report
from app.schemas.static import Finding


def ctx(file_type="pe"):
    return AnalyzerContext(sample_path=None, file_type=file_type, sha256="a" * 64, settings=StaticSettings())


class Ok(Analyzer):
    name = "ok"
    def run(self, c): return AnalyzerOutcome()

class Boom(Analyzer):
    name = "boom"
    def run(self, c): raise RuntimeError("parser exploded")

class Missing(Analyzer):
    name = "missing"
    required_for = frozenset({"pe"})
    def check_available(self, c): return "tool not found"
    def run(self, c): raise AssertionError("must not run")

class Slow(Analyzer):
    name = "slow"
    def run(self, c): time.sleep(1); return AnalyzerOutcome()

class PeOnly(Analyzer):
    name = "peonly"
    applies_to = frozenset({"pe"})
    def run(self, c): return AnalyzerOutcome()


def run(a, c=None, timeout=5):
    return asyncio.run(run_analyzer(a, c or ctx(), timeout))


def test_success_with_zero_findings_is_success():
    assert run(Ok()).record.status == "success"

def test_crash_is_failed_not_success():
    out = run(Boom())
    assert out.record.status == "failed" and "parser exploded" in out.record.reason and out.error

def test_missing_tool_is_unavailable_and_required_flag_kept():
    out = run(Missing())
    assert out.record.status == "unavailable" and out.record.required is True

def test_timeout_is_failed():
    assert run(Slow(), timeout=0.05).record.status == "failed"

def test_not_applicable_is_skipped():
    assert run(PeOnly(), ctx("elf")).record.status == "skipped"

def test_finding_requires_evidence():
    with pytest.raises(ValidationError):
        Finding(file_type="pe", module="x", category="metadata", description="d",
                evidence=[], confidence="low", observed_or_inferred="observed")

def test_finding_rejects_non_static_source():
    with pytest.raises(ValidationError):
        Finding(source="dynamic", file_type="pe", module="x", category="metadata", description="d",
                evidence=[{"type": "t", "value": "v"}], confidence="low", observed_or_inferred="observed")


def test_tool_report_lists_missing_tools_with_the_setting_to_fix():
    rows = {name: (role, problem) for name, role, problem in tool_report(StaticSettings(
        diec_path="", capa_path="", yara_rules_dir=""))}
    assert rows["die"][0] == "required for elf, pe" and "STATIC_DIEC_PATH" in rows["die"][1]
    assert rows["capa"][0] == "optional" and "STATIC_CAPA_PATH" in rows["capa"][1]
    assert "STATIC_YARA_RULES_DIR" in rows["yara"][1] or "yara-python" in rows["yara"][1]
    assert rows["pe_structure"][1] is None  # built in, always ready
