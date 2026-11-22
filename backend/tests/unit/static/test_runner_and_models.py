"""Tests analyzer failure isolation (crash, timeout, unavailable, skipped) and Finding validation."""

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
