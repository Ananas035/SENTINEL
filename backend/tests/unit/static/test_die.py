"""Tests the Detect It Easy (DIE) analyzer: output parsing, normalization and failure handling.

Covered without any stand-in executable:
  - Normalization: compiler detections become metadata with no risk, a named packer becomes an
    observed signature match, and a heuristic detection stays inferred with low confidence.
    Both packing kinds share the "packing" evidence group so they can be capped together.
  - Unknown detection types are kept, not dropped; duplicate detections collapse.
  - Output validation: output of the wrong shape raises an error and is never treated as
    "no detections"; an empty detects list is a valid empty result.
  - Failure handling: a missing diec is "unavailable" (required), and PDF/Office files are
    "skipped" with the reason "not applicable to the executable profile".
Only the last test runs the real `diec`, and it is skipped when the tool is not installed
(set STATIC_DIEC_PATH). The parser assumes the `diec -j` JSON shape
and has not yet been checked against real tool output.
"""

import asyncio
import json
from pathlib import Path

import pytest

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import AnalyzerContext, run_analyzer
from app.engines.static.analyzers.die import (
    DieAnalyzer,
    DieDetection,
    classify_method,
    normalize,
    parse_die_json,
)
from app.utils.tools import ToolOutputError, configured_file

SAMPLE = Path(__file__).resolve().parents[2] / "fixtures" / "benign_t32.exe"
REAL_DIEC = configured_file(StaticSettings().diec_path)


def det(type_, name, version="", info="", options=""):
    return DieDetection(
        type=type_,
        name=name,
        version=version,
        options=options,
        info=info,
        filetype="PE32",
        method=classify_method(name, info, options),
    )


def run(settings: StaticSettings, file_type="pe"):
    ctx = AnalyzerContext(sample_path=SAMPLE, file_type=file_type, sha256="0" * 64, settings=settings)
    return asyncio.run(run_analyzer(DieAnalyzer(), ctx, 120))


# ---- normalization rules -------------------------------------------------------------------------


def test_compiler_signature_and_heuristic_are_normalised_distinctly():
    findings = normalize(
        [
            det("Compiler", "GCC", "13"),
            det("Packer", "UPX", "3.96"),
            det("Protector", "Unknown protector", info="Heuristic"),
        ],
        "pe",
        "prov",
    )
    by = {f.evidence[0].value: f for f in findings}
    assert by["Compiler: GCC 13"].category == "metadata" and by["Compiler: GCC 13"].severity_contribution == 0
    upx = by["Packer: UPX 3.96"]
    assert upx.category == "signature_match" and upx.observed_or_inferred == "observed"
    heur = by["Protector: Unknown protector"]
    assert heur.category == "anomaly" and heur.observed_or_inferred == "inferred" and heur.confidence == "low"
    assert upx.evidence_group == heur.evidence_group == "packing"


def test_unknown_detection_type_is_kept_not_dropped():
    (f,) = normalize([det("Something New", "X")], "pe", "prov")
    assert f.category == "metadata"


def test_duplicate_detections_collapse():
    assert len(normalize([det("Compiler", "GCC"), det("Compiler", "GCC")], "pe", "prov")) == 1


def test_heuristic_classification_not_triggered_by_common_words():
    assert classify_method("Microsoft Linker", "hint: linker version", "") == "signature"
    assert classify_method("Foo", "Heuristic scan", "") == "heuristic"


# ---- output validation: wrong shape is an error, never "no detections" ---------------------------


@pytest.mark.parametrize(
    "payload", ["not json", json.dumps({"x": 1}), json.dumps([1]), '{"detects": "nope"}']
)
def test_unrecognised_output_is_rejected(payload):
    with pytest.raises(ToolOutputError):
        parse_die_json(payload)


def test_empty_detects_list_is_a_valid_empty_result():
    assert parse_die_json('{"detects": []}') == ([], 0)


# ---- failure handling ----------------------------------------------------------------------------


def test_missing_engine_is_unavailable_never_zero_detections(tmp_path):
    out = run(StaticSettings(diec_path=str(tmp_path / "does-not-exist")))
    assert out.record.status == "unavailable" and out.record.required and out.error


def test_die_analyzer_timeout_has_headroom_over_tool_timeout():
    assert DieAnalyzer().timeout(StaticSettings(die_timeout_seconds=120)) == 150


def test_skipped_for_non_executables_with_reason(tmp_path):
    out = run(StaticSettings(diec_path=str(tmp_path / "x")), file_type="pdf")
    assert out.record.status == "skipped" and out.record.required is False
    assert out.record.reason == "not applicable to the executable profile"


# ---- real DIE (runs only where STATIC_DIEC_PATH points to a real diec) -----------


@pytest.mark.skipif(
    REAL_DIEC is None, reason="diec not installed (set STATIC_DIEC_PATH or use backend/external)"
)
def test_real_diec_scans_a_real_pe():
    out = run(StaticSettings())
    assert out.record.status in ("success", "partial"), out.record.reason
    assert out.outcome.versions["die_engine"] and out.outcome.scan_settings["config_sha256"]
    assert out.outcome.db_versions["die"]
