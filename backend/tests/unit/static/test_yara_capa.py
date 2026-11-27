"""Tests the YARA and capa analyzers.

YARA runs for real (yara-python) with rule files that each test writes, against the real
benign_t32.exe. Covered: a match becomes a finding with real offsets and a MITRE tag; no match
is a success with zero findings; a broken rule file is skipped and the result is "partial"
while valid rules still run; no rules means "unavailable" (and blocks required coverage); the
match cap is reported as "partial".
capa is tested through its parser, using a trimmed real capa 10.0.0 JSON output saved in
fixtures/capa_outputs/. Covered: library rules are excluded, ATT&CK ids become MITRE
techniques, unrecognised output is rejected, a missing capa is "unavailable", and documents
are "skipped". Only the last test runs the real capa CLI, and it is skipped when capa and a
rules folder are not found (STATIC_CAPA_PATH and STATIC_CAPA_RULES_DIR).
"""

import asyncio
import json
from pathlib import Path

import pytest

from app.core.config import StaticSettings
from app.engines.static.analyzers.base import AnalyzerContext, run_analyzer
from app.engines.static.analyzers.capa import (
    CapaAnalyzer,
    normalize,
    parse_capa_json,
)
from app.engines.static.analyzers.yara_scan import YaraAnalyzer
from app.utils.tools import ToolOutputError, configured_file

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
SAMPLE = FIXTURES / "benign_t32.exe"
CAPA_JSON = (FIXTURES / "capa_outputs" / "benign_t32.json").read_text()
_S = StaticSettings()
REAL_CAPA = configured_file(_S.capa_path) and _S.capa_rules_dir

DOS_RULE = 'rule DosStub { meta: description = "has a DOS stub" mitre_attack = "T1027" strings: $a = "This program cannot be run in DOS mode" condition: $a }'


def run(analyzer, settings, file_type="pe"):
    ctx = AnalyzerContext(sample_path=SAMPLE, file_type=file_type, sha256="0" * 64, settings=settings)
    return asyncio.run(run_analyzer(analyzer, ctx, 600))


# ---- YARA ----------------------------------------------------------------------------------------


@pytest.fixture
def rules_dir(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "dos.yar").write_text(DOS_RULE)
    return d


def test_yara_match_becomes_a_finding_with_real_offsets_and_mitre(rules_dir):
    out = run(YaraAnalyzer(), StaticSettings(yara_rules_dir=str(rules_dir)))
    assert out.record.status == "success" and out.record.required
    (f,) = out.outcome.findings
    assert f.module == "yara" and f.category == "signature_match" and f.observed_or_inferred == "observed"
    assert f.mitre_technique == "T1027" and any(e.type == "offset" for e in f.evidence)
    assert len(out.outcome.db_versions["yara"]) == 64


def test_yara_no_match_is_success_with_zero_findings(tmp_path):
    d = tmp_path / "r"
    d.mkdir()
    (d / "x.yar").write_text('rule Never { strings: $a = "zzzz-not-present-zzzz" condition: $a }')
    out = run(YaraAnalyzer(), StaticSettings(yara_rules_dir=str(d)))
    assert out.record.status == "success" and out.outcome.findings == []


def test_yara_bad_rule_file_is_skipped_and_reported_as_partial(rules_dir):
    (rules_dir / "broken.yar").write_text("rule Broken { condition: nonsense }")
    out = run(YaraAnalyzer(), StaticSettings(yara_rules_dir=str(rules_dir)))
    assert out.record.status == "partial" and "failed to compile" in out.record.reason
    assert len(out.outcome.findings) == 1  # the valid rule still ran


def test_yara_without_rules_is_unavailable_and_blocks_required_coverage(tmp_path):
    out = run(YaraAnalyzer(), StaticSettings(yara_rules_dir=str(tmp_path / "missing")))
    assert out.record.status == "unavailable" and out.record.required and "STATIC_YARA_RULES_DIR" in out.record.reason


def test_yara_match_cap_is_reported_as_partial(tmp_path):
    d = tmp_path / "r"
    d.mkdir()
    (d / "many.yar").write_text(
        "\n".join(f'rule R{i} {{ strings: $a = "DOS mode" condition: $a }}' for i in range(3))
    )
    out = run(YaraAnalyzer(), StaticSettings(yara_rules_dir=str(d), yara_max_matches=2))
    assert out.record.status == "partial" and len(out.outcome.findings) == 2


# ---- capa parser (real captured output) ------------------------------------------------------------


def test_capa_real_output_excludes_library_rules_and_keeps_mitre():
    caps, libs, meta = parse_capa_json(CAPA_JSON)
    assert libs == 4 and len(caps) == 20 and meta["version"] == "10.0.0"
    findings = normalize(caps, "pe")
    by = {f.description: f for f in findings}
    assert by["capa: search for file via WinAPI"].mitre_technique == "T1083"
    assert by["capa: create process on Windows"].mitre_technique is None
    assert all(f.category == "capability" and f.module == "capa" for f in findings)
    assert not any("contain loop" in f.description for f in findings)  # library rule


@pytest.mark.parametrize(
    "payload", ["not json", "[]", json.dumps({"rules": {}}), json.dumps({"meta": {}, "rules": {"a": 1}})]
)
def test_capa_unrecognised_output_is_rejected(payload):
    with pytest.raises(ToolOutputError):
        parse_capa_json(payload)


def test_capa_missing_is_unavailable_not_zero_capabilities(tmp_path):
    out = run(CapaAnalyzer(), StaticSettings(capa_path=str(tmp_path / "nope")))
    assert out.record.status == "unavailable" and not out.record.required


def test_capa_skipped_for_documents(tmp_path):
    out = run(CapaAnalyzer(), StaticSettings(capa_path=str(tmp_path / "nope")), file_type="pdf")
    assert out.record.status == "skipped"


def test_capa_timeout_has_headroom_over_tool_timeout():
    s = StaticSettings(capa_timeout_seconds=120)
    assert CapaAnalyzer().timeout(s) >= 150


def test_run_tool_timeout_kills_process_and_raises_tool_timeout():
    import sys
    from app.utils.tools import ToolTimeout, run_tool

    with pytest.raises(ToolTimeout, match="timed out after"):
        run_tool([sys.executable, "-c", "import time; time.sleep(10)"], 0.2, 1024, "slow_py")


@pytest.mark.skipif(
    not REAL_CAPA, reason="capa and its rules folder not found (STATIC_CAPA_PATH and STATIC_CAPA_RULES_DIR)"
)
def test_real_capa_scans_a_real_pe():
    out = run(CapaAnalyzer(), StaticSettings())
    assert out.record.status == "success", out.record.reason
    assert out.outcome.versions["capa_engine"] and out.outcome.raw["format"] == "pe"
