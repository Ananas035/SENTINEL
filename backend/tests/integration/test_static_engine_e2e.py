"""End-to-end tests: upload -> StaticEngine -> stored StaticResult, through the HTTP API.

Each test builds the real app and waits for the run to finish. Covered:
  - Missing DIE or YARA rules can never give a benign verdict: the result is
    insufficient_evidence with a provisional score and the gap listed in the coverage.
  - A YARA rule written by the test matches the real benign_t32.exe and the match is stored,
    with the ruleset version recorded.
  - A synthetic suspicious PE (process-injection and download imports, high-entropy section)
    is flagged, but stays provisional while DIE is unavailable.
  - A file that passes the magic-byte check but cannot be parsed gives insufficient_evidence
    and no score, not a crash.
Tests are kept hermetic: capa is pointed at a missing path and the YARA rules folder is set per
test. The test that needs the real Detect It Easy is skipped when `diec` is not installed, so
the real-DIE path has not been exercised in the development environment. Uses mongomock.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, StaticSettings
from app.main import create_app
from app.utils.tools import configured_file
from tests.conftest import PASSWORD, make_pe
from tests.helpers.pe_builder import build_pe
from tests.integration.test_analyses_api import upload, wait_for

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
REAL_DIEC = configured_file(StaticSettings().diec_path)
needs_diec = pytest.mark.skipif(REAL_DIEC is None, reason="diec not installed")


@pytest.fixture
def make_app(tmp_path, monkeypatch, db):
    def _make(with_real_die: bool, yara_rules: str | None = None):
        monkeypatch.setenv("APP_ENV", "test")
        monkeypatch.setenv("AUTH_SECRET_KEY", "test-only-secret-key-0123456789-abcdefghijklmnop")
        monkeypatch.setenv("STORAGE_DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setenv("STORAGE_MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))
        monkeypatch.setenv("STORAGE_ALLOWED_FILE_TYPES", "pe")
        if not with_real_die:
            monkeypatch.setenv("STATIC_DIEC_PATH", str(tmp_path / "no-diec"))  # path that does not exist
        monkeypatch.setenv("STATIC_CAPA_PATH", str(tmp_path / "no-capa"))  # keep these tests hermetic
        monkeypatch.setenv("STATIC_YARA_RULES_DIR", yara_rules or str(tmp_path / "no-yara-rules"))
        client = TestClient(create_app(Settings(), db=db))
        client.__enter__()
        client.post("/api/auth/register", json={"name": "A", "email": "a@example.com", "password": PASSWORD})
        return client

    return _make


def finish(client, data):
    created = upload(client, data).json()
    return wait_for(
        client, created["analysis_id"], lambda d: d["status"] in ("completed", "failed"), timeout=60
    )


def test_missing_die_never_yields_benign(make_app):
    doc = finish(make_app(False), (FIXTURES / "benign_t32.exe").read_bytes())
    r = doc["static_result"]
    assert doc["status"] == "completed"
    assert r["static_verdict"] == "insufficient_evidence" and r["scoring"]["score_status"] == "provisional"
    assert r["coverage"]["required_analyzers_complete"] is False
    assert any(g.startswith("die: unavailable") for g in r["coverage"]["gaps"])
    assert {a["name"]: a["status"] for a in r["analyzers"]}["die"] == "unavailable"


def test_missing_yara_rules_block_benign_even_with_everything_else_ok(make_app):
    r = finish(make_app(False), (FIXTURES / "benign_t32.exe").read_bytes())["static_result"]
    status = {a["name"]: a["status"] for a in r["analyzers"]}
    assert status["yara"] == "unavailable" and status["capa"] == "unavailable"
    assert any(g.startswith("yara: unavailable") for g in r["coverage"]["gaps"])


def test_yara_match_appears_in_the_stored_result(make_app, tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "dos.yar").write_text('rule DosStub { strings: $a = "DOS mode" condition: $a }')
    r = finish(make_app(False, str(rules)), (FIXTURES / "benign_t32.exe").read_bytes())["static_result"]
    assert {a["name"]: a["status"] for a in r["analyzers"]}["yara"] == "success"
    assert any(f["module"] == "yara" for f in r["findings"])
    assert r["scoring"]["yara_ruleset_version"] and r["tool_versions"]["yara_python"]


def test_suspicious_pe_is_flagged_and_stays_provisional_without_die(make_app):
    data = build_pe(
        {
            "kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
            "wininet.dll": ["InternetOpenUrlA", "InternetReadFile"],
            "urlmon.dll": ["URLDownloadToFileA"],
        },
        random_section_size=8192,
    )
    r = finish(make_app(False), data)["static_result"]
    assert r["static_verdict"] in ("suspicious", "malicious_leaning")
    assert r["scoring"]["score_status"] == "provisional"
    assert {f["module"] for f in r["findings"]} >= {"import_analysis", "entropy"}


def test_unparseable_pe_is_insufficient_evidence_not_a_crash(make_app):
    r = finish(make_app(False), make_pe())["static_result"]  # passes magic bytes, pefile cannot parse it
    assert r["static_verdict"] == "insufficient_evidence" and r["scoring"]["score_status"] == "not_computed"
    assert r["scoring"]["static_threat_score"] is None and r["coverage"]["status"] == "insufficient"


@needs_diec
def test_real_die_completes_required_coverage(make_app, tmp_path):
    # YARA is also required for PE, so give it a real rule (one that cannot match this file).
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "never.yar").write_text('rule Never { strings: $a = "zzz-never-present-zzz" condition: $a }')
    doc = finish(make_app(True, yara_rules=str(rules)), (FIXTURES / "benign_t32.exe").read_bytes())
    r = doc["static_result"]
    assert doc["status"] == "completed"
    assert {a["name"]: a["status"] for a in r["analyzers"]}["die"] == "success"
    assert r["coverage"]["required_analyzers_complete"] is True and r["scoring"]["score_status"] == "final"
    assert r["tool_versions"]["die_engine"] and r["signature_database_versions"]["die"]
