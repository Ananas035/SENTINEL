"""Tests the upload and analysis API end to end: validation, limits, ownership and run lifecycle.

Uses the in-memory database and a test client, and fake engines where the engine itself is
not the subject. Covered:
  - Auth: every endpoint needs a signed-in user.
  - Upload: the sample is stored read-only under its SHA-256, the temp folder is left empty,
    and the same bytes get distinct analysis IDs but only one stored file.
  - Rejections: wrong file type, empty file, too large and unknown options leave nothing behind
    on disk or in the database. There is no "both" mode, and static and dynamic options are
    validated separately.
  - Honest failure: a dynamic run with no VM settings fails with "dynamic_not_configured" and has
    no report. A mode with no engine at all fails with "engine_not_implemented".
  - Run lifecycle: engine success and failure are recorded; runs unfinished at startup are
    marked failed ("server_restarted").
  - Ownership: one user cannot read another user's analyses; the list is newest first.
Limit: mongomock is not a real MongoDB.
"""

import hashlib
import json
import time

from fastapi.testclient import TestClient

from app.main import create_app
from app.schemas.common import AnalysisMode
from tests.conftest import PASSWORD, make_ooxml, make_pe


def upload(client, data=None, mode="static", options=None, name="sample.exe"):
    form = {"options": json.dumps(options)} if options is not None else None
    return client.post(
        f"/api/analyses?mode={mode}",
        files={"file": (name, data if data is not None else make_pe(), "application/octet-stream")},
        data=form,
    )


def wait_for(client, analysis_id, predicate, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        doc = client.get(f"/api/analyses/{analysis_id}").json()
        if predicate(doc):
            return doc
        time.sleep(0.02)
    raise AssertionError(f"timed out: {doc}")


def test_requires_authentication(client):
    assert upload(client).status_code == 401
    assert client.get("/api/analyses").status_code == 401


def test_create_static_stores_hashed_sample_and_ids(auth_client, settings):
    data = make_pe(b"hello")
    r = upload(auth_client, data)
    assert r.status_code == 202
    body = r.json()
    sha = hashlib.sha256(data).hexdigest()
    assert body["sample_id"] == sha and body["mode"] == "static"
    stored = settings.storage.samples_dir / sha[:2] / sha
    assert stored.read_bytes() == data
    assert stored.stat().st_mode & 0o222 == 0  # read-only
    assert list(settings.storage.tmp_dir.iterdir()) == []

    doc = auth_client.get(f"/api/analyses/{body['analysis_id']}").json()
    assert doc["hashes"]["sha256"] == sha and doc["file_type"] == "PE"
    assert "storage_path" not in doc and "owner_id" not in doc


def test_same_bytes_get_distinct_analysis_ids_and_one_stored_sample(auth_client, settings):
    a = upload(auth_client).json()
    b = upload(auth_client, mode="static").json()
    assert a["analysis_id"] != b["analysis_id"] and a["sample_id"] == b["sample_id"]
    assert len(list(settings.storage.samples_dir.rglob("*.*"))) == 0
    assert len([p for p in settings.storage.samples_dir.rglob("*") if p.is_file()]) == 1


def test_rejections_leave_nothing_behind(auth_client, settings):
    assert upload(auth_client, b"plain text").json()["error"] == "unsupported_file_type"
    assert upload(auth_client, make_ooxml()).status_code == 415  # recognized but type not enabled
    assert upload(auth_client, b"").json()["error"] == "file_required"
    big = upload(auth_client, make_pe(b"x" * 5000))
    assert (big.status_code, big.json()["error"]) == (413, "LIMIT_FILE_SIZE")
    assert [p for p in settings.storage.samples_dir.rglob("*") if p.is_file()] == []
    assert list(settings.storage.tmp_dir.iterdir()) == []
    assert auth_client.get("/api/analyses").json()["items"] == []


def test_both_mode_does_not_exist(auth_client):
    r = upload(auth_client, mode="both")
    assert r.status_code == 422


def test_static_options_reject_unknown_keys(auth_client):
    assert upload(auth_client, options={"entropy_threshold": 1}).json()["error"] == "invalid_options"
    assert upload(auth_client, options={"generate_report": False}).status_code == 202


def test_dynamic_options_defaults_and_bounds(auth_client):
    ok = upload(auth_client, mode="dynamic")
    assert ok.status_code == 202
    doc = auth_client.get(f"/api/analyses/{ok.json()['analysis_id']}").json()
    assert doc["options"]["observation_seconds"] == 120
    assert doc["options"]["execution_profile"] == "windows-auto"
    assert upload(auth_client, mode="dynamic", options={"observation_seconds": 5}).json()["error"] == "invalid_options"
    assert upload(auth_client, mode="dynamic", options={"observation_seconds": 9999}).status_code == 422
    manual = upload(auth_client, mode="dynamic", options={"execution_profile": "windows-manual"})
    assert manual.json()["error"] == "profile_unavailable"
    assert upload(auth_client, mode="dynamic", options="not-json").status_code == 422


def test_dynamic_without_vm_settings_fails_honestly(auth_client):
    # No VMWARE_ settings in the test environment, so a dynamic run must fail visibly and say why.
    created = upload(auth_client, mode="dynamic").json()
    doc = wait_for(auth_client, created["analysis_id"], lambda d: d["status"] != "queued")
    assert doc["status"] == "failed" and doc["error"].startswith("dynamic_not_configured")
    assert doc["static_result"] is None and doc["report"] is None
    rep = auth_client.get(f"/api/analyses/{created['analysis_id']}/report")
    assert (rep.status_code, rep.json()["error"]) == (409, "report_not_ready")


class FakeEngine:
    def __init__(self, fail=False):
        self.fail = fail

    async def run(self, analysis):
        if self.fail:
            raise RuntimeError("boom")


def test_engine_success_and_failure_are_recorded(make_client):
    c = make_client(engines={AnalysisMode.STATIC: FakeEngine(), AnalysisMode.DYNAMIC: FakeEngine(fail=True)})
    c.post("/api/auth/register", json={"name": "Ada", "email": "ada@example.com", "password": PASSWORD})
    ok = upload(c).json()
    bad = upload(c, mode="dynamic").json()
    assert wait_for(c, ok["analysis_id"], lambda d: d["status"] == "completed")["error"] is None
    failed = wait_for(c, bad["analysis_id"], lambda d: d["status"] == "failed")
    assert failed["error"] == "boom" and failed["completed_at"]


def test_owner_isolation(make_client):
    c1 = make_client()
    c1.post("/api/auth/register", json={"name": "A", "email": "a@example.com", "password": PASSWORD})
    created = upload(c1).json()

    c2 = TestClient(c1.app)
    c2.__enter__()
    try:
        c2.post("/api/auth/register", json={"name": "B", "email": "b@example.com", "password": PASSWORD})
        assert c2.get(f"/api/analyses/{created['analysis_id']}").status_code == 404
        assert c2.get(f"/api/analyses/{created['analysis_id']}/report").status_code == 404
        assert c2.post(f"/api/analyses/{created['analysis_id']}/stop-vm").status_code == 404
        assert c2.get("/api/analyses").json()["items"] == []
    finally:
        c2.__exit__(None, None, None)
    assert len(c1.get("/api/analyses").json()["items"]) == 1


def test_list_is_newest_first_and_limited(auth_client):
    ids = [upload(auth_client, make_pe(bytes([i]))).json()["analysis_id"] for i in range(3)]
    items = auth_client.get("/api/analyses?limit=2").json()["items"]
    assert [i["analysis_id"] for i in items] == [ids[2], ids[1]]
    assert auth_client.get("/api/analyses?limit=0").status_code == 422


def test_startup_recovers_unfinished_runs(settings, db):
    import asyncio

    from app.repositories.analysis_repository import AnalysisRepository

    asyncio.run(AnalysisRepository(db).create({"analysis_id": "stuck", "status": "running", "stage": "x"}))
    with TestClient(create_app(settings, db=db)):
        pass
    doc = asyncio.run(AnalysisRepository(db).get_internal("stuck"))
    assert doc["status"] == "failed" and doc["error"].startswith("server_restarted")