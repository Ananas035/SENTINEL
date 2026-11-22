"""Shared test fixtures: settings, in-memory database, app client, sample file builders."""

from __future__ import annotations

import io
import struct
import zipfile

import pytest
from fastapi.testclient import TestClient
from mongomock_motor import AsyncMongoMockClient

from app.core.config import Settings
from app.main import create_app

PASSWORD = "correct horse battery"


def make_pe(extra: bytes = b"") -> bytes:
    header = bytearray(64)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    return bytes(header) + b"PE\x00\x00" + b"\x00" * 200 + extra


def make_ooxml() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w/>")
    return buf.getvalue()


@pytest.fixture
def settings(tmp_path, monkeypatch) -> Settings:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("AUTH_SECRET_KEY", "test-only-secret-key-0123456789-abcdefghijklmnop")
    monkeypatch.setenv("STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("STORAGE_MAX_UPLOAD_BYTES", "4096")
    monkeypatch.setenv("STORAGE_ALLOWED_FILE_TYPES", "pe")
    return Settings()


@pytest.fixture
def db():
    return AsyncMongoMockClient()["sentinel_test"]


@pytest.fixture
def make_client(settings, db):
    clients: list[TestClient] = []

    def _make(engines=None, shared_db=None) -> TestClient:
        client = TestClient(create_app(settings, db=shared_db or db, engines=engines))
        client.__enter__()
        clients.append(client)
        return client

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client) -> TestClient:
    return make_client()


@pytest.fixture
def auth_client(client) -> TestClient:
    r = client.post("/api/auth/register", json={"name": "Ada", "email": "ada@example.com", "password": PASSWORD})
    assert r.status_code == 201, r.text
    return client
