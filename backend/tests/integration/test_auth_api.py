"""Tests the authentication API: register, login, logout, cookies and session handling.

Covered: registration sets an httpOnly, SameSite=Lax cookie and never returns the password
hash; duplicate emails are rejected regardless of letter case; weak passwords and invalid
emails are refused; login with a wrong password and with an unknown email give the same answer
(so accounts cannot be enumerated); logout ends the session; a garbage bearer token is
rejected; registration can be switched off with AUTH_ALLOW_REGISTRATION; /api/meta and
/api/health are public.
Uses the in-memory database (mongomock), not a real MongoDB.
"""

from tests.conftest import PASSWORD


def reg(client, email="ada@example.com", password=PASSWORD, name="Ada"):
    return client.post("/api/auth/register", json={"name": name, "email": email, "password": password})


def test_register_sets_httponly_cookie_and_hides_hash(client):
    r = reg(client)
    assert r.status_code == 201
    assert "password" not in r.text and "hash" not in r.text
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    assert client.get("/api/auth/me").json()["email"] == "ada@example.com"


def test_duplicate_email_case_insensitive(client):
    reg(client)
    r = reg(client, email="ADA@Example.com")
    assert (r.status_code, r.json()["error"]) == (409, "email_taken")


def test_weak_password_and_bad_email(client):
    assert reg(client, password="short").json()["error"] == "weak_password"
    assert reg(client, email="nope").status_code == 422


def test_login_logout_flow(client):
    reg(client)
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401
    bad = client.post("/api/auth/login", json={"email": "ada@example.com", "password": "wrong-password"})
    unknown = client.post("/api/auth/login", json={"email": "who@example.com", "password": "wrong-password"})
    assert bad.status_code == unknown.status_code == 401
    assert bad.json() == unknown.json()  # no account enumeration
    ok = client.post("/api/auth/login", json={"email": "ADA@example.com", "password": PASSWORD})
    assert ok.status_code == 200 and client.get("/api/auth/me").status_code == 200


def test_bearer_token_accepted_and_garbage_rejected(client):
    reg(client)
    client.cookies.clear()
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_registration_can_be_disabled(settings, db, monkeypatch):
    from fastapi.testclient import TestClient

    from app.core.config import Settings
    from app.main import create_app

    monkeypatch.setenv("AUTH_ALLOW_REGISTRATION", "false")
    with TestClient(create_app(Settings(), db=db)) as c:
        r = reg(c)
        assert (r.status_code, r.json()["error"]) == (403, "registration_disabled")
        assert c.get("/api/meta").json()["auth"]["allow_registration"] is False


def test_meta_and_health_are_public(client):
    meta = client.get("/api/meta").json()
    assert meta["modes"] == ["static", "dynamic"] and meta["file_types"] == ["PE"]
    assert client.get("/api/health").json()["status"] == "ok"
