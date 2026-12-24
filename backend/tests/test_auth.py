from __future__ import annotations

import jwt

from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from tests.conftest import PASSWORD, hdr, register_and_login


def test_password_hashing_uses_argon2():
    h = hash_password("CorrectHorse9Battery")
    assert h.startswith("$argon2id$")
    assert verify_password("CorrectHorse9Battery", h)
    assert not verify_password("wrong", h)
    assert not verify_password("x", "not-a-hash")


def test_register_login_me(client):
    h = register_and_login(client, email="alice@example.org")
    r = client.get("/api/v1/auth/me", headers=hdr(h))
    assert r.status_code == 200
    body = r.json()
    assert body["email"] == "alice@example.org"
    assert body["role"] == "analyst"
    assert "hashed_password" not in body


def test_register_rejects_weak_password_and_duplicates(client):
    r = client.post("/api/v1/auth/register", json={"email": "weak@example.org", "password": "short"})
    assert r.status_code == 422
    r = client.post("/api/v1/auth/register", json={"email": "weak@example.org", "password": "alllowercase123"})
    assert r.status_code == 422
    assert client.post("/api/v1/auth/register", json={"email": "dup@example.org", "password": PASSWORD}).status_code == 201
    r = client.post("/api/v1/auth/register", json={"email": "DUP@example.org", "password": PASSWORD})
    assert r.status_code == 409


def test_login_failure_is_generic(client):
    client.post("/api/v1/auth/register", json={"email": "bob@example.org", "password": PASSWORD})
    a = client.post("/api/v1/auth/login", json={"email": "bob@example.org", "password": "Wrong-Passw0rd"})
    b = client.post("/api/v1/auth/login", json={"email": "nobody@example.org", "password": "Wrong-Passw0rd"})
    assert a.status_code == b.status_code == 401
    assert a.json()["detail"] == b.json()["detail"]


def test_token_validation(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
    forged = jwt.encode({"sub": "1", "role": "admin", "exp": 9999999999, "iat": 1, "jti": "x", "iss": "causaltrace-ai"},
                        "wrong-key-wrong-key-wrong-key-wrong-key", algorithm="HS256")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    none_alg = jwt.encode({"sub": "1", "exp": 9999999999, "iat": 1, "jti": "y", "iss": "causaltrace-ai"}, None,
                          algorithm="none")
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {none_alg}"}).status_code == 401


def test_logout_revokes_token(client):
    h = hdr(register_and_login(client))
    assert client.get("/api/v1/auth/me", headers=h).status_code == 200
    assert client.post("/api/v1/auth/logout", headers=h).status_code == 204
    assert client.get("/api/v1/auth/me", headers=h).status_code == 401


def test_profile_update_and_password_change(client):
    raw = register_and_login(client)
    h = hdr(raw)
    r = client.patch("/api/v1/auth/me", headers=h, json={"full_name": "New Name", "bio": "SOC analyst"})
    assert r.status_code == 200 and r.json()["full_name"] == "New Name"
    r = client.patch("/api/v1/auth/me", headers=h, json={"current_password": "bad", "new_password": "An0therStrongOne"})
    assert r.status_code == 400
    r = client.patch("/api/v1/auth/me", headers=h, json={"current_password": PASSWORD, "new_password": "An0therStrongOne"})
    assert r.status_code == 200
    assert client.post("/api/v1/auth/login", json={"email": raw["_email"], "password": "An0therStrongOne"}).status_code == 200


def test_auth_rate_limit(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "auth_rate_limit_per_minute", 3)
    codes = [client.post("/api/v1/auth/login", json={"email": "rl@example.org", "password": "Whatever123A"}).status_code
             for _ in range(5)]
    assert codes[:3] == [401, 401, 401]
    assert 429 in codes[3:]


def test_security_headers(client):
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "X-Request-ID" in r.headers
