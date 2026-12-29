"""Test configuration: isolated SQLite database and storage directories per session.

Environment variables are set before the application is imported so cached
settings pick them up. Ground-truth labels in synthetic data are used only by
evaluation assertions, never by the engines under test.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="causaltrace-tests-"))
os.environ.update({
    "APP_ENV": "test",
    "SECRET_KEY": "test-secret-key-that-is-long-enough-for-hs256-0123456789",
    "DATABASE_URL": f"sqlite:///{(_TMP / 'test.db').as_posix()}",
    "DATA_DIR": str(_TMP / "var"),
    "MODEL_DIR": str(_TMP / "models"),
    "REDIS_URL": "",
    "LLM_PROVIDER": "builtin",
    "EMBEDDING_BACKEND": "hashing",
    "RATE_LIMIT_PER_MINUTE": "100000",
    "AUTH_RATE_LIMIT_PER_MINUTE": "100000",
    "DEFAULT_REGISTRATION_ROLE": "analyst",
    "JOB_EMBEDDED_WORKER": "false",  # tests run queued jobs explicitly, see run_jobs
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.redis_client import kv_store  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "Str0ngPassw0rd!"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture(autouse=True)
def _reset_kv():
    store = kv_store()
    if hasattr(store, "clear"):
        store.clear()
    yield


_counter = {"n": 0}


def register_and_login(client: TestClient, role: str | None = None, email: str | None = None) -> dict:
    _counter["n"] += 1
    email = email or f"user{_counter['n']}@example.org"
    r = client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Test User"})
    assert r.status_code == 201, r.text
    if role and role != "analyst":
        from app.core.database import SessionLocal
        from app.models import Role, User

        with SessionLocal() as db:
            u = db.query(User).filter_by(email=email).one()
            u.role_id = db.query(Role).filter_by(name=role).one().id
            db.commit()
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    tok = r.json()["access_token"]
    return {"Authorization": f"Bearer {tok}", "_email": email}


def hdr(h: dict) -> dict:
    return {k: v for k, v in h.items() if not k.startswith("_")}


def run_jobs() -> int:
    """Run every waiting job, as a worker process would."""
    from app.services.job_queue import run_next

    n = 0
    while run_next("test-worker"):
        n += 1
    return n


@pytest.fixture
def analyst(client) -> dict:
    return hdr(register_and_login(client))


@pytest.fixture
def viewer(client) -> dict:
    return hdr(register_and_login(client, role="viewer"))


@pytest.fixture
def admin(client) -> dict:
    return hdr(register_and_login(client, role="admin"))
