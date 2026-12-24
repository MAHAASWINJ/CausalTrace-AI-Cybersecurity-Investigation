from __future__ import annotations

import io


def test_viewer_is_read_only(client, viewer):
    assert client.get("/api/v1/datasets", headers=viewer).status_code == 200
    r = client.post("/api/v1/datasets/generate", headers=viewer, json={"scenario": "normal"})
    assert r.status_code == 403
    files = {"file": ("e.csv", io.BytesIO(b"timestamp,event_type,user\n2026-01-01T00:00:00Z,login_success,a\n"), "text/csv")}
    assert client.post("/api/v1/datasets/upload", headers=viewer, files=files).status_code == 403
    assert client.post("/api/v1/investigations", headers=viewer, json={"title": "nope"}).status_code == 403


def test_admin_endpoints_require_admin(client, analyst, admin):
    for path in ("/api/v1/admin/users", "/api/v1/admin/audit-logs", "/api/v1/admin/system"):
        assert client.get(path, headers=analyst).status_code == 403
        assert client.get(path, headers=admin).status_code == 200


def test_unauthenticated_requests_rejected(client):
    for path in ("/api/v1/dashboard/summary", "/api/v1/events", "/api/v1/investigations", "/api/v1/reports"):
        assert client.get(path).status_code == 401


def test_admin_can_change_roles_but_not_demote_self(client, admin):
    users = client.get("/api/v1/admin/users", headers=admin).json()
    me = client.get("/api/v1/auth/me", headers=admin).json()
    other = next(u for u in users if u["id"] != me["id"])
    r = client.patch(f"/api/v1/admin/users/{other['id']}", headers=admin, json={"role": "viewer"})
    assert r.status_code == 200 and r.json()["role"] == "viewer"
    r = client.patch(f"/api/v1/admin/users/{me['id']}", headers=admin, json={"role": "viewer"})
    assert r.status_code == 400


def test_audit_log_records_actions(client, admin):
    client.post("/api/v1/auth/login", json={"email": "ghost@example.org", "password": "Nope12345678"})
    logs = client.get("/api/v1/admin/audit-logs?action=auth.login&status=failure", headers=admin).json()
    assert logs["total"] >= 1
    assert all(i["action"] == "auth.login" and i["status"] == "failure" for i in logs["items"])
