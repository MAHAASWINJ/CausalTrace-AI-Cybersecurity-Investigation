"""End-to-end API workflow (in-process): register -> login -> upload -> persistence ->
anomaly detection -> investigation -> graph -> hypotheses -> contradictions ->
counterfactuals -> RAG -> PDF report."""
from __future__ import annotations

import io
import json

from app.research.harness import normalized_rows  # noqa: F401  (documents data origin)
from app.research.synthetic import generate
from tests.conftest import PASSWORD


def test_full_investigation_workflow(client):
    # 1-2. register and log in
    r = client.post("/api/v1/auth/register", json={"email": "e2e@example.org", "password": PASSWORD, "full_name": "E2E"})
    assert r.status_code == 201
    tok = client.post("/api/v1/auth/login", json={"email": "e2e@example.org", "password": PASSWORD}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}

    # 3. upload synthetic security events (JSON) + a separate baseline for training
    baseline = generate("normal", seed=4242)
    incident = generate("contradictory", seed=4243)
    for name, ds in (("baseline.json", baseline), ("incident.json", incident)):
        r = client.post("/api/v1/datasets/upload", headers=h, data={"name": name},
                        files={"file": (name, io.BytesIO(json.dumps(ds.records).encode()), "application/json")})
        assert r.status_code == 201, r.text
    datasets = {d["name"]: d for d in client.get("/api/v1/datasets", headers=h).json()}
    base_id, inc_id = datasets["baseline.json"]["id"], datasets["incident.json"]["id"]

    # 4. verify persistence
    page = client.get(f"/api/v1/events?dataset_id={inc_id}&page_size=1", headers=h).json()
    assert page["total"] == len(incident.records) - 0 and datasets["incident.json"]["duplicate_count"] > 0

    # 5. anomaly detection
    assert client.post("/api/v1/anomaly/train", headers=h, json={"dataset_ids": [base_id]}).status_code == 200
    det = client.post("/api/v1/anomaly/detect", headers=h, json={"dataset_id": inc_id}).json()
    assert det["n_anomalies"] > 0
    top = client.get(f"/api/v1/anomaly/results?dataset_id={inc_id}&page_size=10", headers=h).json()["items"]

    # 6. investigation + expansion + temporal evidence graph
    inv = client.post("/api/v1/investigations", headers=h, json={
        "title": "Suspicious VPN activity", "priority": "high", "event_ids": [e["id"] for e in top]}).json()
    exp = client.post(f"/api/v1/investigations/{inv['id']}/expand", headers=h, json={"apply": True}).json()
    assert exp["added"] > 0
    summary = client.post(f"/api/v1/investigations/{inv['id']}/reconstruct", headers=h).json()
    assert summary["n_hypotheses"] >= 2 and summary["n_relationships"] > 0
    graph = client.get(f"/api/v1/investigations/{inv['id']}/graph", headers=h).json()
    node_ids = {n["id"] for n in graph["nodes"]}
    assert graph["edges"] and all(e["source"] in node_ids and e["target"] in node_ids for e in graph["edges"])
    assert {"event", "user", "ip"} <= {n["type"] for n in graph["nodes"]}

    # 7-8. multiple hypotheses with supporting and contradicting evidence
    hyps = client.get(f"/api/v1/investigations/{inv['id']}/hypotheses", headers=h).json()
    assert len(hyps) >= 2 and hyps[0]["rank"] == 1
    assert {x["role"] for hy in hyps for x in hy["evidence"]} == {"supporting", "contradicting"}
    assert any(not hy["is_benign_explanation"] for hy in hyps) and any(hy["is_benign_explanation"] for hy in hyps)
    rel = client.get(f"/api/v1/investigations/{inv['id']}/reliability", headers=h).json()
    assert any(r["contradictions"] for r in rel)
    tl = client.get(f"/api/v1/investigations/{inv['id']}/timeline", headers=h).json()
    assert [e["timestamp"] for e in tl if e["timestamp"]] == sorted(e["timestamp"] for e in tl if e["timestamp"])

    # 9. counterfactual analysis
    imp = client.post(f"/api/v1/investigations/{inv['id']}/counterfactual/importance", headers=h).json()
    assert imp["simulated"] and imp["events"]
    exc = client.post(f"/api/v1/investigations/{inv['id']}/counterfactual/exclusion", headers=h,
                      json={"entities": ["ip:203.0.113.45"]}).json()
    assert exc["comparison"]["rows"]
    ts = client.post(f"/api/v1/investigations/{inv['id']}/counterfactual/timestamps", headers=h,
                     json={"samples": 5}).json()
    assert "top_rank_stability" in ts
    assert len(client.get(f"/api/v1/investigations/{inv['id']}/counterfactual", headers=h).json()) == 3

    # 10. RAG assistant grounded in the investigation
    client.post("/api/v1/knowledge/seed", headers=h)
    ans = client.post("/api/v1/rag/query", headers=h, json={
        "question": "Explain the reconstructed incident. What evidence contradicts it?",
        "investigation_id": inv["id"]}).json()
    assert ans["evidence_refs"] and ans["hypothesis_refs"]
    assert "Possible explanations (hypotheses" in ans["answer"] and "[H1]" in ans["answer"]
    assert not ans["grounding"]["invalid_citations_removed"]

    # 11. PDF report
    rep = client.post(f"/api/v1/investigations/{inv['id']}/reports", headers=h)
    assert rep.status_code == 201, rep.text
    pdf = client.get(rep.json()["download_url"], headers=h)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and len(pdf.content) > 5000
    assert pdf.headers["X-Content-SHA256"] == rep.json()["sha256"]

    # dashboard reflects the work
    dash = client.get("/api/v1/dashboard/summary", headers=h).json()
    assert dash["totals"]["events"] >= len(incident.records) and dash["totals"]["active_investigations"] >= 1
    assert dash["totals"]["evidence_correlations"] > 0
