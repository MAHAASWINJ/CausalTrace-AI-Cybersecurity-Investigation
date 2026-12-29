"""Semantic embeddings, free phrasing, and the check of AI-written answers."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models import DocumentChunk
from app.rag import embeddings, llm
from app.rag.claims import check_claims
from app.services import job_handlers, knowledge_service
from app.services.rag_service import _intent, question_concepts
from tests.conftest import run_jobs

SOURCES = {
    "E1": "2026-06-02 02:14 login_success user=anna.keller src=203.0.113.9 device=WS-014 process=powershell.exe",
    "E2": "2026-06-02 02:20 network_connection device=SRV-03 dst=198.51.100.7",
    "D1": "MITRE ATT&CK T1110 Brute Force. Repeated failed logons.",
}


@pytest.fixture
def semantic(monkeypatch):
    if not embeddings.onnx_model_present():
        pytest.skip("semantic model not downloaded (python -m scripts.fetch_models)")
    monkeypatch.setattr(get_settings(), "embedding_backend", "onnx")
    embeddings.get_embedder.cache_clear()
    yield embeddings.get_embedder()
    embeddings.get_embedder.cache_clear()


def test_semantic_model_understands_synonyms(semantic):
    q, near, far = semantic.embed(["the intruder smuggled files out", "data exfiltration to an external host",
                                   "routine printer maintenance"])
    assert len(q) == 384 and sum(x * x for x in q) == pytest.approx(1, abs=1e-3)
    assert embeddings.cosine(q, near) > embeddings.cosine(q, far) + 0.1


@pytest.mark.parametrize(("question", "topic"), [
    ("Was anything smuggled out of the building electronically?", "data exfiltration"),
    ("Has the audit trail been wiped?", "defense evasion"), ("Can they get back in later?", "persistence")])
def test_free_phrasing_is_recognised(semantic, question, topic):
    assert topic in question_concepts(question)


def test_unrelated_questions_match_no_topic(semantic):
    assert question_concepts("How is the weather today?") == [] and _intent("How is the weather today?") == set()


def test_keywords_still_work_without_the_model():
    assert question_concepts("Were the backups encrypted by ransomware?") == ["ransomware"]


def test_switching_the_model_reembeds_in_the_background(semantic, client, monkeypatch):
    db = SessionLocal()
    monkeypatch.setattr(get_settings(), "embedding_backend", "hashing")
    embeddings.get_embedder.cache_clear()
    doc = knowledge_service.ingest_document(db, content=b"# Note\n\nAttackers copy archives to cloud storage.",
                                            filename="switch-test.md", source_type="documentation")
    before = [(c.id, c.content) for c in doc.chunks]
    monkeypatch.setattr(get_settings(), "embedding_backend", "onnx")
    embeddings.get_embedder.cache_clear()
    assert job_handlers.reindex_if_needed(db) and not job_handlers.reindex_if_needed(db)  # queued once
    run_jobs()
    db.expire_all()
    rows = db.scalars(select(DocumentChunk).where(DocumentChunk.document_id == doc.id)).all()
    assert [(c.id, c.content) for c in rows] == before and {c.embedding_model for c in rows} == {semantic.name}
    assert not knowledge_service.stale_documents(db)
    db.delete(doc)
    db.commit()
    # the other tests share these documents and search with the hashing model
    monkeypatch.setattr(get_settings(), "embedding_backend", "hashing")
    embeddings.get_embedder.cache_clear()
    if job_handlers.reindex_if_needed(db):
        run_jobs()
    db.expire_all()
    assert not knowledge_service.stale_documents(db)
    db.close()


def test_invented_details_are_removed():
    text, report = check_claims("anna.keller logged on from 203.0.113.9 [E1]. The host 10.9.9.9 was also attacked [E1]. "
                                "This matches T1110 [D1].", SOURCES)
    assert "10.9.9.9" not in text and "203.0.113.9" in text and "T1110" in text
    assert report["unsupported"][0]["facts"] == "10.9.9.9" and report["facts_checked"] == 4


def test_partial_values_do_not_count_as_support():
    text, _ = check_claims("Traffic went to 198.51.100.70.\n\nThe address was 98.51.100.7.", SOURCES)
    assert text == ""


def test_wrong_citation_and_overclaiming_are_reported():
    _, report = check_claims("SRV-03 contacted 198.51.100.7 [E1]. It is confirmed that this was an attack.", SOURCES)
    assert "198.51.100.7" in report["miscited"][0]["facts"] and len(report["overclaims"]) == 1
    _, report = check_claims("This has not been confirmed.", SOURCES)
    assert not report["overclaims"]


def test_ai_answer_is_checked_end_to_end(client, analyst, monkeypatch):
    client.post("/api/v1/knowledge/seed", headers=analyst)
    monkeypatch.setattr(get_settings(), "llm_provider", "ollama")
    monkeypatch.setattr(llm, "provider_status", lambda: {"provider": "ollama", "model": "m", "configured": True})
    monkeypatch.setattr(llm, "generate", lambda system, user: llm.LLMResult(
        "Limit failed logons and require MFA [D1].\n\nBlock the address 192.0.2.77 [D1].", "ollama", "m"))
    r = client.post("/api/v1/rag/query", headers=analyst, json={"question": "How should brute force be mitigated?"}).json()
    assert "MFA" in r["answer"] and "192.0.2.77" not in r["answer"]
    assert any("192.0.2.77" in w for w in r["warnings"]) and r["mode"].startswith("llm:")
    monkeypatch.setattr(llm, "generate", lambda system, user: llm.LLMResult("Block 192.0.2.77 [D1].", "ollama", "m"))
    r = client.post("/api/v1/rag/query", headers=analyst, json={"question": "How should brute force be mitigated?"}).json()
    assert r["mode"] == "builtin-rules" and "192.0.2.77" not in r["answer"]


def test_ai_answers_about_a_case_end_with_the_counted_facts(client, analyst, monkeypatch):
    ds = client.post("/api/v1/datasets/generate", headers=analyst, json={"scenario": "suspicious_auth", "seed": 77}).json()["dataset"]
    events = client.get(f"/api/v1/events?dataset_id={ds['id']}&event_type=login_failure&page_size=60", headers=analyst).json()["items"]
    inv = client.post("/api/v1/investigations", headers=analyst,
                      json={"title": "Case", "priority": "high", "event_ids": [e["id"] for e in events]}).json()
    client.post(f"/api/v1/investigations/{inv['id']}/reconstruct", headers=analyst)
    monkeypatch.setattr(llm, "provider_status", lambda: {"provider": "ollama", "model": "m", "configured": True})
    monkeypatch.setattr(llm, "generate", lambda system, user: llm.LLMResult("The evidence does not show this.", "ollama", "m"))
    r = client.post("/api/v1/rag/query", headers=analyst,
                    json={"question": "Whose account was attacked?", "investigation_id": inv["id"]}).json()
    assert "counted by rules" in r["answer"] and "- Accounts: " in r["answer"] and "Failed logons: " in r["answer"]
