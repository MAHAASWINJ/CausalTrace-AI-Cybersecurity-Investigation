"""RAG assistant and knowledge-base management."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.events import _read_limited
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import require_analyst, require_viewer
from app.models import DocumentChunk, Investigation, KnowledgeDocument, User
from app.rag.embeddings import get_embedder
from app.rag.llm import provider_status
from app.schemas import RagQuery, SearchRequest
from app.services import knowledge_service as kb
from app.services import rag_service
from app.services.audit_service import audit

router = APIRouter(tags=["rag"])


@router.post("/rag/query")
def query(body: RagQuery, request: Request, user: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    inv = None
    if body.investigation_id is not None:
        inv = db.get(Investigation, body.investigation_id)
        if inv is None:
            raise HTTPException(404, "Investigation not found")
    res = rag_service.answer(db, body.question, investigation=inv, top_k=body.top_k, source_types=body.source_types,
                             document_ids=body.document_ids, compare_ids=body.compare_investigation_ids)
    audit(db, "rag.query", user_id=user.id, request=request, resource_type="investigation",
          resource_id=body.investigation_id, details={"mode": res["mode"], "n_citations": len(res["citations"]),
                                                      "question_chars": len(body.question),
                                                      "compared": [c["id"] for c in res["case_refs"]]})
    return res


@router.get("/rag/status")
def rag_status(_: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    emb = get_embedder()
    return {
        "llm": provider_status(),
        "embedding": {"backend": get_settings().embedding_backend, "model": emb.name, "dim": emb.dim},
        "vector_store": "pgvector" if db.bind.dialect.name == "postgresql" else "sqlite-json (test/dev fallback)",
        "documents": db.scalar(select(func.count()).select_from(KnowledgeDocument)) or 0,
        "chunks": db.scalar(select(func.count()).select_from(DocumentChunk)) or 0,
        "chunks_current_model": db.scalar(select(func.count()).select_from(DocumentChunk)
                                          .where(DocumentChunk.embedding_model == emb.name)) or 0,
        "flagged_chunks": db.scalar(select(func.count()).select_from(DocumentChunk)
                                    .where(DocumentChunk.injection_suspected.is_(True))) or 0,
    }


@router.get("/knowledge/documents")
def documents(_: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    return [kb.serialize_document(d) for d in db.scalars(select(KnowledgeDocument).order_by(KnowledgeDocument.id.desc()))]


@router.get("/knowledge/documents/{doc_id}")
def document(doc_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    d = db.get(KnowledgeDocument, doc_id)
    if not d:
        raise HTTPException(404, "Document not found")
    return {**kb.serialize_document(d), "chunks": [
        {"id": c.id, "index": c.chunk_index, "section": (c.chunk_metadata or {}).get("section"), "content": c.content,
         "injection_suspected": c.injection_suspected, "injection_reasons": c.injection_reasons,
         "embedding_model": c.embedding_model} for c in sorted(d.chunks, key=lambda c: c.chunk_index)]}


@router.post("/knowledge/upload", status_code=status.HTTP_201_CREATED)
async def upload(request: Request, file: UploadFile = File(...), title: str = Form(default=""),
                 source_type: str = Form(default="upload"), source_url: str = Form(default=""),
                 tags: str = Form(default=""), user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    content = await _read_limited(file, get_settings().max_upload_mb * 1024 * 1024)
    filename = (file.filename or "document.txt").replace("\\", "/").split("/")[-1]
    if source_url and not source_url.startswith(("https://", "http://")):
        raise HTTPException(422, "source_url must be an http(s) URL")
    try:
        # Large documents take a while to chunk and embed; keep the event loop free for other requests.
        doc = await run_in_threadpool(
            kb.ingest_document, db, content=content, filename=filename, title=title or None, source_type=source_type,
            source_url=source_url or None, tags=[t.strip() for t in tags.split(",") if t.strip()][:20], user_id=user.id)
    except kb.KnowledgeError as exc:
        raise HTTPException(422, str(exc)) from None
    audit(db, "knowledge.upload", user_id=user.id, request=request, resource_type="knowledge_document",
          resource_id=doc.id, details={"filename": filename, "chunks": doc.n_chunks, "flags": doc.injection_flags})
    return kb.serialize_document(doc)


@router.delete("/knowledge/documents/{doc_id}", status_code=204)
def delete(doc_id: int, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> None:
    d = db.get(KnowledgeDocument, doc_id)
    if not d:
        raise HTTPException(404, "Document not found")
    db.delete(d)
    db.commit()
    audit(db, "knowledge.delete", user_id=user.id, request=request, resource_type="knowledge_document", resource_id=doc_id)


@router.post("/knowledge/search")
def search(body: SearchRequest, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    hits = rag_service.retrieve(db, body.query, top_k=body.top_k, source_types=body.source_types, min_score=0.0)
    return [{**h.as_citation(f"D{i}"), "vector_score": round(h.vector, 4), "keyword_score": round(h.keyword, 4),
             "content": h.content} for i, h in enumerate(hits, start=1)]


@router.post("/knowledge/reindex")
def reindex(request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    n = 0
    for d in db.scalars(select(KnowledgeDocument)):
        kb.reindex(db, d)
        n += 1
    audit(db, "knowledge.reindex", user_id=user.id, request=request, details={"documents": n})
    return {"reindexed": n, "embedding_model": get_embedder().name}


@router.post("/knowledge/seed")
def seed(request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    added = kb.seed_knowledge_base(db)
    audit(db, "knowledge.seed", user_id=user.id, request=request, details={"added": len(added)})
    return {"added": added}
