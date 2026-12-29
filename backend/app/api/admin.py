from __future__ import annotations

import platform
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.auth import user_out
from app.core.database import get_db
from app.core.deps import require_admin
from app.core.redis_client import kv_store
from app.models import (
    AuditLog,
    Dataset,
    DocumentChunk,
    Hypothesis,
    Investigation,
    InvestigationReport,
    KnowledgeDocument,
    ModelVersion,
    Role,
    SecurityEvent,
    User,
)
from app.rag.embeddings import get_embedder
from app.rag.llm import provider_status
from app.schemas import AdminUserUpdate
from app.services.anomaly_service import serialize_model
from app.services.audit_service import audit
from app.services.job_queue import queue_status

router = APIRouter(prefix="/admin", tags=["administration"])
STARTED = datetime.now(UTC)


@router.get("/users")
def users(_: User = Depends(require_admin), db: Session = Depends(get_db)) -> list[dict]:
    return [user_out(u).model_dump(mode="json") for u in db.scalars(select(User).order_by(User.id))]


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: AdminUserUpdate, request: Request, admin: User = Depends(require_admin),
                db: Session = Depends(get_db)) -> dict:
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id and (body.role not in (None, "admin") or body.is_active is False):
        raise HTTPException(400, "Administrators cannot demote or deactivate themselves")
    if body.role:
        u.role_id = db.scalar(select(Role.id).where(Role.name == body.role))
    if body.is_active is not None:
        u.is_active = body.is_active
    db.commit()
    db.refresh(u)
    audit(db, "admin.user_update", user_id=admin.id, request=request, resource_type="user", resource_id=u.id,
          details=body.model_dump(exclude_none=True))
    return user_out(u).model_dump(mode="json")


@router.get("/audit-logs")
def audit_logs(action: str | None = Query(default=None, max_length=64), user_id: int | None = None,
               status: str | None = Query(default=None, max_length=16), page: int = Query(1, ge=1),
               page_size: int = Query(50, ge=1, le=200), _: User = Depends(require_admin),
               db: Session = Depends(get_db)) -> dict:
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action))
    if user_id:
        stmt = stmt.where(AuditLog.user_id == user_id)
    if status:
        stmt = stmt.where(AuditLog.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    emails = dict(db.execute(select(User.id, User.email)).all())
    rows = db.scalars(stmt.order_by(AuditLog.id.desc()).offset((page - 1) * page_size).limit(page_size))
    return {"total": total, "page": page, "page_size": page_size, "items": [
        {"id": a.id, "user_id": a.user_id, "user_email": emails.get(a.user_id), "action": a.action,
         "resource_type": a.resource_type, "resource_id": a.resource_id, "status": a.status, "details": a.details,
         "ip_address": a.ip_address, "created_at": a.created_at.isoformat()} for a in rows]}


@router.get("/system")
def system(_: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    def count(m) -> int:
        return db.scalar(select(func.count()).select_from(m)) or 0

    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    emb = get_embedder()
    return {
        "uptime_seconds": int((datetime.now(UTC) - STARTED).total_seconds()),
        "python": platform.python_version(),
        "database": {"dialect": db.bind.dialect.name, "ok": db_ok},
        "cache": {"backend": kv_store().backend, "ok": kv_store().ping()},
        "counts": {"users": count(User), "datasets": count(Dataset), "events": count(SecurityEvent),
                   "investigations": count(Investigation), "hypotheses": count(Hypothesis),
                   "reports": count(InvestigationReport), "documents": count(KnowledgeDocument),
                   "chunks": count(DocumentChunk), "audit_logs": count(AuditLog)},
        "models": [serialize_model(m) for m in db.scalars(select(ModelVersion).order_by(ModelVersion.id.desc()).limit(10))],
        "knowledge_base": {"documents": count(KnowledgeDocument), "chunks": count(DocumentChunk),
                           "embedding_model": emb.name,
                           "flagged_chunks": db.scalar(select(func.count()).select_from(DocumentChunk)
                                                       .where(DocumentChunk.injection_suspected.is_(True))) or 0},
        "llm": provider_status(),
        "jobs": queue_status(db),
    }
