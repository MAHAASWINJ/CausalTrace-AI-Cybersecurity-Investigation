"""CausalTrace AI — FastAPI application entrypoint."""
from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api import admin, anomaly, auth, dashboard, events, investigations, rag, reports
from app.core.config import get_settings
from app.core.database import SessionLocal, engine
from app.core.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from app.core.redis_client import kv_store
from app.models import Role
from app.services import job_handlers
from app.services.job_queue import work

settings = get_settings()
logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("causaltrace")

ROLES = {
    "viewer": ("Read-only access to datasets, investigations and reports", ["read"]),
    "analyst": ("Ingest data, run analyses, manage investigations and reports", ["read", "write", "analyze"]),
    "admin": ("Full access including user management and audit logs", ["read", "write", "analyze", "admin"]),
}


def ensure_roles(db: Session) -> None:
    existing = {r.name for r in db.scalars(select(Role))}
    for name, (desc, perms) in ROLES.items():
        if name not in existing:
            db.add(Role(name=name, description=desc, permissions=perms))
    db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.is_sqlite:  # local/dev convenience; PostgreSQL deployments use Alembic migrations
        from app.core.database import Base

        Base.metadata.create_all(engine)
        with engine.begin() as conn:  # mirrors migration 0002 for development databases created earlier
            for name in ("ix_security_events_user_name", "ix_security_events_src_ip", "ix_security_events_device"):
                conn.execute(text(f"DROP INDEX IF EXISTS {name}"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_security_events_duplicate_of ON security_events (duplicate_of)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_evidence_nodes_event_id ON evidence_nodes (event_id)"))
    with SessionLocal() as db:
        ensure_roles(db)
        if job_handlers.reindex_if_needed(db):
            logger.info("the embedding model changed: re-embedding the knowledge base in the background")
    logger.info("CausalTrace started env=%s db=%s cache=%s llm=%s", settings.app_env, engine.dialect.name,
                kv_store().backend, settings.llm_provider)
    stop = threading.Event()
    worker = threading.Thread(target=work, args=(stop,), name="job-worker", daemon=True)
    if settings.job_embedded_worker:
        worker.start()
    yield
    stop.set()
    if worker.is_alive():
        worker.join(timeout=10)


app = FastAPI(
    title="CausalTrace AI API",
    version="1.0.0",
    description="Evidence-aware cyberattack reconstruction and investigation platform. "
                "Hypotheses are unconfirmed explanations; counterfactual results are simulations.",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID", "X-Content-SHA256"],
)


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg", "invalid"), "type": e.get("type")} for e in exc.errors()]
    return JSONResponse({"detail": "Validation failed", "errors": errors}, status_code=422)


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception) -> JSONResponse:  # never leak internals
    logger.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


for r in (auth.router, dashboard.router, events.router, anomaly.router, investigations.router, rag.router,
          reports.router, admin.router):
    app.include_router(r, prefix=settings.api_prefix)


@app.get("/health", tags=["health"])
def health() -> dict:
    return {"status": "ok", "service": "causaltrace-api"}


@app.get("/ready", tags=["health"])
def ready() -> JSONResponse:
    checks = {"database": False, "cache": kv_store().ping()}
    try:
        with engine.connect() as c:
            c.execute(text("SELECT 1"))
        checks["database"] = True
    except Exception:
        pass
    ok = checks["database"]
    return JSONResponse({"status": "ready" if ok else "degraded", "checks": checks}, status_code=200 if ok else 503)
