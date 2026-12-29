"""Seed a local CausalTrace instance with sample data.

Usage (from backend/):
    python -m scripts.seed --all                 # everything below
    python -m scripts.seed --admin               # admin from ADMIN_EMAIL / ADMIN_PASSWORD
    python -m scripts.seed --knowledge           # sample knowledge base
    python -m scripts.seed --sample-data               # datasets, model, detection, sample investigations

The admin password is read from the environment and never printed.
"""
from __future__ import annotations

import argparse
import logging
import sys

import httpx
from sqlalchemy import select

from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import hash_password
from app.main import ensure_roles
from app.ml.anomaly_detector import DetectorConfig
from app.models import Anomaly, Dataset, Investigation, Role, SecurityEvent, User
from app.rag.embeddings import fetch_onnx_model, onnx_model_present
from app.research.synthetic import generate
from app.services import anomaly_service, investigation_service
from app.services.evidence_service import active_model
from app.services.ingestion_service import ingest_records
from app.services.knowledge_service import seed_knowledge_base

log = logging.getLogger("seed")


def seed_admin(db) -> User | None:
    s = get_settings()
    if not (s.admin_email and s.admin_password):
        log.warning("ADMIN_EMAIL / ADMIN_PASSWORD not set; skipping admin creation")
        return None
    user = db.scalar(select(User).where(User.email == s.admin_email.lower()))
    admin_role = db.scalar(select(Role).where(Role.name == "admin"))
    if user:
        user.role_id = admin_role.id
        log.info("admin %s already exists (role ensured)", user.email)
    else:
        user = User(email=s.admin_email.lower(), full_name="Administrator", hashed_password=hash_password(s.admin_password),
                    role_id=admin_role.id)
        db.add(user)
        log.info("created admin %s", user.email)
    db.commit()
    return user


def _dataset(db, scenario: str, seed: int, name: str, owner: int | None) -> Dataset:
    existing = db.scalar(select(Dataset).where(Dataset.scenario == scenario, Dataset.seed == seed))
    if existing:
        return existing
    g = generate(scenario, seed=seed)
    ds = Dataset(name=name, description=f"Synthetic '{scenario}' scenario, seed {seed} (labels for evaluation only).",
                 source_type="synthetic", scenario=scenario, seed=seed, status="processing", uploaded_by=owner)
    db.add(ds)
    db.flush()
    rep = ingest_records(db, ds, g.records)
    log.info("dataset %s: %d events", name, rep.accepted)
    return ds


def seed_sample_data(db, owner: int | None) -> None:
    base = _dataset(db, "normal", 1000, "Baseline · normal activity (training)", owner)
    combined = _dataset(db, "combined", 42, "Combined scenario · VPN brute force + multi-stage intrusion", owner)
    contra = _dataset(db, "contradictory", 7, "Scenario · contradictory evidence", owner)
    model = active_model(db)
    if model is None:
        model = anomaly_service.train(db, [base.id], DetectorConfig(), user_id=owner)
        log.info("trained %s %s", model.name, model.version)
    for ds in (combined, contra):
        if not db.scalar(select(Anomaly.id).join(SecurityEvent, SecurityEvent.id == Anomaly.event_id)
                         .where(SecurityEvent.dataset_id == ds.id, Anomaly.model_version_id == model.id).limit(1)):
            res = anomaly_service.detect(db, ds.id, model)
            log.info("detection on %s: %d/%d anomalous", ds.name, res["n_anomalies"], res["n_events"])
    if db.scalar(select(Investigation.id).where(Investigation.title.like("Case:%"))):
        return
    for ds, title in ((combined, "Case: suspicious VPN access and data staging"), (contra, "Case: conflicting telemetry on ws host")):
        top = db.execute(select(SecurityEvent.id).join(Anomaly, Anomaly.event_id == SecurityEvent.id)
                         .where(SecurityEvent.dataset_id == ds.id, Anomaly.model_version_id == model.id)
                         .order_by(Anomaly.score.desc()).limit(12)).scalars().all()
        inv = Investigation(title=title, description="Seeded from the highest-scoring anomalies of a synthetic scenario.",
                            priority="high", created_by=owner, assigned_to=owner)
        db.add(inv)
        db.commit()
        investigation_service.add_events(db, inv, list(top), user_id=owner, reason="seed")
        related = investigation_service.suggest_related(db, inv, limit=200)
        investigation_service.add_events(db, inv, [r["event"]["id"] for r in related], user_id=owner, reason="expansion")
        summary = investigation_service.reconstruct_investigation(db, inv)
        log.info("investigation #%d: %s", inv.id, summary.get("top_hypothesis"))


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--all", action="store_true")
    p.add_argument("--admin", action="store_true")
    p.add_argument("--knowledge", action="store_true")
    p.add_argument("--sample-data", action="store_true")
    a = p.parse_args()
    if not any((a.all, a.admin, a.knowledge, a.sample_data)):
        p.print_help()
        return 1
    if get_settings().is_sqlite:
        Base.metadata.create_all(engine)
    with SessionLocal() as db:
        ensure_roles(db)
        admin = seed_admin(db) if (a.all or a.admin) else None
        if a.all or a.knowledge:
            if get_settings().embedding_backend in ("auto", "onnx") and not onnx_model_present():
                try:
                    fetch_onnx_model()
                except (httpx.HTTPError, OSError, RuntimeError) as exc:
                    log.warning("semantic embedding model not downloaded (%s); search is keyword-based for now", exc)
            added = seed_knowledge_base(db)
            log.info("knowledge base: %d documents added", len(added))
        if a.all or a.sample_data:
            seed_sample_data(db, admin.id if admin else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
