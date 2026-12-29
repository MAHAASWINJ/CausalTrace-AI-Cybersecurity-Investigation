"""Durable queue entry for an analysis job (delivery state is kept apart from the job's result)."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.base import utcnow


class JobLease(Base):
    __tablename__ = "job_leases"
    __table_args__ = (Index("ix_job_leases_available_at", "available_at"),)

    job_id: Mapped[int] = mapped_column(ForeignKey("analysis_jobs.id", ondelete="CASCADE"), primary_key=True)
    # The job can be claimed from this time on. A claim moves it into the future and heartbeats keep it
    # there, so the job of a worker that died becomes claimable again by itself.
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    worker_id: Mapped[str | None] = mapped_column(String(100))
    # Compressed input that is too large for the job's parameters (an uploaded file). It is stored here so that
    # a worker on another host can read it, and it disappears with the lease.
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
