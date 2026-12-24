from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, JSONType
from app.models.base import TimestampMixin, UpdatedMixin

SEVERITIES = ("info", "low", "medium", "high", "critical")


class Dataset(UpdatedMixin, Base):
    __tablename__ = "datasets"
    __table_args__ = (
        CheckConstraint("status in ('pending','processing','completed','failed')", name="ck_dataset_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)  # upload_csv / upload_json / synthetic
    original_filename: Mapped[str | None] = mapped_column(String(255))
    file_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    validation_errors: Mapped[list] = mapped_column(JSONType, default=list)
    scenario: Mapped[str | None] = mapped_column(String(64))
    seed: Mapped[int | None] = mapped_column(Integer)
    has_ground_truth: Mapped[bool] = mapped_column(Boolean, default=False)
    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    events: Mapped[list[SecurityEvent]] = relationship(
        back_populates="dataset", cascade="all, delete-orphan", passive_deletes=True
    )


class SecurityEvent(Base):
    """A normalized security event. ``raw`` preserves the original record verbatim.

    ``gt_*`` columns hold optional ground-truth labels supplied with research
    datasets. They are used exclusively for evaluation and must never be read
    by detection, correlation or hypothesis engines.
    """

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(f"severity in {SEVERITIES}", name="ck_event_severity"),
        Index("ix_events_dataset_ts", "dataset_id", "timestamp"),
        Index("ix_events_user_ts", "user_name", "timestamp"),
        Index("ix_events_srcip_ts", "src_ip", "timestamp"),
        Index("ix_events_device_ts", "device", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"), nullable=False)
    event_uid: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    timestamp_raw: Mapped[str | None] = mapped_column(String(64))
    timestamp_quality: Mapped[str] = mapped_column(String(16), default="exact")
    source: Mapped[str] = mapped_column(String(32), index=True, default="unknown")
    source_host: Mapped[str | None] = mapped_column(String(128))
    event_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(10), index=True, default="info")
    user_name: Mapped[str | None] = mapped_column(String(128))  # indexed by ix_events_user_ts
    src_ip: Mapped[str | None] = mapped_column(String(45))  # indexed by ix_events_srcip_ts
    dst_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    device: Mapped[str | None] = mapped_column(String(128))  # indexed by ix_events_device_ts
    process: Mapped[str | None] = mapped_column(String(255))
    parent_process: Mapped[str | None] = mapped_column(String(255))
    file_path: Mapped[str | None] = mapped_column(String(512))
    resource: Mapped[str | None] = mapped_column(String(255))
    action: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str | None] = mapped_column(String(32))
    session_id: Mapped[str | None] = mapped_column(String(128), index=True)
    bytes_out: Mapped[int | None] = mapped_column(BigInteger)
    message: Mapped[str | None] = mapped_column(Text)
    raw: Mapped[dict] = mapped_column(JSONType, default=dict)
    content_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    is_duplicate: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Indexed so deleting events does not scan the whole table for rows that point at them.
    duplicate_of: Mapped[int | None] = mapped_column(ForeignKey("security_events.id", ondelete="SET NULL"), index=True)
    gt_malicious: Mapped[bool | None] = mapped_column(Boolean)
    gt_incident: Mapped[str | None] = mapped_column(String(64))
    gt_stage: Mapped[str | None] = mapped_column(String(64))
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    dataset: Mapped[Dataset] = relationship(back_populates="events")
    entities: Mapped[list[ExtractedEntity]] = relationship(
        back_populates="event", cascade="all, delete-orphan", passive_deletes=True
    )


class ExtractedEntity(TimestampMixin, Base):
    __tablename__ = "extracted_entities"
    __table_args__ = (Index("ix_entity_type_value", "entity_type", "value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), index=True)
    entity_type: Mapped[str] = mapped_column(String(24), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    raw_value: Mapped[str] = mapped_column(String(512), nullable=False)
    role: Mapped[str] = mapped_column(String(24), default="related")
    match_confidence: Mapped[float] = mapped_column(Float, default=1.0)
    normalization: Mapped[str] = mapped_column(String(128), default="exact")

    event: Mapped[SecurityEvent] = relationship(back_populates="entities")


class AnalysisJob(TimestampMixin, Base):
    __tablename__ = "analysis_jobs"
    __table_args__ = (
        CheckConstraint("status in ('queued','running','completed','failed')", name="ck_job_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False)
    params: Mapped[dict] = mapped_column(JSONType, default=dict)
    result: Mapped[dict | None] = mapped_column(JSONType)
    error: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
