from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base, JSONType
from app.models.base import TimestampMixin, UpdatedMixin


class Investigation(UpdatedMixin, Base):
    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint("status in ('open','in_progress','closed','archived')", name="ck_inv_status"),
        CheckConstraint("priority in ('low','medium','high','critical')", name="ck_inv_priority"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="open", nullable=False, index=True)
    priority: Mapped[str] = mapped_column(String(10), default="medium", nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    assigned_to: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    config: Mapped[dict] = mapped_column(JSONType, default=dict)
    summary: Mapped[dict] = mapped_column(JSONType, default=dict)
    notes: Mapped[str] = mapped_column(Text, default="")
    last_reconstructed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    events: Mapped[list[InvestigationEvent]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", passive_deletes=True
    )
    hypotheses: Mapped[list[Hypothesis]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", passive_deletes=True,
        order_by="Hypothesis.rank",
    )


class InvestigationEvent(Base):
    __tablename__ = "investigation_events"
    __table_args__ = (UniqueConstraint("investigation_id", "event_id", name="uq_inv_event"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), index=True)
    added_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reason: Mapped[str] = mapped_column(String(32), default="manual")  # manual / expansion / seed
    relevance: Mapped[float | None] = mapped_column(Float)
    note: Mapped[str | None] = mapped_column(Text)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    investigation: Mapped[Investigation] = relationship(back_populates="events")


class EvidenceNode(TimestampMixin, Base):
    __tablename__ = "evidence_nodes"
    __table_args__ = (UniqueConstraint("investigation_id", "node_key", name="uq_node_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    node_key: Mapped[str] = mapped_column(String(600), nullable=False)
    node_type: Mapped[str] = mapped_column(String(24), nullable=False)
    label: Mapped[str] = mapped_column(String(255), nullable=False)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), index=True)
    attributes: Mapped[dict] = mapped_column(JSONType, default=dict)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EvidenceRelationship(TimestampMixin, Base):
    __tablename__ = "evidence_relationships"
    __table_args__ = (
        CheckConstraint(
            "causal_level in ('structural','temporal_only','associational','mechanistic')", name="ck_rel_level"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    source_node_id: Mapped[int] = mapped_column(ForeignKey("evidence_nodes.id", ondelete="CASCADE"), index=True)
    target_node_id: Mapped[int] = mapped_column(ForeignKey("evidence_nodes.id", ondelete="CASCADE"), index=True)
    relation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    first_ts: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ts: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    supporting_event_ids: Mapped[list] = mapped_column(JSONType, default=list)
    correlation_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    causal_level: Mapped[str] = mapped_column(String(16), default="structural")
    explanation: Mapped[str] = mapped_column(Text, default="")
    score_components: Mapped[dict] = mapped_column(JSONType, default=dict)
    provenance: Mapped[dict] = mapped_column(JSONType, default=dict)


class Hypothesis(TimestampMixin, Base):
    __tablename__ = "hypotheses"
    __table_args__ = (
        CheckConstraint("confidence >= 0 and confidence <= 1", name="ck_hyp_conf"),
        CheckConstraint("status in ('generated','analyst_supported','analyst_rejected')", name="ck_hyp_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    template_key: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    is_benign_explanation: Mapped[bool] = mapped_column(Boolean, default=False)
    mitre_techniques: Mapped[list] = mapped_column(JSONType, default=list)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    uncertainty: Mapped[float] = mapped_column(Float, default=0.0)
    ci_low: Mapped[float] = mapped_column(Float, default=0.0)
    ci_high: Mapped[float] = mapped_column(Float, default=0.0)
    rank: Mapped[int] = mapped_column(Integer, default=0)
    relative_plausibility: Mapped[float] = mapped_column(Float, default=0.0)
    support_score: Mapped[float] = mapped_column(Float, default=0.0)
    contradiction_score: Mapped[float] = mapped_column(Float, default=0.0)
    temporal_consistency: Mapped[float] = mapped_column(Float, default=0.0)
    entity_consistency: Mapped[float] = mapped_column(Float, default=0.0)
    coverage: Mapped[float] = mapped_column(Float, default=0.0)
    missing_evidence: Mapped[list] = mapped_column(JSONType, default=list)
    stage_assignments: Mapped[dict] = mapped_column(JSONType, default=dict)
    reasoning: Mapped[list] = mapped_column(JSONType, default=list)
    score_components: Mapped[dict] = mapped_column(JSONType, default=dict)
    causal_assessment: Mapped[dict] = mapped_column(JSONType, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="generated")
    analyst_note: Mapped[str | None] = mapped_column(Text)

    investigation: Mapped[Investigation] = relationship(back_populates="hypotheses")
    evidence: Mapped[list[HypothesisEvidence]] = relationship(
        back_populates="hypothesis", cascade="all, delete-orphan", passive_deletes=True
    )


class HypothesisEvidence(Base):
    __tablename__ = "hypothesis_evidence"
    __table_args__ = (
        UniqueConstraint("hypothesis_id", "event_id", "role", name="uq_hyp_event_role"),
        CheckConstraint("role in ('supporting','contradicting')", name="ck_hypev_role"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hypothesis_id: Mapped[int] = mapped_column(ForeignKey("hypotheses.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    stage: Mapped[str | None] = mapped_column(String(64))
    weight: Mapped[float] = mapped_column(Float, default=0.0)
    explanation: Mapped[str] = mapped_column(Text, default="")

    hypothesis: Mapped[Hypothesis] = relationship(back_populates="evidence")


class CounterfactualExperiment(TimestampMixin, Base):
    __tablename__ = "counterfactual_experiments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    experiment_type: Mapped[str] = mapped_column(String(40), nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    parameters: Mapped[dict] = mapped_column(JSONType, default=dict)
    baseline: Mapped[dict] = mapped_column(JSONType, default=dict)
    result: Mapped[dict] = mapped_column(JSONType, default=dict)
    summary: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class EvidenceReliability(TimestampMixin, Base):
    __tablename__ = "evidence_reliability"
    __table_args__ = (
        UniqueConstraint("investigation_id", "event_id", name="uq_rel_inv_event"),
        CheckConstraint("overall >= 0 and overall <= 1", name="ck_rel_overall"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), index=True)
    overall: Mapped[float] = mapped_column(Float, nullable=False)
    source_reliability: Mapped[float] = mapped_column(Float)
    timestamp_quality: Mapped[float] = mapped_column(Float)
    completeness: Mapped[float] = mapped_column(Float)
    duplicate_factor: Mapped[float] = mapped_column(Float)
    consistency: Mapped[float] = mapped_column(Float)
    entity_match: Mapped[float] = mapped_column(Float)
    corroboration: Mapped[float] = mapped_column(Float)
    contradiction_penalty: Mapped[float] = mapped_column(Float)
    contradictions: Mapped[list] = mapped_column(JSONType, default=list)
    corroborating_event_ids: Mapped[list] = mapped_column(JSONType, default=list)
    transformations: Mapped[list] = mapped_column(JSONType, default=list)
    formula_version: Mapped[str] = mapped_column(String(16), default="1.0")


class InvestigationReport(TimestampMixin, Base):
    __tablename__ = "investigation_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    generated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    content_summary: Mapped[dict] = mapped_column(JSONType, default=dict)
