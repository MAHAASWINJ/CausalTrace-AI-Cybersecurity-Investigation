"""Plain data types shared by the CausalTrace engines.

The engines are pure functions over these types (no database access) so they
can be reused by the API, the counterfactual lab and the offline research
evaluation harness without modification.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any


@dataclass(frozen=True)
class Evidence:
    id: int
    timestamp: datetime | None
    event_type: str
    source: str = "unknown"
    timestamp_quality: str = "exact"
    severity: str = "info"
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    device: str | None = None
    process: str | None = None
    parent_process: str | None = None
    file_path: str | None = None
    resource: str | None = None
    action: str | None = None
    outcome: str | None = None
    session_id: str | None = None
    bytes_out: int | None = None
    message: str | None = None
    is_duplicate: bool = False
    duplicate_of: int | None = None
    anomaly_score: float | None = None
    is_anomaly: bool = False
    event_uid: str | None = None

    @property
    def ts(self) -> float | None:
        return self.timestamp.timestamp() if self.timestamp else None

    @cached_property
    def _entity_keys(self) -> dict[str, str]:
        from app.engine.entities import evidence_entities

        return evidence_entities(self)

    def entity_keys(self) -> dict[str, str]:
        """Normalized entity identifiers keyed by role (see ``entities.py``). Cached."""
        return self._entity_keys


@dataclass
class ReliabilityResult:
    event_id: int
    overall: float
    components: dict[str, float]
    contradictions: list[dict[str, Any]] = field(default_factory=list)
    corroborating_event_ids: list[int] = field(default_factory=list)
    transformations: list[str] = field(default_factory=list)


@dataclass
class Relationship:
    source: str
    target: str
    relation_type: str
    supporting_event_ids: list[int]
    correlation_score: float
    confidence: float
    causal_level: str
    explanation: str
    score_components: dict[str, float] = field(default_factory=dict)
    first_ts: datetime | None = None
    last_ts: datetime | None = None


@dataclass
class StageMatch:
    stage: str
    description: str
    required: bool
    event_ids: list[int]
    contribution: float


@dataclass
class HypothesisResult:
    template_key: str
    title: str
    description: str
    is_benign: bool
    mitre_techniques: list[dict[str, str]]
    confidence: float
    ci_low: float
    ci_high: float
    uncertainty: float
    coverage: float
    support: float
    contradiction: float
    temporal_consistency: float
    entity_consistency: float
    anomaly_support: float
    missing_required: float
    stages: list[StageMatch]
    supporting: dict[int, dict[str, Any]]
    contradicting: dict[int, dict[str, Any]]
    missing_evidence: list[dict[str, str]]
    reasoning: list[str]
    score_components: dict[str, float]
    causal_assessment: dict[str, Any] = field(default_factory=dict)
    rank: int = 0
    relative_plausibility: float = 0.0
    anchor: str = ""

    @property
    def supporting_ids(self) -> list[int]:
        return sorted(self.supporting)
