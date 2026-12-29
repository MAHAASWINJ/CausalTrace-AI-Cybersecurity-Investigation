"""Request/response schemas (Pydantic v2). Validation lives here; services assume valid input."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_PW_RULES = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{10,128}$")


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- auth -------------------------------------------------------------------
class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(default="", max_length=120)

    @field_validator("password")
    @classmethod
    def strong(cls, v: str) -> str:
        if not _PW_RULES.match(v):
            raise ValueError("password needs at least 10 characters with upper-case, lower-case and a digit")
        return v


class LoginRequest(BaseModel):
    # Deliberately looser than registration: an existing account must never be locked out
    # because a deliverability rule changed. Lookup is an exact, parameterised match.
    email: str = Field(min_length=3, max_length=255, pattern=r"^[^@\s]+@[^@\s]+$")
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: UserOut


class UserOut(ORM):
    id: int
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None
    bio: str | None = None


class ProfileUpdate(BaseModel):
    full_name: str | None = Field(default=None, max_length=120)
    bio: str | None = Field(default=None, max_length=1000)
    current_password: str | None = Field(default=None, max_length=128)
    new_password: str | None = Field(default=None, min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def strong(cls, v: str | None) -> str | None:
        if v is not None and not _PW_RULES.match(v):
            raise ValueError("password needs at least 10 characters with upper-case, lower-case and a digit")
        return v


class AdminUserUpdate(BaseModel):
    role: Literal["viewer", "analyst", "admin"] | None = None
    is_active: bool | None = None


# --- datasets / events ------------------------------------------------------
class GenerateRequest(BaseModel):
    scenario: Literal["normal", "suspicious_auth", "multi_stage", "incomplete", "contradictory", "combined",
                      "stolen_credentials", "ransomware", "persistence", "insider", "evasive"] = "combined"
    seed: int = Field(default=42, ge=0, le=2**31 - 1)
    days: int = Field(default=3, ge=1, le=14)
    n_users: int = Field(default=20, ge=3, le=200)
    name: str | None = Field(default=None, max_length=200)


class Page(BaseModel):
    items: list[dict[str, Any]]
    total: int
    page: int
    page_size: int


# --- anomaly ----------------------------------------------------------------
class DetectorParams(BaseModel):
    n_estimators: int = Field(default=200, ge=10, le=1000)
    contamination: float = Field(default=0.05, gt=0.0, le=0.5)
    feature_set: Literal["hybrid", "full", "basic", "behavioral"] = "hybrid"
    alert_rate: float = Field(default=0.0005, gt=0.0, le=0.1)
    random_state: int = Field(default=42, ge=0, le=2**31 - 1)


class TrainRequest(BaseModel):
    dataset_ids: list[int] = Field(min_length=1, max_length=20)
    params: DetectorParams = DetectorParams()
    activate: bool = True


class DetectRequest(BaseModel):
    dataset_id: int
    model_version_id: int | None = None
    background: bool = False


class CompareRequest(BaseModel):
    train_dataset_ids: list[int] = Field(min_length=1, max_length=20)
    eval_dataset_id: int
    configs: list[DetectorParams] = Field(min_length=1, max_length=6)


# --- investigations ---------------------------------------------------------
Status = Literal["open", "in_progress", "closed", "archived"]
Priority = Literal["low", "medium", "high", "critical"]


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=5000)
    priority: Priority = "medium"
    event_ids: list[int] = Field(default_factory=list, max_length=1500)


class InvestigationUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    status: Status | None = None
    priority: Priority | None = None
    notes: str | None = Field(default=None, max_length=20000)
    config: dict[str, Any] | None = None


class AddEventsRequest(BaseModel):
    event_ids: list[int] = Field(min_length=1, max_length=1500)
    reason: Literal["manual", "expansion", "seed"] = "manual"


class ExpandRequest(BaseModel):
    hops: int = Field(default=2, ge=1, le=3)
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    limit: int = Field(default=150, ge=1, le=500)
    apply: bool = False


class ReconstructRequest(BaseModel):
    background: bool = False


class HypothesisReview(BaseModel):
    status: Literal["generated", "analyst_supported", "analyst_rejected"]
    note: str | None = Field(default=None, max_length=5000)


# --- counterfactual ---------------------------------------------------------
class ExclusionRequest(BaseModel):
    event_ids: list[int] = Field(default_factory=list, max_length=500)
    entities: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("entities")
    @classmethod
    def entity_format(cls, v: list[str]) -> list[str]:
        for e in v:
            if not re.fullmatch(r"(user|ip|device|process|file|resource|session):.{1,500}", e):
                raise ValueError(f"entity '{e[:40]}' must look like 'ip:203.0.113.5' or 'user:alice'")
        return v


class TimestampRequest(BaseModel):
    event_ids: list[int] = Field(default_factory=list, max_length=500)
    jitter_seconds: float = Field(default=600, ge=1, le=86400)
    samples: int = Field(default=30, ge=5, le=200)


class DiscriminateRequest(BaseModel):
    h1: str | None = Field(default=None, max_length=300)
    h2: str | None = Field(default=None, max_length=300)


# --- rag / knowledge --------------------------------------------------------
class RagQuery(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    investigation_id: int | None = None
    top_k: int = Field(default=6, ge=1, le=20)
    source_types: list[Literal["mitre", "nist", "cve", "policy", "documentation", "upload"]] | None = None
    document_ids: list[int] | None = Field(default=None, max_length=50)
    compare_investigation_ids: list[int] | None = Field(default=None, max_length=5)


class SearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    top_k: int = Field(default=8, ge=1, le=30)
    source_types: list[str] | None = None


TokenResponse.model_rebuild()
