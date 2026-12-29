"""Application configuration loaded from environment variables.

No secrets are hard-coded. In development, if SECRET_KEY is not provided an
ephemeral random key is generated (tokens become invalid on restart) and a
warning is logged. In production a missing SECRET_KEY is a startup error.
"""
from __future__ import annotations

import logging
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("causaltrace.config")

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "CausalTrace AI"
    app_env: Literal["development", "test", "production"] = "development"
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"

    secret_key: str = Field(default="", repr=False)
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    database_url: str = f"sqlite:///{(BACKEND_DIR / 'causaltrace.db').as_posix()}"
    redis_url: str | None = None

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080"

    # Role granted to self-registered accounts. "analyst" lets a new user run the
    # full workflow in a lab deployment; set to "viewer" for shared deployments.
    default_registration_role: Literal["viewer", "analyst"] = "analyst"

    max_upload_mb: int = 200
    max_events_per_upload: int = 200_000
    rate_limit_per_minute: int = 240
    auth_rate_limit_per_minute: int = 20

    # Storage
    data_dir: Path = BACKEND_DIR / "var"
    model_dir: Path = PROJECT_ROOT / "ml-models"
    knowledge_dir: Path = PROJECT_ROOT / "knowledge-base"

    # Answer generator:
    #   builtin  rule-based composer, no AI model, no network calls
    #   ollama   local open-source model served by Ollama (free, unlimited, no API key)
    #   anthropic / openai  hosted APIs (require keys)
    llm_provider: Literal["builtin", "ollama", "anthropic", "openai"] = "builtin"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:1.5b"
    ollama_num_ctx: int = 6144
    ollama_timeout_seconds: float = 300.0
    llm_model: str = "claude-opus-5-5"
    llm_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    llm_max_tokens: int = 16000
    llm_timeout_seconds: float = 60.0
    anthropic_api_key: str | None = Field(default=None, repr=False)
    openai_api_key: str | None = Field(default=None, repr=False)
    openai_base_url: str = "https://api.openai.com/v1"

    # Embeddings: "auto" uses the local semantic model (ONNX) once it is downloaded, else keyword hashing.
    embedding_backend: Literal["auto", "onnx", "hashing", "sentence-transformers"] = "auto"
    embedding_model_dir: Path = PROJECT_ROOT / "ml-models" / "embeddings"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    embedding_dim: int = 384

    # Job queue. The embedded worker runs jobs inside the API process (development, single process); turn it
    # off when separate workers (python -m app.worker) are deployed.
    job_embedded_worker: bool = True
    job_poll_seconds: float = Field(default=1.0, gt=0)
    job_lease_seconds: float = Field(default=60.0, gt=0)
    job_max_attempts: int = Field(default=3, ge=1)

    rag_top_k: int = 6
    rag_min_score: float = 0.12

    # Seed administrator (only used by scripts/seed; never defaulted)
    admin_email: str | None = None
    admin_password: str | None = Field(default=None, repr=False)

    @field_validator("llm_provider", mode="before")
    @classmethod
    def _provider_alias(cls, v: str) -> str:
        # backward compatibility: earlier versions called the built-in rule engine "demo"
        return "builtin" if str(v).strip().lower() in ("demo", "") else str(v).strip().lower()

    @field_validator("data_dir", "model_dir", "knowledge_dir", "embedding_model_dir", mode="before")
    @classmethod
    def _resolve_path(cls, v: str | Path) -> Path:
        p = Path(v)
        return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()

    @field_validator("database_url", mode="after")
    @classmethod
    def _resolve_sqlite(cls, v: str) -> str:
        # make relative SQLite paths independent of the working directory
        prefix = "sqlite:///"
        if v.startswith(prefix) and not v.startswith(prefix + "/") and ":" not in v[len(prefix):len(prefix) + 3]:
            return prefix + (PROJECT_ROOT / v[len(prefix):]).resolve().as_posix()
        return v

    @model_validator(mode="after")
    def _check_secret(self) -> "Settings":
        if not self.secret_key:
            if self.app_env == "production":
                raise ValueError("SECRET_KEY must be set in production")
            self.secret_key = secrets.token_urlsafe(48)
            logger.warning("SECRET_KEY not set; generated an ephemeral development key")
        elif self.app_env == "production" and len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters in production")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def report_dir(self) -> Path:
        return self.data_dir / "reports"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.upload_dir, self.report_dir, self.model_dir):
            d.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    return s
