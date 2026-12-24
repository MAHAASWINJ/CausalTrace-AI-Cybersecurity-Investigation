"""Initial schema: 21 tables, constraints, indexes, pgvector extension.

Baseline revision. Tables are created from the ORM metadata at this revision so the
schema definition (types, foreign keys, check constraints, indexes) lives in one place;
subsequent revisions are produced with `alembic revision --autogenerate`.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-24
"""
from alembic import op

import app.models  # noqa: F401
from app.core.database import Base

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    Base.metadata.create_all(bind=bind)
    if bind.dialect.name == "postgresql":
        # approximate-nearest-neighbour index for cosine retrieval
        op.execute("CREATE INDEX IF NOT EXISTS ix_chunk_embedding_hnsw ON document_chunks "
                   "USING hnsw (embedding vector_cosine_ops)")


def downgrade() -> None:
    Base.metadata.drop_all(bind=op.get_bind())
