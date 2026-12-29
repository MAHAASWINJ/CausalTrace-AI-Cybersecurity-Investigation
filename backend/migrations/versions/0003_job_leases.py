"""Durable queue state for analysis jobs.

Revision ID: 0003_job_leases
Revises: 0002_event_index_tuning
Create Date: 2026-12-29
"""
from alembic import op

from app.models import JobLease

revision = "0003_job_leases"
down_revision = "0002_event_index_tuning"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    # revision 0001 creates every current table on a new database, so this one may exist already
    JobLease.__table__.create(bind, checkfirst=True)
    # jobs accepted by the earlier in-process runner cannot resume
    op.execute("UPDATE analysis_jobs SET status = 'failed', error = 'interrupted by an upgrade' "
               "WHERE status IN ('queued', 'running')")


def downgrade() -> None:
    op.drop_table("job_leases")
