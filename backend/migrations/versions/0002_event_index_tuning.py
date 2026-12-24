"""Event index tuning for bulk uploads and dataset deletion.

* Drop single-column indexes that duplicate the prefix of a (column, timestamp) index; every ingested
  event had to update them without helping any query.
* Index the foreign keys that point at events without an index, so deleting a dataset no longer scans
  ``security_events`` once per deleted event.

Revision ID: 0002_event_index_tuning
Revises: 0001_initial
Create Date: 2026-12-24
"""
from alembic import op

revision = "0002_event_index_tuning"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

REDUNDANT = {"ix_security_events_user_name": "user_name", "ix_security_events_src_ip": "src_ip",
             "ix_security_events_device": "device"}
FOREIGN_KEYS = {"ix_security_events_duplicate_of": ("security_events", "duplicate_of"),
                "ix_evidence_nodes_event_id": ("evidence_nodes", "event_id")}


def upgrade() -> None:
    for name in REDUNDANT:
        op.execute(f"DROP INDEX IF EXISTS {name}")
    for name, (table, column) in FOREIGN_KEYS.items():
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({column})")


def downgrade() -> None:
    for name in FOREIGN_KEYS:
        op.execute(f"DROP INDEX IF EXISTS {name}")
    for name, column in REDUNDANT.items():
        op.create_index(name, "security_events", [column])
