"""Add indexed synthetic and event ID metadata to ingested events.

Revision ID: d0a1f3b2c4e5
Revises: 5f1a7c3d9b20
Create Date: 2026-12-04
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d0a1f3b2c4e5"
down_revision: Union[str, Sequence[str], None] = "5f1a7c3d9b20"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("ingested_events") as batch_op:
        batch_op.add_column(sa.Column("event_id", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column(
                "synthetic",
                sa.Boolean(),
                server_default=sa.false(),
                nullable=False,
            )
        )

    bind = op.get_bind()
    events = sa.table(
        "ingested_events",
        sa.column("id", sa.Integer()),
        sa.column("normalized_event", sa.JSON()),
    )
    update = sa.text(
        "UPDATE ingested_events "
        "SET event_id = :event_id, synthetic = :synthetic "
        "WHERE id = :id"
    )
    last_id = 0
    while True:
        rows = bind.execute(
            sa.select(events.c.id, events.c.normalized_event)
            .where(events.c.id > last_id)
            .order_by(events.c.id)
            .limit(1000)
        ).all()
        if not rows:
            break
        updates = []
        for event_id, payload in rows:
            payload = payload if isinstance(payload, dict) else {}
            fields = payload.get("fields")
            raw_event_id = payload.get("event_id")
            if raw_event_id is None and isinstance(fields, dict):
                raw_event_id = fields.get("EventID")
            updates.append(
                {
                    "id": event_id,
                    "event_id": (
                        str(raw_event_id).strip()
                        if raw_event_id not in (None, "")
                        else None
                    ),
                    "synthetic": payload.get("synthetic") is True,
                }
            )
        bind.execute(update, updates)
        last_id = rows[-1].id

    op.create_index(
        "ix_ingested_events_coverage",
        "ingested_events",
        ["source_type", "event_id", "event_time"],
    )
    op.create_index(
        "ix_ingested_events_synthetic_received_at",
        "ingested_events",
        ["synthetic", "received_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_ingested_events_synthetic_received_at",
        table_name="ingested_events",
    )
    op.drop_index("ix_ingested_events_coverage", table_name="ingested_events")
    with op.batch_alter_table("ingested_events") as batch_op:
        batch_op.drop_column("synthetic")
        batch_op.drop_column("event_id")
