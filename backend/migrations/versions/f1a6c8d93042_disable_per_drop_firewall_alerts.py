"""Disable the broad firewall drop alert while retaining firewall telemetry.

Revision ID: f1a6c8d93042
Revises: e8b5d2a7c913
Create Date: 2026-11-04
"""
from datetime import datetime, timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f1a6c8d93042"
down_revision: Union[str, Sequence[str], None] = "e8b5d2a7c913"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RULE_ID = 5023
ENVIRONMENTS = ("dev", "test", "prod")
REASON = (
    "Disabled broad per-drop alerting; retain firewall events for SIEM search "
    "and investigation."
)
ACTOR_SUB = "system:migration"
ACTOR_NAME = "Firewall alert-noise migration"


def upgrade() -> None:
    bind = op.get_bind()
    states = sa.table(
        "detection_rule_states",
        sa.column("rule_id", sa.Integer()),
        sa.column("environment", sa.String()),
        sa.column("enabled", sa.Boolean()),
        sa.column("tuning", sa.JSON()),
        sa.column("reason", sa.Text()),
        sa.column("updated_by_sub", sa.String()),
        sa.column("updated_by_username", sa.String()),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    history = sa.table(
        "detection_rule_state_history",
        sa.column("rule_id", sa.Integer()),
        sa.column("environment", sa.String()),
        sa.column("enabled", sa.Boolean()),
        sa.column("tuning", sa.JSON()),
        sa.column("reason", sa.Text()),
        sa.column("changed_by_sub", sa.String()),
        sa.column("changed_by_username", sa.String()),
        sa.column("changed_at", sa.DateTime(timezone=True)),
    )
    changed_at = datetime.now(timezone.utc)

    for environment in ENVIRONMENTS:
        exists = bind.execute(
            sa.select(states.c.rule_id).where(
                states.c.rule_id == RULE_ID,
                states.c.environment == environment,
            )
        ).first()
        if exists:
            continue

        bind.execute(
            sa.insert(states).values(
                rule_id=RULE_ID,
                environment=environment,
                enabled=False,
                tuning={},
                reason=REASON,
                updated_by_sub=ACTOR_SUB,
                updated_by_username=ACTOR_NAME,
                updated_at=changed_at,
            )
        )
        bind.execute(
            sa.insert(history).values(
                rule_id=RULE_ID,
                environment=environment,
                enabled=False,
                tuning={},
                reason=REASON,
                changed_by_sub=ACTOR_SUB,
                changed_by_username=ACTOR_NAME,
                changed_at=changed_at,
            )
        )


def downgrade() -> None:
    pass
