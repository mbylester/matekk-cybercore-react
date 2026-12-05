"""Disable noisy DNS query-burst alerts while retaining DNS telemetry.

Revision ID: a7f4c2d91e30
Revises: c39a7d6e5f21
Create Date: 2026-11-28
"""
from datetime import datetime, timezone
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a7f4c2d91e30"
down_revision: Union[str, Sequence[str], None] = "c39a7d6e5f21"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RULE_ID = 5203
ENVIRONMENTS = ("dev", "test", "prod")
REASON = (
    "Disabled broad DNS query-burst alerting because ordinary query diversity "
    "exceeded the low-confidence threshold; retain DNS telemetry for search "
    "and higher-confidence correlation."
)
ACTOR_SUB = "system:migration"
ACTOR_NAME = "DNS alert-noise migration"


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
