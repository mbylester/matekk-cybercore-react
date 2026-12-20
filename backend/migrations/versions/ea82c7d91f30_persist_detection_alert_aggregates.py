"""Persist detection alert counts and five-minute aggregate identity."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "ea82c7d91f30"
down_revision: Union[str, Sequence[str], None] = "d9f6a1c5b803"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column(
            "first_seen",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
    )
    op.add_column(
        "alerts",
        sa.Column(
            "occurrence_count",
            sa.Integer(),
            server_default="1",
            nullable=False,
        ),
    )
    op.add_column("alerts", sa.Column("aggregation_key", sa.String(length=64)))
    op.add_column(
        "alerts",
        sa.Column("aggregation_bucket", sa.DateTime(timezone=True)),
    )
    op.execute("UPDATE alerts SET first_seen = ts WHERE first_seen IS NULL")
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.alter_column("first_seen", nullable=False)
        batch_op.create_unique_constraint(
            "uq_alerts_aggregation_key_bucket",
            ["aggregation_key", "aggregation_bucket"],
        )


def downgrade() -> None:
    with op.batch_alter_table("alerts") as batch_op:
        batch_op.drop_constraint(
            "uq_alerts_aggregation_key_bucket",
            type_="unique",
        )
    op.drop_column("alerts", "aggregation_bucket")
    op.drop_column("alerts", "aggregation_key")
    op.drop_column("alerts", "occurrence_count")
    op.drop_column("alerts", "first_seen")
