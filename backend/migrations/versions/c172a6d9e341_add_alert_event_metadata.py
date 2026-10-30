"""Add source event ID and synthetic marker to detection alerts."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c172a6d9e341"
down_revision: Union[str, Sequence[str], None] = "8a1e4f2c9d70"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("event_id", sa.String(length=32), nullable=True))
    op.add_column(
        "alerts",
        sa.Column("synthetic", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("alerts", "synthetic")
    op.drop_column("alerts", "event_id")
