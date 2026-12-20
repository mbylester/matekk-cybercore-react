"""Add per-agent enrollment credentials and ownership metadata."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fa1c2d3e4b5a"
down_revision: Union[str, Sequence[str], None] = "f9b3c2a81d74"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("owner_user_id", sa.String(255), nullable=True))
    op.add_column("agents", sa.Column("token_hash", sa.String(64), nullable=True))
    op.add_column("agents", sa.Column("status", sa.String(24), server_default="active", nullable=False))
    op.add_column("agents", sa.Column("last_ip", sa.String(64), nullable=True))
    op.add_column("agents", sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("agents", sa.Column("last_event_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("agents", sa.Column("os", sa.String(128), nullable=True))
    op.add_column("agents", sa.Column("version", sa.String(64), nullable=True))
    op.add_column("agents", sa.Column("enrolled_at", sa.DateTime(timezone=True), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False))
    op.add_column("agents", sa.Column("disabled", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.create_index("ix_agents_owner_user_id", "agents", ["owner_user_id"])
    op.create_index("ix_agents_token_hash", "agents", ["token_hash"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_agents_token_hash", table_name="agents")
    op.drop_index("ix_agents_owner_user_id", table_name="agents")
    for column in ("disabled", "enrolled_at", "version", "os", "last_event_at", "last_heartbeat_at", "last_ip", "status", "token_hash", "owner_user_id"):
        op.drop_column("agents", column)
