"""Add auto-detected collector host to agents."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "fc2d4e6f8a1b"
down_revision: Union[str, Sequence[str], None] = "fb1c2d3e4a5b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("agents", sa.Column("collector_host", sa.String(256), nullable=True))


def downgrade() -> None:
    op.drop_column("agents", "collector_host")
