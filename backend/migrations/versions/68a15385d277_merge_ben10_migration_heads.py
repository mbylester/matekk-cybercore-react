"""merge ben10 migration heads

Revision ID: 68a15385d277
Revises: a7f4c2d91e30, c4e2a8b19d75
Create Date: 2026-12-03 19:09:27.976656

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '68a15385d277'
down_revision: Union[str, Sequence[str], None] = ('a7f4c2d91e30', 'c4e2a8b19d75')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
