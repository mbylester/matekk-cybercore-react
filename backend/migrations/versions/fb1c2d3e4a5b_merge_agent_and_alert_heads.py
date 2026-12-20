"""Merge agent enrollment and alert aggregate migration branches."""
from typing import Sequence, Union

revision: str = "fb1c2d3e4a5b"
down_revision: Union[str, Sequence[str], None] = ("ea82c7d91f30", "fa1c2d3e4b5a")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
