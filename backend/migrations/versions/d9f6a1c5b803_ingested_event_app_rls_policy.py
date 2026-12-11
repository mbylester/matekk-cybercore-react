"""Allow the application role to access ingested events under RLS.

Revision ID: d9f6a1c5b803
Revises: f7a2c9d1e640
Create Date: 2026-12-11
"""

import os

from alembic import op


revision = "d9f6a1c5b803"
down_revision = "f7a2c9d1e640"
branch_labels = None
depends_on = None


def upgrade() -> None:
    app_role = os.getenv("APP_DB_USER", "cybercore_app").strip()
    if not app_role:
        raise RuntimeError("APP_DB_USER must be set to create the ingested_events policy")
    quoted_role = op.get_bind().dialect.identifier_preparer.quote(app_role)
    op.execute(
        f"""CREATE POLICY ingested_events_app_access
        ON public.ingested_events
        FOR ALL TO {quoted_role}
        USING (true)
        WITH CHECK (true)"""
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY IF EXISTS ingested_events_app_access ON public.ingested_events"
    )
