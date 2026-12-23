"""self-monitoring: worker heartbeat and webhook delivery status

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-23 14:00:00
"""
from alembic import op
import sqlalchemy as sa

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('worker_heartbeat',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('version', sa.String(length=32), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.add_column('alert_event', sa.Column('webhook_sent_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('alert_event', sa.Column('webhook_error', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('alert_event', 'webhook_error')
    op.drop_column('alert_event', 'webhook_sent_at')
    op.drop_table('worker_heartbeat')
