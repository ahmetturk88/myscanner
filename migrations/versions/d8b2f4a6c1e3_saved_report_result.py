"""Saved reports keep the whole report, so they reopen exactly as they were."""
from alembic import op
import sqlalchemy as sa

revision = 'd8b2f4a6c1e3'
down_revision = 'c3e7a1f9d2b4'
branch_labels = None
depends_on = None


def upgrade():
    columns = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('saved_report')}
    if 'result' not in columns:
        op.add_column('saved_report', sa.Column('result', sa.Text(), nullable=True))


def downgrade():
    op.drop_column('saved_report', 'result')
