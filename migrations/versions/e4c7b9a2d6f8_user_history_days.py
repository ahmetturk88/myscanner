"""Each person can have their history deleted automatically after 30, 90 or 365 days."""
from alembic import op
import sqlalchemy as sa

revision = 'e4c7b9a2d6f8'
down_revision = 'd8b2f4a6c1e3'
branch_labels = None
depends_on = None


def upgrade():
    columns = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('user')}
    if 'history_days' not in columns:
        op.add_column('user', sa.Column('history_days', sa.Integer(), nullable=True))


def downgrade():
    op.drop_column('user', 'history_days')
