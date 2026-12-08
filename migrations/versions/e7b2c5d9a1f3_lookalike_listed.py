"""İşletme look-alikes: which threat lists already block each one."""
from alembic import op
import sqlalchemy as sa

revision = 'e7b2c5d9a1f3'
down_revision = 'd3a9f6c1e8b4'
branch_labels = None
depends_on = None


def upgrade():
    columns = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('business_lookalike')}
    with op.batch_alter_table('business_lookalike') as batch:
        if 'listed' not in columns:
            batch.add_column(sa.Column('listed', sa.String(60), nullable=True))
        if 'lists_checked_at' not in columns:
            batch.add_column(sa.Column('lists_checked_at', sa.DateTime(), nullable=True))


def downgrade():
    with op.batch_alter_table('business_lookalike') as batch:
        batch.drop_column('lists_checked_at')
        batch.drop_column('listed')
