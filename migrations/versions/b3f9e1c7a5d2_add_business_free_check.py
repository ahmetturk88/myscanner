"""MyScanner İşletme: free checks started from /isletme/ucretsiz-kontrol (counts and public facts only)."""
from alembic import op
import sqlalchemy as sa

revision = 'b3f9e1c7a5d2'
down_revision = 'c5e1a7d3b9f2'
branch_labels = None
depends_on = None


def upgrade():
    if 'business_free_check' in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        'business_free_check',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('token', sa.String(32), nullable=False, unique=True),
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('user.id', ondelete='CASCADE'), nullable=False),
        sa.Column('domain', sa.String(253), nullable=False),
        sa.Column('lang', sa.String(2), nullable=False, server_default='tr'),
        sa.Column('status', sa.String(8), nullable=False, server_default='queued'),
        sa.Column('result', sa.Text(), nullable=True),
        sa.Column('reused', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('finished_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_business_free_check_user_id', 'business_free_check', ['user_id'])
    op.create_index('ix_business_free_check_domain', 'business_free_check', ['domain'])
    op.create_index('ix_business_free_check_created_at', 'business_free_check', ['created_at'])


def downgrade():
    op.drop_table('business_free_check')
