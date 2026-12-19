"""MyScanner İşletme: the brand fingerprint (brand names, official domains, phone numbers, social accounts)."""
from alembic import op
import sqlalchemy as sa

revision = 'd7a3c9e1f4b6'
down_revision = 'b3f9e1c7a5d2'
branch_labels = None
depends_on = None


def upgrade():
    if 'business_brand_item' in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        'business_brand_item',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('business_workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(8), nullable=False),
        sa.Column('platform', sa.String(12), nullable=False, server_default=''),
        sa.Column('value', sa.String(80), nullable=False),
        sa.Column('display', sa.String(40), nullable=True),
        sa.Column('status', sa.String(10), nullable=False, server_default='approved'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('decided_at', sa.DateTime(), nullable=True),
        sa.UniqueConstraint('workspace_id', 'kind', 'platform', 'value', name='uq_business_brand_item'),
    )
    op.create_index('ix_business_brand_item_workspace_id', 'business_brand_item', ['workspace_id'])


def downgrade():
    op.drop_table('business_brand_item')
