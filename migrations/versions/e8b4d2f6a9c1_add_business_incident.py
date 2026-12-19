"""MyScanner İşletme: the incident center (fake sites and accounts followed until they are gone)."""
from alembic import op
import sqlalchemy as sa

revision = 'e8b4d2f6a9c1'
down_revision = 'd7a3c9e1f4b6'
branch_labels = None
depends_on = None


def upgrade():
    if 'business_incident' in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        'business_incident',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('workspace_id', sa.Integer(), sa.ForeignKey('business_workspace.id', ondelete='CASCADE'), nullable=False),
        sa.Column('domain_id', sa.Integer(), sa.ForeignKey('business_domain.id', ondelete='CASCADE'), nullable=False),
        sa.Column('lookalike_id', sa.Integer(), sa.ForeignKey('business_lookalike.id', ondelete='SET NULL'), nullable=True),
        sa.Column('kind', sa.String(8), nullable=False, server_default='site'),
        sa.Column('target', sa.String(253), nullable=False),
        sa.Column('platform', sa.String(12), nullable=False, server_default=''),
        sa.Column('url', sa.String(500), nullable=True),
        sa.Column('note', sa.String(500), nullable=True),
        sa.Column('status', sa.String(10), nullable=False, server_default='open'),
        sa.Column('evidence', sa.Text(), nullable=True),
        sa.Column('evidence_state', sa.String(8), nullable=True),
        sa.Column('evidence_at', sa.DateTime(), nullable=True),
        sa.Column('shot', sa.String(32), nullable=True),
        sa.Column('confirmed_at', sa.DateTime(), nullable=True),
        sa.Column('reported_at', sa.DateTime(), nullable=True),
        sa.Column('checked_at', sa.DateTime(), nullable=True),
        sa.Column('live', sa.Boolean(), nullable=True),
        sa.Column('listed', sa.String(60), nullable=True),
        sa.Column('gone_since', sa.DateTime(), nullable=True),
        sa.Column('closed_at', sa.DateTime(), nullable=True),
        sa.Column('watch_until', sa.DateTime(), nullable=True),
        sa.Column('reopened_at', sa.DateTime(), nullable=True),
        sa.Column('reopen_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_business_incident_workspace_id', 'business_incident', ['workspace_id'])
    op.create_index('ix_business_incident_domain_id', 'business_incident', ['domain_id'])
    op.create_index('ix_business_incident_created_at', 'business_incident', ['created_at'])


def downgrade():
    op.drop_table('business_incident')
