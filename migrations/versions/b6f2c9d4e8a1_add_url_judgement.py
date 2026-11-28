"""URL judge in shadow mode: its verdict on a sample of link scans, kept for comparison only."""
from alembic import op
import sqlalchemy as sa

revision = 'b6f2c9d4e8a1'
down_revision = 'a4d9e2c7b1f5'
branch_labels = None
depends_on = None


def upgrade():
    if 'url_judgement' in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        'url_judgement',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('scan_id', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('scanner_verdict', sa.String(20), nullable=False),
        sa.Column('ai_verdict', sa.String(20), nullable=False),
        sa.Column('kind', sa.String(20), nullable=False, server_default='other'),
        sa.Column('brand', sa.String(80), nullable=True),
        sa.Column('reasons', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('provider', sa.String(20), nullable=False, server_default=''),
    )
    op.create_index('ix_url_judgement_scan_id', 'url_judgement', ['scan_id'], unique=True)
    op.create_index('ix_url_judgement_created_at', 'url_judgement', ['created_at'])


def downgrade():
    op.drop_index('ix_url_judgement_created_at', table_name='url_judgement')
    op.drop_index('ix_url_judgement_scan_id', table_name='url_judgement')
    op.drop_table('url_judgement')
